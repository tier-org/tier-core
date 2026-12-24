#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/consensus/shard.hpp"
#include "tier/consensus/shard_log.hpp"
#include "tier/core/membership.hpp"  // PeerId
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"  // ModuleAuthority, Owner
#include "tier/codec/certificate.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/kv.hpp"

// The node's binding between the stateful-module shard (libs/consensus) and the
// daemon's transport (libs/net). It is transport-agnostic: all network effects
// go through an injected send function keyed by committee-member PeerId, so the
// service is unit-testable without libs/net (two services wired to each other's
// send). main.cpp registers Node::on_shard_message -> handle(), drives tick()
// each poll, and passes authority() into the payment validator's handle_vote.
//
// Scope (design section 13): one module instance - the foundation multisig -
// under the genesis committee (committee 0). The multisig members/threshold (the
// spend signers) are distinct from the committee validators (the consensus
// orderers): both the committee and the instance (initial members, threshold,
// salt) come from genesis. The instance's MDA is derived from the random salt
// alone, so the signer set can be rotated (a set-config multisig transaction)
// without moving the address or the coins it owns.
namespace tier::node {

using tier::core::PeerId;
using tier::crypto::Digest256;

// Authority over the live folded multisig state: a module coin owned by this
// instance's MDA may be spent for a tx_hash iff the multisig state has recorded
// it as authorized (the shard folded >= threshold approvals for it). Reads the
// current state each call, so it tracks the shard as it advances.
class MultisigAuthority final : public tier::ledger::ModuleAuthority {
 public:
  using StateFn = std::function<const tier::state::StateView&()>;
  MultisigAuthority(Digest256 mda, StateFn state)
      : mda_(mda), state_(std::move(state)) {}
  [[nodiscard]] bool authorizes(const tier::codec::Owner& owner,
                                const Digest256& tx_hash) const override;

 private:
  Digest256 mda_;
  StateFn state_;
};

class ShardService {
 public:
  using Clock = tier::consensus::Shard::Clock;
  // Deliver pre-framed control bytes (ControlType::shard_message ...) to a
  // committee member by its PeerId. Best-effort: a drop is tolerated (consensus
  // re-drives via ticks / catch-up). The node backs this with send_control.
  using SendFn = std::function<void(const PeerId& to,
                                    const std::vector<tier::crypto::Byte>& bytes)>;

  // Build the service: the genesis committee, our identity (must be a committee
  // member), the multisig instance's INITIAL signers and its random creation
  // salt (the MDA seed) - from the genesis module entry - the genesis coins the
  // instance owns, the shard log path ("" = in-memory, tests), and the send
  // function. Returns nullptr with *error set when we are not a committee
  // member or the log cannot open (a log of the old format: error starts with
  // ShardLog::kOldFormat, so the caller can move it aside and retry).
  static std::unique_ptr<ShardService> create(
      const tier::codec::CommitteeVersion& committee,
      const tier::crypto::NodeIdentity& identity,
      const tier::modules::multisig::SignerConfig& signers, const Digest256& salt,
      const std::vector<tier::modules::multisig::GenesisCoin>& coins,
      const std::string& log_path, SendFn send, std::string* error);

  ShardService(const ShardService&) = delete;
  ShardService& operator=(const ShardService&) = delete;
  ShardService(ShardService&&) = delete;
  ShardService& operator=(ShardService&&) = delete;
  ~ShardService() = default;

  // Advance timers and periodically poll a peer for any committed tail we are
  // missing (catch-up). Call each poll with the current time.
  void tick(Clock::time_point now);

  // Feed one received shard control message (the full ControlType::shard_message
  // frame) from committee/client peer `from`.
  void handle(Clock::time_point now, const PeerId& from,
              tier::codec::ByteSpan control_bytes);

  // Submit a request into the shard, as if it arrived from a client.
  void submit(Clock::time_point now, tier::codec::ByteSpan request);

  // This validator committed a transfer (the payment layer's commit): when it
  // pays the multisig or spends one of its coins, report it to the shard
  // (multisig kOpCommitted) so the coins settle, the change and payments come
  // in, and execution continues - without any client. Every validator reports;
  // the shard takes the first and refuses the repeats.
  void on_transfer_committed(Clock::time_point now,
                             const tier::codec::TransferBody& body,
                             const tier::codec::Certificate& cert);

  // Execution without clients: the transfers the shard authorizes are handed
  // to `submit` (the node wires it to its TransferProxy), which drives them
  // through the payment committee; their commits come back through
  // on_transfer_committed. Right after a commit one validator (picked by the
  // transfer hash) submits a new transfer; every validator resubmits the
  // transfers still in flight every kResubmitInterval, so a payout continues
  // when that validator is down or a submit was lost.
  using SubmitTransferFn = std::function<void(const tier::ledger::Transfer&)>;
  void set_transfer_submitter(SubmitTransferFn submit) {
    submit_transfer_ = std::move(submit);
  }
  static constexpr std::chrono::seconds kResubmitInterval{20};
  static constexpr std::size_t kResubmitBatch = 32;

  // The committed module state.
  [[nodiscard]] const tier::state::StateView& state() const {
    return shard_->state();
  }

  [[nodiscard]] const Digest256& mda() const noexcept { return mda_; }
  [[nodiscard]] const tier::ledger::ModuleAuthority& authority() const noexcept {
    return *authority_;
  }
  [[nodiscard]] bool persist_ok() const { return shard_->persist_ok(); }
  [[nodiscard]] std::uint64_t last_committed_seq() const {
    return shard_->last_committed_seq();
  }

  // Envelope kinds inside a shard_message payload (after the ControlType byte).
  // kQuery [nonce:8][query] asks a replica a multisig query
  // (multisig::answer_query); it answers kState [nonce:8][mda:32][seq:8]
  // [result], read by TransferProxy::on_shard_state, which needs > 1/3 of the
  // committee weight on one identical result before it trusts it. A result is
  // always far below one peer frame (multisig::kMaxQueryResult).
  enum class Kind : std::uint8_t {
    kPbft = 0,
    kSync = 1,
    kSubmit = 2,
    kQuery = 3,
    kState = 4
  };

  // The kState payload answering `query` with our committed state, or nullopt
  // for a malformed query.
  [[nodiscard]] std::optional<std::vector<tier::crypto::Byte>> answer_payload(
      tier::codec::ByteSpan nonce, tier::codec::ByteSpan query) const;

 private:
  ShardService(const tier::codec::CommitteeVersion& committee,
               const tier::crypto::NodeIdentity& identity,
               std::uint16_t self_index,
               std::vector<tier::crypto::Byte> config, Digest256 mda,
               std::optional<tier::consensus::ShardLog> log, SendFn send);

  // Wrap `payload` as a shard_message control frame with envelope `kind`.
  [[nodiscard]] std::vector<tier::crypto::Byte> frame(
      Kind kind, tier::codec::ByteSpan payload) const;
  void send_framed(const PeerId& to, Kind kind, tier::codec::ByteSpan payload);
  [[nodiscard]] std::optional<std::uint16_t> index_of(const PeerId& from) const;

  tier::modules::multisig::MultisigModule module_;  // built with committee_
  tier::crypto::NodeIdentity identity_;  // copy: its signer must outlive shard_
  tier::codec::CommitteeVersion committee_;
  std::uint16_t self_index_ = 0;
  std::vector<tier::crypto::Byte> config_;
  Digest256 mda_{};
  std::optional<tier::consensus::ShardLog> log_;
  SendFn send_;
  std::vector<PeerId> peer_of_index_;      // committee index -> PeerId
  std::map<PeerId, std::uint16_t> index_of_peer_;
  std::unique_ptr<tier::consensus::Shard> shard_;
  std::unique_ptr<MultisigAuthority> authority_;
  Clock::time_point last_sync_{};
  std::uint16_t next_sync_peer_ = 0;
  // Client-free execution (see set_transfer_submitter).
  void submit_transfers(Clock::time_point now);
  SubmitTransferFn submit_transfer_;
  std::vector<Digest256> to_submit_;  // authorized since the last tick
  Clock::time_point last_resubmit_{};
  Digest256 resubmit_from_{};
};

}  // namespace tier::node
