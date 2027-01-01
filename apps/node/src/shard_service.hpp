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
#include "tier/codec/transfer.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/modules/system/system.hpp"
#include "tier/state/kv.hpp"

// The node's binding between the system registry shard (libs/consensus) and
// the daemon's transport (libs/net). It is transport-agnostic: all network
// effects go through an injected send function keyed by committee-member
// PeerId, so the service is unit-testable without libs/net (two services wired
// to each other's send). main.cpp registers Node::on_shard_message -> handle(),
// drives tick() each poll, and passes authority() into the payment validator's
// handle_vote.
//
// The registry keeps, per multisig, its signer set and its executor
// (multisig-v2-design.md section 3); the genesis multisigs are its initial
// state, the rest register at run time. The same shard keeps the asset
// registry (stateful-modules-shards-design.md 7.1, system::SystemModule). The
// committee validators order the requests; the multisig members are distinct
// from them.
namespace tier::node {

using tier::core::PeerId;
using tier::crypto::Digest256;

class ShardService {
 public:
  using Clock = tier::consensus::Shard::Clock;
  // Deliver pre-framed control bytes (ControlType::shard_message ...) to a
  // committee member by its PeerId. Best-effort: a drop is tolerated (consensus
  // re-drives via ticks / catch-up). The node backs this with send_control.
  using SendFn = std::function<void(const PeerId& to,
                                    const std::vector<tier::crypto::Byte>& bytes)>;

  // Build the service: the genesis committee, our identity (must be a
  // committee member), the genesis multisigs (the registry's initial state),
  // the validator's lock table (for the authority), the shard log path ("" =
  // in-memory, tests), and the send function. Returns nullptr with *error set
  // when we are not a committee member or the log cannot open (a log of an
  // older format or of another module: the error says so - see
  // ShardLog::kOldFormat / kOtherShard - so the caller can move it aside).
  static std::unique_ptr<ShardService> create(
      const tier::codec::CommitteeVersion& committee,
      const tier::crypto::NodeIdentity& identity,
      const std::vector<tier::modules::multisig::GenesisInstance>& genesis,
      tier::modules::multisig::LockLookup locks, const std::string& log_path,
      SendFn send, std::string* error);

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

  // The committed module state.
  [[nodiscard]] const tier::state::StateView& state() const {
    return shard_->state();
  }

  [[nodiscard]] const Digest256& mda() const noexcept { return mda_; }
  [[nodiscard]] const tier::ledger::ModuleAuthority& authority() const noexcept {
    return *authority_;
  }
  [[nodiscard]] bool persist_ok() const { return shard_->persist_ok(); }
  [[nodiscard]] const char* halt_reason() const { return shard_->halt_reason(); }
  [[nodiscard]] std::uint64_t last_committed_seq() const {
    return shard_->last_committed_seq();
  }

  // Envelope kinds inside a shard_message payload (after the ControlType byte).
  // kQuery [nonce:8][query] asks a replica a registry query
  // (system::answer_query); it answers kState [nonce:8][id:32][seq:8]
  // [result] (id: multisig::registry_id()), read by
  // TransferProxy::on_shard_state, which needs > 1/3 of the committee weight
  // on one identical result before it trusts it.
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
               std::vector<tier::crypto::Byte> config,
               std::optional<tier::consensus::ShardLog> log, SendFn send);

  // Wrap `payload` as a shard_message control frame with envelope `kind`.
  [[nodiscard]] std::vector<tier::crypto::Byte> frame(
      Kind kind, tier::codec::ByteSpan payload) const;
  void send_framed(const PeerId& to, Kind kind, tier::codec::ByteSpan payload);
  [[nodiscard]] std::optional<std::uint16_t> index_of(const PeerId& from) const;

  tier::modules::system::SystemModule module_;
  tier::crypto::NodeIdentity identity_;  // copy: its signer must outlive shard_
  tier::codec::CommitteeVersion committee_;
  std::uint16_t self_index_ = 0;
  std::vector<tier::crypto::Byte> config_;
  Digest256 mda_{};  // multisig::registry_id()
  std::optional<tier::consensus::ShardLog> log_;
  SendFn send_;
  std::vector<PeerId> peer_of_index_;      // committee index -> PeerId
  std::map<PeerId, std::uint16_t> index_of_peer_;
  std::unique_ptr<tier::consensus::Shard> shard_;
  std::unique_ptr<tier::modules::system::SystemAuthority> authority_;
  Clock::time_point last_sync_{};
  std::uint16_t next_sync_peer_ = 0;
  // Requests are taken into this replica's queue at a bounded rate per origin
  // (the node that relayed them, where the client is attached; this node for
  // its own), a burst of a minute's worth at once; past it they are dropped
  // and the client resubmits. So no one node's clients crowd out the rest.
  //  - Requests that create state for free (a multisig registration, an asset
  //    creation: keys cost nothing, so anyone can make any number of them):
  //    kFreeOpsPerMinute per origin, and kFreeOpsGlobalPerMinute from all
  //    origins together, bounding how fast the registry can grow.
  //  - Every other request (signed by a member or an authority, of a multisig
  //    or asset that exists): kSignedOpsPerMinute per origin, bounding how
  //    fast one node's clients can grow the log.
  // Counted only when queued: an invalid request costs nothing.
  static constexpr double kFreeOpsPerMinute = 30;
  static constexpr double kFreeOpsGlobalPerMinute = 300;
  static constexpr double kSignedOpsPerMinute = 120;
  struct Bucket {
    double tokens = 0;
    Clock::time_point at{};
  };
  std::map<PeerId, Bucket> free_by_origin_;
  std::map<PeerId, Bucket> signed_by_origin_;
  Bucket free_global_{kFreeOpsGlobalPerMinute, {}};
  Clock::time_point buckets_pruned_{};
  // Submit `request` from `origin` into the shard, within the bounds above.
  void admit(Clock::time_point now, const PeerId& origin, tier::codec::ByteSpan request);
};

}  // namespace tier::node
