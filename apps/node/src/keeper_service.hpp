#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/core/membership.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/gateway/protocol.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/keeper/store.hpp"
#include "tier/ledger/coin_store.hpp"
#include "tier/net/node.hpp"
#include "tier/state/kv.hpp"

namespace tier::node {

// The node side of keeper storage (libs/keeper; multisig-v2-design.md section
// 4). Two roles in one object:
//
//  - client (every node with a gateway): carries a client's KeeperRequest to
//    the keepers responsible for the record's recipient - put and ack go to
//    all of them, a get to the one the client names - and answers it;
//  - keeper (a committee-0 validator announcing the keeper role, with a
//    store): stores, serves and deletes records, verifies what it stores
//    (a utxo record must be a certified transfer paying the recipient), keeps
//    on its own the transfers paying a multisig it is responsible for (from
//    the validator's commit hook) and that multisig's genesis coins, drops a
//    utxo record once its coins are spent, and syncs with the other keepers
//    (a new keeper fills up, a deleted record stays deleted).
//
// The keeper set is computed from the live membership: committee-0 members
// whose signed membership record carries the keeper role.
class KeeperService {
 public:
  using Byte = std::uint8_t;
  using Clock = std::chrono::steady_clock;
  using Done = std::function<void(gateway::KeeperReply)>;
  // The registry state (multisig signer sets), for who may read a multisig's
  // records. Null when this node runs no registry.
  using RegistryFn = std::function<const tier::state::StateView*()>;

  struct KeeperRole {
    tier::keeper::Store* store = nullptr;
    const tier::ledger::CoinStore* coins = nullptr;  // spent checks
    RegistryFn registry;
    // Genesis coins owned by multisigs: (index, mda).
    std::vector<std::pair<std::uint16_t, tier::crypto::Digest256>> genesis_coins;
  };

  KeeperService(net::Node& node, tier::codec::CommitteeVersion committee,
                std::optional<KeeperRole> role,
                std::chrono::milliseconds timeout = std::chrono::seconds(8));

  // A client request from the gateway.
  void request(const gateway::KeeperRequest& req, Done done);

  // A client's sealed message this node could not carry to the recipient's
  // home node (net::Node::on_client_blob_undelivered): left with the
  // recipient's keepers as a message record, kept up to kMaxTtl, so the
  // recipient takes it when it is back (Session::fetch_kept).
  void keep_message(const core::PeerId& user, std::span<const Byte> blob);

  // A keeper_message frame from a peer.
  void on_message(const core::PeerId& from, std::span<const Byte> payload);

  // This validator committed a transfer: keep it for any multisig it pays that
  // we are responsible for, and drop records whose coins it spent.
  void on_committed(const tier::codec::TransferBody& body,
                    const tier::codec::Certificate& cert);

  // Advance jobs, sync, expire. Call each loop iteration.
  void tick();

  // The current keeper set (node keys) and whether we are in it.
  [[nodiscard]] std::vector<tier::crypto::Ed25519PublicKey> keepers() const;
  [[nodiscard]] bool is_keeper() const;

 private:
  struct Job {
    std::uint64_t nonce = 0;
    std::uint8_t op = 0;
    std::uint8_t replica = 0;
    std::uint8_t replicas = 0;
    std::vector<Byte> frame;
    std::vector<core::PeerId> targets;
    std::set<core::PeerId> sent;
    std::set<core::PeerId> answered_by;
    std::size_t answered = 0;
    std::size_t stored = 0;
    std::string errors;
    Clock::time_point deadline;
    Done done;
  };

  // Keeper side: handle one request body, return the reply frame body.
  [[nodiscard]] std::vector<Byte> serve(tier::keeper::Kind kind, std::span<const Byte> body,
                                        const core::PeerId& from);
  // Store a record after checking it; "" when stored (or already held), else why not.
  std::string accept(const tier::keeper::Record& r, bool from_keeper);
  [[nodiscard]] bool may_access(const tier::keeper::Access& a) const;
  // Whether the access's key acts for its recipient (the recipient's own key,
  // or a current member of the multisig it is, which may read); no time check.
  [[nodiscard]] bool acts_for_recipient(const tier::keeper::Access& a) const;
  // Whether the access's key is the recipient's own (what a delete needs: a
  // multisig's records go when spent or expired, never by one member's ack).
  [[nodiscard]] bool owns_recipient(const tier::keeper::Access& a) const;
  // The current member of the recipient multisig who signed a proposal
  // record's parcel (proposal, chunk, vote, withdrawal); std::nullopt with
  // `why` otherwise.
  [[nodiscard]] std::optional<tier::crypto::Ed25519PublicKey> proposal_signer(
      const tier::keeper::Record& r, std::string& why) const;
  // Whether `cert` is a certificate of the current committee.
  [[nodiscard]] bool certified(const tier::codec::Certificate& cert) const;
  // A deletion another keeper synced: applied only if its proof holds.
  void apply_synced_delete(const tier::keeper::Change& ch, std::span<const Byte> proof,
                           std::uint64_t now);
  // The coins of the recipient a utxo record holds (empty: none / invalid).
  [[nodiscard]] std::vector<tier::crypto::Digest256> recipient_coins(
      const tier::keeper::Record& r) const;
  void finish(std::list<Job>::iterator it);
  // Take one keeper's answer to a job; true when that ended (and erased) it.
  bool absorb(std::list<Job>::iterator it, const core::PeerId& from, tier::keeper::Kind kind,
              std::span<const Byte> body);
  [[nodiscard]] std::optional<tier::crypto::Ed25519PublicKey> self_key() const;
  void tick_sync(Clock::time_point now, const std::vector<tier::crypto::Ed25519PublicKey>& set);
  void keep_genesis(const std::vector<tier::crypto::Ed25519PublicKey>& set);
  void dial(const core::PeerId& id, Clock::time_point now);

  net::Node& node_;
  tier::codec::CommitteeVersion committee_;
  std::unique_ptr<KeeperRole> role_;  // null: not a keeper
  std::chrono::milliseconds timeout_;
  std::map<core::PeerId, tier::crypto::Ed25519PublicKey> key_of_;  // committee members
  std::list<Job> jobs_;
  std::uint64_t next_nonce_ = 1;
  std::map<core::PeerId, Clock::time_point> last_dial_;
  Clock::time_point last_sync_{};
  Clock::time_point last_expire_{};
  Clock::time_point last_genesis_{};
  std::size_t sync_turn_ = 0;
  std::map<core::PeerId, Clock::time_point> sync_pending_;
  // Synced records refused as full, asked for again (kp::SyncRetries), and
  // the peers whose pending sync is such a retry.
  tier::keeper::SyncRetries sync_retries_;
  std::map<core::PeerId, std::uint64_t> retrying_;  // the cursor the retry asked from
  // Peers whose last sync request was a retry: the next one is a regular sync,
  // so retries never hold up the cursor, whatever the peer answers.
  std::set<core::PeerId> retried_last_;
};

}  // namespace tier::node
