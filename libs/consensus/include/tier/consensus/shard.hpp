#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/consensus/pbft.hpp"
#include "tier/consensus/shard_log.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/state/kv.hpp"
#include "tier/state/module.hpp"

// The shard: the binding between the PBFT ordering engine (libs/consensus) and a
// module instance's folded state (libs/state). It installs the consensus engine's
// execute/decide hooks so that:
//   - speculative execution (ExecuteFn) runs the module's pure apply() against the
//     current committed state WITHOUT mutating it, yielding the result commitment
//     the shard certifies;
//   - on commit (DecideFn) the same request is folded into the instance for real,
//     and the module's outputs are recorded with the shard certificate.
//
// One module instance per shard - the genesis scope (design section 13); a shard
// hosting several instances is a later extension. The module is borrowed and must
// outlive the shard. See docs-internal/stateful-modules-shards-design.md.
namespace tier::consensus {

// A committed, ordered request together with the shard certificate over its
// result and the module outputs it produced (e.g. an authorize-spend effect).
struct CommittedResult {
  std::uint64_t seq = 0;
  std::vector<Byte> request;
  tier::crypto::Digest256 result_digest{};
  tier::codec::Certificate certificate;
  std::vector<tier::state::Output> outputs;
};

class Shard {
 public:
  using Clock = PbftReplica::Clock;
  using SendFn = PbftReplica::SendFn;

  // Builds the instance and wires a PBFT replica over it. `module`, `signer` and
  // anything `send` captures must outlive the shard, as must `log` when non-null.
  //
  // When `log` is non-null the module state lives in it (design section 2 of
  // multisig-v2-design.md): a restarted replica resumes from the state and seq
  // on disk, which a commit always writes together with its log entry. An
  // empty log (or a null one, which keeps the state in memory) starts fresh
  // from `config`. A malformed `config` throws tier::codec::CodecError, as
  // instance creation does; a log whose state cannot be initialized or read
  // throws std::runtime_error.
  Shard(const tier::state::Module& module, ByteSpan config,
        tier::codec::CommitteeVersion committee, std::uint16_t self_index,
        const tier::crypto::Ed25519Signer& signer, PbftConfig cfg, SendFn send,
        ShardLog* log = nullptr);

  Shard(const Shard&) = delete;
  Shard& operator=(const Shard&) = delete;
  Shard(Shard&&) = delete;
  Shard& operator=(Shard&&) = delete;
  ~Shard() = default;

  // True when the request was queued now (see PbftReplica::submit).
  bool submit(Clock::time_point now, ByteSpan request) {
    return replica_->submit(now, request);
  }
  void tick(Clock::time_point now) { replica_->tick(now); }
  bool handle(Clock::time_point now, std::uint16_t from, ByteSpan msg) {
    return replica_->handle(now, from, msg);
  }

  // The committed module state (reads see every committed request).
  [[nodiscard]] const tier::state::StateView& state() const { return *view_; }
  // Head of the commitment chain at last_committed_seq().
  [[nodiscard]] const tier::crypto::Digest256& head() const noexcept {
    return head_;
  }
  [[nodiscard]] std::uint64_t last_committed_seq() const {
    return replica_->last_committed_seq();
  }
  // The last kCommittedRecord results committed SINCE this shard was opened
  // (an in-process record for tests/observability). The durable,
  // restart-surviving truth is the log plus the state; a module's retained
  // decisions live in state, not here, so a restart does not repopulate this.
  static constexpr std::size_t kCommittedRecord = 1024;
  [[nodiscard]] const std::deque<CommittedResult>& committed() const noexcept {
    return committed_;
  }
  // Called after each request this replica folds (consensus or catch-up), in
  // seq order, with the state already updated.
  using CommitHook = std::function<void(const CommittedResult&)>;
  void on_commit(CommitHook hook) { on_commit_ = std::move(hook); }
  // False once a durable commit has failed (or a committed result diverged
  // from the certified one): the shard's state is no longer known to be right
  // or persisted, so the owner should stop rather than keep ordering money.
  [[nodiscard]] bool persist_ok() const noexcept { return persist_ok_; }
  // Why persist_ok() turned false (empty while it is true).
  [[nodiscard]] const char* halt_reason() const noexcept { return halt_reason_; }

  // --- Catch-up (design section 6) -----------------------------------------

  // Encode a SyncRequest for the entries this replica is missing: everything
  // after last_committed_seq(), up to `max` (capped at kSyncMaxEntries), and the
  // commit proof of last_committed_seq() when this replica has none. Send it to
  // any committee peer; feed its reply to apply_sync().
  [[nodiscard]] std::vector<Byte> sync_request(std::size_t max) const;

  // Answer a peer's SyncRequest from the durable log: the contiguous committed
  // run it asked for, encoded as a SyncResponse (cut to kSyncMaxResponseBytes).
  // Returns empty when there is no log to serve from, the request does not
  // parse, it names a different committee, or there is nothing past after_seq
  // (unless the peer wants the proof of that seq, our head too: then the proof
  // alone).
  [[nodiscard]] std::vector<Byte> serve_sync(ByteSpan request) const;

  // Apply a peer's SyncResponse, NOT trusting the sender: each entry's shard
  // certificate must verify against our committee and certify its result
  // commitment, and re-folding its request against our current state must
  // reproduce that commitment. Verified entries are folded, made durable, and
  // the ordering engine is advanced; the scan stops at the first entry that is
  // out of order or fails any check. Returns how many entries were applied.
  std::size_t apply_sync(Clock::time_point now, ByteSpan response);

  [[nodiscard]] const PbftReplica& replica() const noexcept { return *replica_; }
  [[nodiscard]] PbftReplica& replica() noexcept { return *replica_; }

 private:
  // Fold a committed request: apply it to the state, check it reproduces the
  // certified commitment, persist it (with `entry` in the log when there is
  // one, and `proof`, its commit proof or none, beside the head) and advance
  // the head. Returns the applied result (ok=false when the request no longer
  // applies or does not match `certified`).
  tier::state::ApplyResult fold(const ShardLog::Entry& entry, const CommitProof* proof);

  const tier::state::Module* module_;
  tier::codec::CommitteeVersion committee_;  // copy, for catch-up verification
  ShardLog* log_ = nullptr;
  tier::state::MemStore mem_;               // the state when there is no log
  const tier::state::StateView* view_ = nullptr;
  tier::crypto::Digest256 head_{};
  std::deque<CommittedResult> committed_;
  CommitHook on_commit_;
  void record(CommittedResult cr);
  // Hand the log's legacy head (and a lookup of its entries) to the replica.
  void use_legacy_head();
  bool persist_ok_ = true;
  const char* halt_reason_ = "";
  std::unique_ptr<PbftReplica> replica_;  // constructed last; its hooks capture this
};

}  // namespace tier::consensus
