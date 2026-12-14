#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/consensus/pbft.hpp"
#include "tier/consensus/shard_log.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/state/instance.hpp"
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

// The result commitment a shard certifies for a request: a digest binding the
// post-apply state and the emitted outputs. Deterministic across replicas.
[[nodiscard]] tier::crypto::Digest256 result_commitment(
    ByteSpan state, const std::vector<tier::state::Output>& outputs);

class Shard {
 public:
  using Clock = PbftReplica::Clock;
  using SendFn = PbftReplica::SendFn;

  // Write a state snapshot every this many commits by default (bounds replay
  // work without snapshotting on every money operation).
  static constexpr std::uint32_t kDefaultSnapshotInterval = 128;

  // Builds the instance and wires a PBFT replica over it. `module`, `signer` and
  // anything `send` captures must outlive the shard, as must `log` when non-null.
  //
  // When `log` is non-null the committed log is made durable there (design
  // section 4): on construction the shard RECOVERS from it - loads the latest
  // snapshot, re-applies the log tail, and resumes ordering at the next seq - so
  // a restarted replica continues exactly where it stopped. An empty log (or a
  // null one) starts fresh from `config`. Recovery re-checks each entry's result
  // commitment against the re-folded state and throws std::runtime_error on a
  // divergence (a corrupt or tampered log), rather than run on a wrong state.
  // A malformed `config` throws tier::codec::CodecError, as instance creation
  // does.
  Shard(const tier::state::Module& module, ByteSpan config,
        tier::codec::CommitteeVersion committee, std::uint16_t self_index,
        const tier::crypto::Ed25519Signer& signer, PbftConfig cfg, SendFn send,
        ShardLog* log = nullptr,
        std::uint32_t snapshot_interval = kDefaultSnapshotInterval);

  Shard(const Shard&) = delete;
  Shard& operator=(const Shard&) = delete;
  Shard(Shard&&) = delete;
  Shard& operator=(Shard&&) = delete;
  ~Shard() = default;

  void submit(Clock::time_point now, ByteSpan request) {
    replica_->submit(now, request);
  }
  void tick(Clock::time_point now) { replica_->tick(now); }
  bool handle(Clock::time_point now, std::uint16_t from, ByteSpan msg) {
    return replica_->handle(now, from, msg);
  }

  [[nodiscard]] ByteSpan state() const { return instance_.state(); }
  [[nodiscard]] std::uint64_t last_committed_seq() const {
    return replica_->last_committed_seq();
  }
  // Committed results produced SINCE this shard was opened (an in-process
  // record for tests/observability). The durable, restart-surviving truth is
  // the log plus the folded state(); a module's retained decisions live in
  // state(), not here, so recovery does not repopulate this.
  [[nodiscard]] const std::vector<CommittedResult>& committed() const noexcept {
    return committed_;
  }
  // False once a durable append or snapshot has failed: the shard's state is no
  // longer known to be persisted, so the owner should stop rather than keep
  // ordering money it cannot recover. Always true when no log is attached.
  [[nodiscard]] bool persist_ok() const noexcept { return persist_ok_; }
  // Write a snapshot at the current committed seq now (e.g. at a clean
  // shutdown). No-op without a log. Returns false on a storage failure.
  bool checkpoint();

  // --- Catch-up (design section 6) -----------------------------------------

  // Encode a SyncRequest for the entries this replica is missing: everything
  // after last_committed_seq(), up to `max` (capped at kSyncMaxEntries). Send it
  // to any committee peer; feed its reply to apply_sync().
  [[nodiscard]] std::vector<Byte> sync_request(std::size_t max) const;

  // Answer a peer's SyncRequest from the durable log: the contiguous committed
  // run it asked for, encoded as a SyncResponse. Returns empty when there is no
  // log to serve from, the request does not parse, it names a different
  // committee, or there is nothing past its after_seq.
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
  // Starting point recovered from the log (or a fresh init): the folded state
  // and the last committed seq it reflects.
  struct Recovery {
    std::vector<Byte> state;
    std::uint64_t committed_seq = 0;
  };
  // Load snapshot + replay the log tail (pure folds), verifying each entry's
  // result commitment. Throws std::runtime_error on divergence.
  static Recovery recover(const tier::state::Module& module, ByteSpan config,
                          ShardLog* log);
  // Delegated-to ctor: builds from an already-recovered starting state.
  Shard(const tier::state::Module& module, Recovery rec,
        tier::codec::CommitteeVersion committee, std::uint16_t self_index,
        const tier::crypto::Ed25519Signer& signer, PbftConfig cfg, SendFn send,
        ShardLog* log, std::uint32_t snapshot_interval);

  const tier::state::Module* module_;
  tier::state::Instance instance_;
  tier::codec::CommitteeVersion committee_;  // copy, for catch-up verification
  std::vector<CommittedResult> committed_;
  ShardLog* log_ = nullptr;
  std::uint32_t snapshot_interval_ = kDefaultSnapshotInterval;
  std::uint32_t since_snapshot_ = 0;
  bool persist_ok_ = true;
  std::unique_ptr<PbftReplica> replica_;  // constructed last; its hooks capture this
};

}  // namespace tier::consensus
