#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/consensus/pbft.hpp"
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

  // Builds the instance from `config` (may throw tier::codec::CodecError on a
  // malformed config, as instance creation does) and wires a PBFT replica over
  // it. `module`, `signer` and anything `send` captures must outlive the shard.
  Shard(const tier::state::Module& module, ByteSpan config,
        tier::codec::CommitteeVersion committee, std::uint16_t self_index,
        const tier::crypto::Ed25519Signer& signer, PbftConfig cfg, SendFn send);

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
  [[nodiscard]] const std::vector<CommittedResult>& committed() const noexcept {
    return committed_;
  }
  [[nodiscard]] const PbftReplica& replica() const noexcept { return *replica_; }
  [[nodiscard]] PbftReplica& replica() noexcept { return *replica_; }

 private:
  const tier::state::Module* module_;
  tier::state::Instance instance_;
  std::vector<CommittedResult> committed_;
  std::unique_ptr<PbftReplica> replica_;  // constructed last; its hooks capture this
};

}  // namespace tier::consensus
