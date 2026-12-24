#pragma once

#include <cstdint>
#include <vector>

#include "tier/crypto/primitives.hpp"  // Digest256
#include "tier/state/kv.hpp"

// Stateful module substrate (libs/state): the module-agnostic half of the
// shard/consensus layer. A module is a pure deterministic transition function;
// the substrate owns ordering, consensus, persistence and replication. See
// docs-internal/stateful-modules-shards-design.md sections 3-4.
//
// This header is the contract alone - no I/O, no shard, no consensus - so a
// module and the fold over an ordered request log are unit-testable and
// fuzzable in isolation (M0). Consensus (M2) later feeds the same fold.
namespace tier::state {

// A cross-layer effect emitted by a module transition, to be enacted at the
// ledger/fast-path boundary once the owning shard quorum-certifies the result.
// The substrate stays module-agnostic: it carries an opaque type tag plus an
// opaque payload that the consuming layer decodes. The first concrete effect
// (M3) authorizes spending a coin owned by the module instance's MDA.
struct Output {
  std::uint16_t type = 0;
  std::vector<Byte> payload;
};

// The result of applying one request to a module instance's state. Pure and
// deterministic: byte-identical on every shard replica. On reject, `ok ==
// false` and `writes`/`outputs` are empty; the state is unchanged.
struct ApplyResult {
  bool ok = false;
  WriteSet writes;              // the keys this request changed (only when ok)
  std::vector<Output> outputs;  // effects, only when ok
};

// A state module: a pure, deterministic transition with no I/O, wall-clock or
// randomness. Determinism is physical, not by convention - identical input folds
// to identical state on every replica, which is what lets a shard replicate by
// re-folding the consensus-ordered log.
//
// The state is a key-value map (kv.hpp): apply() reads what it needs from the
// view and returns the keys it changed, so a request costs what it touches,
// never the size of the whole state.
//
// Contract: neither init() nor apply() may propagate exceptions for adversarial
// *input* - a malformed config or request is a clean reject (apply returns
// ok=false; init throws only tier::codec::CodecError, caught at the substrate
// boundary where an instance is created, never during the fold). A module must
// catch its own decode errors inside apply() so every replica folds a bad
// request identically.
class Module {
 public:
  Module() = default;
  Module(const Module&) = delete;
  Module& operator=(const Module&) = delete;
  Module(Module&&) = delete;
  Module& operator=(Module&&) = delete;
  virtual ~Module() = default;

  // Stable per-type registry tag (the hardcoded set, like app-handlers).
  [[nodiscard]] virtual std::uint16_t type_tag() const noexcept = 0;

  // The initial state of a fresh instance, as writes into an empty state.
  // Throws tier::codec::CodecError on a malformed config (caught where the
  // instance is created, outside the fold).
  [[nodiscard]] virtual WriteSet init(ByteSpan config) const = 0;

  // Apply one ordered request to `state`. MUST be deterministic and free of
  // side effects, and MUST NOT propagate exceptions: a malformed request or a
  // rule violation returns ApplyResult{ok=false}.
  [[nodiscard]] virtual ApplyResult apply(const StateView& state,
                                          ByteSpan request) const = 0;
};

// The chain of result commitments a shard certifies (multisig-v2-design.md
// section 2): c_0 binds the initial state, and c_n binds c_{n-1}, the request
// and exactly what it changed and emitted. Replicas that agree on the log agree
// on every c_n, and computing one costs the size of the change, not the state.
[[nodiscard]] tier::crypto::Digest256 genesis_commitment(const WriteSet& init);
[[nodiscard]] tier::crypto::Digest256 next_commitment(
    const tier::crypto::Digest256& prev, ByteSpan request, const WriteSet& writes,
    const std::vector<Output>& outputs);

}  // namespace tier::state
