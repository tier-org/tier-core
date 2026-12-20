#pragma once

#include <cstdint>
#include <vector>

#include "tier/codec/defs.hpp"  // Byte, ByteSpan

// Stateful module substrate (libs/state): the module-agnostic half of the
// shard/consensus layer. A module is a pure deterministic transition function;
// the substrate owns ordering, consensus, persistence and replication. See
// docs-internal/stateful-modules-shards-design.md sections 3-4.
//
// This header is the contract alone - no I/O, no shard, no consensus - so a
// module and the fold over an ordered request log are unit-testable and
// fuzzable in isolation (M0). Consensus (M2) later feeds the same fold.
namespace tier::state {

using tier::codec::Byte;
using tier::codec::ByteSpan;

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
// deterministic: byte-identical on every shard replica. On reject, `ok == false`,
// `state` holds the prior state unchanged, and `outputs` is empty.
struct ApplyResult {
  bool ok = false;
  std::vector<Byte> state;      // next full state snapshot (prior state if reject)
  std::vector<Output> outputs;  // effects, only when ok
};

// A state module: a pure, deterministic transition with no I/O, wall-clock or
// randomness. Determinism is physical, not by convention - identical input folds
// to identical state on every replica, which is what lets a shard replicate by
// re-folding the consensus-ordered log.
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
  virtual ~Module() = default;

  // Stable per-type registry tag (the hardcoded set, like app-handlers).
  [[nodiscard]] virtual std::uint16_t type_tag() const noexcept = 0;

  // Build the initial state of a fresh instance from its creation config.
  // Throws tier::codec::CodecError on a malformed config (caught where the
  // instance is created, outside the fold).
  [[nodiscard]] virtual std::vector<Byte> init(ByteSpan config) const = 0;

  // Apply one ordered request to `state`. MUST be deterministic and free of
  // side effects, and MUST NOT propagate exceptions: a malformed request or a
  // rule violation returns ApplyResult{ok=false, state=<unchanged>, {}}.
  [[nodiscard]] virtual ApplyResult apply(ByteSpan state,
                                          ByteSpan request) const = 0;
};

}  // namespace tier::state
