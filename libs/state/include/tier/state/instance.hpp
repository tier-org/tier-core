#pragma once

#include <vector>

#include "tier/crypto/primitives.hpp"
#include "tier/state/kv.hpp"
#include "tier/state/module.hpp"

namespace tier::state {

// A single live module instance held in memory: its module, its key-value
// state and the head of its commitment chain. This is the pure fold
// `state' = state + apply(state, request).writes` with reject handling, and
// nothing more - no persistence, no ordering, no consensus. Tests and fuzzers
// drive it directly; the shard runs the same fold over its durable store.
// The instance borrows the Module for its whole lifetime.
class Instance {
 public:
  // A fresh instance from its creation config (module.init(config)). Throws
  // tier::codec::CodecError on a malformed config.
  Instance(const Module& module, ByteSpan config);

  // Apply the next ordered request. On ok its writes land in the state, the
  // commitment chain advances and the outputs are returned; on reject the
  // state is unchanged and writes/outputs are empty.
  ApplyResult submit(ByteSpan request);

  [[nodiscard]] const StateView& state() const noexcept { return store_; }
  [[nodiscard]] const tier::crypto::Digest256& head() const noexcept {
    return head_;
  }

 private:
  const Module* module_;
  MemStore store_;
  tier::crypto::Digest256 head_{};
};

}  // namespace tier::state
