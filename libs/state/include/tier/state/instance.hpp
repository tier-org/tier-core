#pragma once

#include <vector>

#include "tier/state/module.hpp"

namespace tier::state {

// A single live module instance: its module plus the current folded state. This
// is the pure fold `state' = apply(state, request)` with reject handling, and
// nothing more - no persistence, no ordering, no consensus.
//
// In M0 the caller supplies the request order (tests, an in-memory log); M2's
// shard consensus will drive the exact same submit() with the consensus-ordered
// sequence, so the state machine proven here is the state machine that runs
// under consensus. The instance borrows the Module (owned by the registry) for
// its whole lifetime.
class Instance {
 public:
  Instance(const Module& module, std::vector<Byte> state) noexcept
      : module_(&module), state_(std::move(state)) {}

  // Create a fresh instance from its creation config (module.init(config)).
  // Throws tier::codec::CodecError on a malformed config.
  static Instance create(const Module& module, ByteSpan config) {
    return Instance(module, module.init(config));
  }

  // Apply the next ordered request. On ok the state advances and the emitted
  // outputs are returned; on reject the state is unchanged and outputs empty.
  ApplyResult submit(ByteSpan request);

  [[nodiscard]] ByteSpan state() const noexcept {
    return ByteSpan(state_.data(), state_.size());
  }

 private:
  const Module* module_;
  std::vector<Byte> state_;
};

}  // namespace tier::state
