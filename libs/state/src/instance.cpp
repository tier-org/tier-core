#include "tier/state/instance.hpp"

#include <utility>

namespace tier::state {

ApplyResult Instance::submit(ByteSpan request) {
  ApplyResult r = module_->apply(state(), request);
  if (r.ok) {
    state_ = r.state;
  } else {
    // Keep the caller's invariant that r.state is the authoritative current
    // state regardless of outcome, without trusting the module to echo it.
    r.state = state_;
    r.outputs.clear();
  }
  return r;
}

}  // namespace tier::state
