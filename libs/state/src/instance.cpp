#include "tier/state/instance.hpp"

namespace tier::state {

Instance::Instance(const Module& module, ByteSpan config) : module_(&module) {
  const WriteSet init = module.init(config);
  store_.apply(init);
  head_ = genesis_commitment(init);
}

ApplyResult Instance::submit(ByteSpan request) {
  ApplyResult r = module_->apply(store_, request);
  if (!r.ok) {
    r.writes.clear();
    r.outputs.clear();
    return r;
  }
  head_ = next_commitment(head_, request, r.writes, r.outputs);
  store_.apply(r.writes);
  return r;
}

}  // namespace tier::state
