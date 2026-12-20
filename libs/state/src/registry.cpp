#include "tier/state/registry.hpp"

#include <stdexcept>
#include <utility>

namespace tier::state {

void ModuleRegistry::register_module(std::unique_ptr<Module> module) {
  if (!module) {
    throw std::logic_error("ModuleRegistry: null module");
  }
  const std::uint16_t tag = module->type_tag();
  auto [it, inserted] = by_tag_.emplace(tag, std::move(module));
  (void)it;
  if (!inserted) {
    throw std::logic_error("ModuleRegistry: duplicate module type_tag");
  }
}

const Module* ModuleRegistry::find(std::uint16_t type_tag) const noexcept {
  const auto it = by_tag_.find(type_tag);
  return it == by_tag_.end() ? nullptr : it->second.get();
}

}  // namespace tier::state
