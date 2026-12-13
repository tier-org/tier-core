#pragma once

#include <cstdint>
#include <memory>
#include <unordered_map>

#include "tier/state/module.hpp"

namespace tier::state {

// Hardcoded `type_tag -> Module` table, built once at startup (same pattern as
// the app-handler dispatcher in apps/node/src/main.cpp). Owns the module
// instances. Module logic is consensus-critical and versioned, so the set is
// fixed in the binary, not loaded dynamically (stateful-modules-shards-design.md
// section 3).
class ModuleRegistry {
 public:
  // Register a module, keyed by its own type_tag(). A duplicate tag is a build
  // wiring error, not a runtime condition: throws std::logic_error.
  void register_module(std::unique_ptr<Module> module);

  // The module for `type_tag`, or nullptr if none is registered.
  [[nodiscard]] const Module* find(std::uint16_t type_tag) const noexcept;

  [[nodiscard]] std::size_t size() const noexcept { return by_tag_.size(); }

 private:
  std::unordered_map<std::uint16_t, std::unique_ptr<Module>> by_tag_;
};

}  // namespace tier::state
