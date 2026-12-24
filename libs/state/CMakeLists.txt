# Stateful module substrate: the module-agnostic half of the shard/consensus
# layer (interface + registry + fold). Pure logic on top of the canonical codec;
# no network, no shard, no consensus yet (those arrive in later phases). Modules
# live in libs/modules/* behind the Module interface. See
# docs-internal/stateful-modules-shards-design.md.
add_library(tier_state STATIC
  src/registry.cpp
  src/instance.cpp
  src/kv.cpp
  src/commitment.cpp)
add_library(tier::state ALIAS tier_state)

target_include_directories(tier_state PUBLIC include)
target_link_libraries(tier_state
  PUBLIC tier::codec tier::crypto)
