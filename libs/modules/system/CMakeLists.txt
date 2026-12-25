# The system registry shard's module: the multisig registry and the instrument
# registry folded as one module under one log, with the queries and the
# transfer authority of both. See docs-internal/stateful-modules-shards-design.md
# section 7.1.
add_library(tier_module_system STATIC
  src/system.cpp)
add_library(tier::module_system ALIAS tier_module_system)

target_include_directories(tier_module_system PUBLIC include)
target_link_libraries(tier_module_system
  PUBLIC tier::module_instruments tier::module_multisig tier::state tier::codec
         tier::crypto tier::ledger)
