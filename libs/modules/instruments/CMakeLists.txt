# Instrument registry: every asset (TIER and created tokens) with its decimals,
# supply, authorities, freezes and mints, as a pure transition folded by the
# system registry shard, plus the asset rules validators apply to transfers
# (mint markers, freezes, pauses, seizures). No I/O. See
# docs-internal/stateful-modules-shards-design.md section 7.1.
add_library(tier_module_instruments STATIC
  src/instruments.cpp)
add_library(tier::module_instruments ALIAS tier_module_instruments)

target_include_directories(tier_module_instruments PUBLIC include)
target_link_libraries(tier_module_instruments
  PUBLIC tier::module_multisig tier::state tier::codec tier::crypto tier::ledger)
