# Multisig module (v2): on-chain proposals (create/append/open, vote, reject,
# withdraw, stale on rotation) over the KV shard state, with shard-side coin
# selection and execution - it authorizes the transfers itself and settles them
# from the payment committee's certificates. Pure transition behind the
# libs/state Module interface; no I/O. See docs-internal/multisig-v2-design.md.
add_library(tier_module_multisig STATIC
  src/multisig.cpp)
add_library(tier::module_multisig ALIAS tier_module_multisig)

target_include_directories(tier_module_multisig PUBLIC include)
target_link_libraries(tier_module_multisig
  PUBLIC tier::state tier::codec tier::crypto tier::ledger)
