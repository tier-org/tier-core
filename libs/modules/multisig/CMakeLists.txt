# Multisig: the registry (signer sets, executors) as a pure transition behind
# the libs/state Module interface, the spend authorization validators check
# (verify_spend: intents, slots, markers, approvals), and the coordination
# parcels the signers' wallets exchange. No I/O. See
# docs-internal/multisig-v2-design.md.
add_library(tier_module_multisig STATIC
  src/multisig.cpp)
add_library(tier::module_multisig ALIAS tier_module_multisig)

target_include_directories(tier_module_multisig PUBLIC include)
target_link_libraries(tier_module_multisig
  PUBLIC tier::state tier::codec tier::crypto tier::ledger)
