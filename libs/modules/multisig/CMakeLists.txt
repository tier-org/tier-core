# Foundation multisig module (M1): the first state module, custodian of the
# genesis emission. Pure transition behind the libs/state Module interface -
# threshold approval of a spend, emitting an authorize-spend output. No I/O; the
# signature check is a pure function folded under consensus. See
# docs-internal/stateful-modules-shards-design.md.
add_library(tier_module_multisig STATIC
  src/multisig.cpp)
add_library(tier::module_multisig ALIAS tier_module_multisig)

target_include_directories(tier_module_multisig PUBLIC include)
target_link_libraries(tier_module_multisig
  PUBLIC tier::state tier::codec tier::crypto)
