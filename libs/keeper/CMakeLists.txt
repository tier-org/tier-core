# Keepers: storage the network offers on demand (records for a recipient kept
# by the validators that announce the keeper role, rendezvous-replicated). The
# codec, the replica choice, signed access and the SQLite store; the node wires
# it to the network (apps/node keeper_service). See
# docs-internal/multisig-v2-design.md section 4.
add_library(tier_keeper STATIC
  src/keeper.cpp
  src/store.cpp)
add_library(tier::keeper ALIAS tier_keeper)

target_include_directories(tier_keeper PUBLIC include)
target_link_libraries(tier_keeper
  PUBLIC tier::codec tier::crypto tier::core
  PRIVATE tier::sqlite)
