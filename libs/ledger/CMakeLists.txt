# Owned-object payment layer: coin/transfer protocol, quorum certificates, the
# owned-object store. Builds on the canonical codec. Pure protocol logic here;
# the durable store (LMDB) sits behind an interface. See payments-v0-design.md.
add_library(tier_ledger STATIC
  src/quorum.cpp
  src/coin_store.cpp
  src/spend.cpp)
add_library(tier::ledger ALIAS tier_ledger)

target_include_directories(tier_ledger PUBLIC include)
target_link_libraries(tier_ledger
  PUBLIC tier::options tier::codec tier::crypto)
