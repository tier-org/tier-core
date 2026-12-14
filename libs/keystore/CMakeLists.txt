# Passphrase-encrypted Ed25519 seed store, shared by the wallet and messenger
# clients. Pure (seed, passphrase) <-> bytes; the runtime unlock policy lives in
# the clients. crypto is PUBLIC only transitively via the impl; the public
# header needs tier::crypto types (Ed25519Seed/PublicKey), so link it PUBLIC.
add_library(tier_keystore STATIC
  src/keystore.cpp)
add_library(tier::keystore ALIAS tier_keystore)

target_include_directories(tier_keystore PUBLIC include)
target_link_libraries(tier_keystore
  PUBLIC tier::options tier::crypto)
