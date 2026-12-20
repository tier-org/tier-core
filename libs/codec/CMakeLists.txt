# Canonical binary codec for signed/stored objects (money now; module state
# later). Pure format and hashing: no network, no storage. libs/ledger and
# libs/state build on it. crypto is PUBLIC because the public headers use
# tier::crypto types (Digest256, Ed25519PublicKey) and the hash.
add_library(tier_codec STATIC
  src/encoder.cpp
  src/decoder.cpp
  src/hash.cpp
  src/committee.cpp
  src/coin.cpp
  src/vote.cpp
  src/certificate.cpp
  src/transfer.cpp)
add_library(tier::codec ALIAS tier_codec)

target_include_directories(tier_codec PUBLIC include)
target_link_libraries(tier_codec
  PUBLIC tier::options tier::crypto)
