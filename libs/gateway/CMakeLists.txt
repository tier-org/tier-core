# Client<->tierd gateway protocol: pure message codec, shared by tierd
# (apps/node, server side) and the `tier` client (apps/tier). No transport, no
# state. codec is PUBLIC transitively via the impl; the public header needs only
# tier::crypto::Byte, so link crypto PUBLIC and codec PRIVATE.
add_library(tier_gateway STATIC
  src/protocol.cpp)
add_library(tier::gateway ALIAS tier_gateway)

target_include_directories(tier_gateway PUBLIC include)
target_link_libraries(tier_gateway
  PUBLIC tier::options tier::crypto
  PRIVATE tier::codec)
