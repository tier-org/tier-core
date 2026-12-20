# `tier`: the user-side client (messenger now, wallet next). It keeps the user's
# identity encrypted in ~/.tier, signs and seals everything itself, and talks to
# the network only through the local tierd gateway socket. The core is a library
# so tests can drive it against an in-process gateway.
add_library(tier_client_core STATIC
  src/paths.cpp
  src/keyring.cpp
  src/gateway_client.cpp
  src/session.cpp
  src/wallet.cpp)
add_library(tier::client_core ALIAS tier_client_core)
target_include_directories(tier_client_core PUBLIC src)
target_link_libraries(tier_client_core
  PUBLIC tier::gateway tier::keystore tier::msg tier::app tier::ledger
         tier::codec tier::wallet_store tier::module_multisig tier::crypto
         tier::core tier::options)

add_executable(tier src/main.cpp)
target_link_libraries(tier PRIVATE tier::client_core tier::options)

include(GNUInstallDirs)
install(TARGETS tier RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
