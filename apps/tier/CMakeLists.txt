# `tier`: the user-side client (messenger and wallet). It keeps the user's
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
         tier::codec tier::wallet_store tier::module_multisig tier::module_instruments
         tier::keeper tier::crypto
         tier::core tier::options)

add_executable(tier src/main.cpp)
target_link_libraries(tier PRIVATE tier::client_core tier::options)
# `tier messenger`: the TUI (FTXUI) over the gateway session, present when the
# messenger UI library is built (TIER_MESSENGER=ON, the default).
if(TARGET tier::messenger_ui)
  target_sources(tier PRIVATE src/messenger_transport.cpp)
  target_link_libraries(tier PRIVATE tier::messenger_ui tier::messenger_core)
  target_compile_definitions(tier PRIVATE TIER_WITH_TUI=1)
endif()

include(GNUInstallDirs)
install(TARGETS tier RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
