add_executable(tierd src/main.cpp src/shard_service.cpp src/mailbox.cpp
  src/gateway_server.cpp src/transfer_proxy.cpp src/keeper_service.cpp)
target_link_libraries(tierd PRIVATE tier::net tier::app tier::ledger tier::crypto
  tier::consensus tier::module_multisig tier::module_system tier::keeper tier::state tier::gateway tier::sqlite
  tier::options)

include(GNUInstallDirs)
install(TARGETS tierd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
