add_executable(tierctl src/main.cpp src/wallet_store.cpp)
target_link_libraries(tierctl PRIVATE tier::net tier::core tier::app tier::msg tier::ledger tier::codec tier::module_multisig tier::sqlite tier::options)

include(GNUInstallDirs)
install(TARGETS tierctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
