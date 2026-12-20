# The wallet's local SQLite store, shared by tierctl (legacy wallet commands)
# and the `tier` client (tier wallet).
add_library(tier_wallet_store STATIC src/wallet_store.cpp)
add_library(tier::wallet_store ALIAS tier_wallet_store)
target_include_directories(tier_wallet_store PUBLIC src)
target_link_libraries(tier_wallet_store PUBLIC tier::sqlite tier::options)

add_executable(tierctl src/main.cpp)
target_link_libraries(tierctl PRIVATE tier::wallet_store tier::net tier::core tier::app tier::msg tier::ledger tier::codec tier::module_multisig tier::sqlite tier::options)

include(GNUInstallDirs)
install(TARGETS tierctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
