# The wallet's local SQLite store, shared by tierctl (legacy wallet commands)
# and the `tier` client (tier wallet).
add_library(tier_wallet_store STATIC src/wallet_store.cpp)
add_library(tier::wallet_store ALIAS tier_wallet_store)
target_include_directories(tier_wallet_store PUBLIC src)
target_link_libraries(tier_wallet_store PUBLIC tier::sqlite tier::options)

# tierctl wallet pay: the unconfirmed-spend protocol on that store.
add_library(tier_wallet_pay STATIC src/wallet_pay.cpp)
add_library(tier::wallet_pay ALIAS tier_wallet_pay)
target_include_directories(tier_wallet_pay PUBLIC src)
target_link_libraries(tier_wallet_pay PUBLIC tier::wallet_store tier::ledger tier::codec tier::crypto
                      PRIVATE tier::options)

# tierctl backup / restore: archive format, collection and restore planning.
add_library(tier_backup STATIC src/backup.cpp)
add_library(tier::backup ALIAS tier_backup)
target_include_directories(tier_backup PUBLIC src
                           PRIVATE "${PROJECT_SOURCE_DIR}/apps/node/src")
target_link_libraries(tier_backup PUBLIC tier::crypto
                      PRIVATE tier::sqlite tier::lmdb tier::options)

add_executable(tierctl src/main.cpp)
target_link_libraries(tierctl PRIVATE tier::backup tier::wallet_pay tier::wallet_store tier::net tier::core tier::app tier::msg tier::ledger tier::codec tier::sqlite tier::options)

include(GNUInstallDirs)
install(TARGETS tierctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
