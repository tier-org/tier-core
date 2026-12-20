# The messenger: an interactive TUI over a pluggable Transport. The core (store
# + legacy admin-socket client) is a library so it can be unit tested without
# the terminal UI; tier_messenger_ui adds the FTXUI front end and is shared by
# the legacy tier-messenger binary (admin socket) and `tier messenger` (tierd
# gateway, apps/tier). Built only when TIER_MESSENGER=ON (see the top-level
# CMakeLists); depends on the vendored SQLite and FTXUI.
find_package(Threads REQUIRED)
add_library(tier_messenger_core STATIC
  src/store.cpp
  src/node_client.cpp
  src/admin_transport.cpp)
add_library(tier::messenger_core ALIAS tier_messenger_core)
target_include_directories(tier_messenger_core PUBLIC src)
target_link_libraries(tier_messenger_core
  PUBLIC tier::core tier::app tier::sqlite tier::options Threads::Threads
  PRIVATE tier::crypto)

add_library(tier_messenger_ui STATIC src/ui.cpp)
add_library(tier::messenger_ui ALIAS tier_messenger_ui)
target_link_libraries(tier_messenger_ui
  PUBLIC tier::messenger_core tier::options
  PRIVATE ftxui::component ftxui::dom ftxui::screen)

add_executable(tier-messenger src/main.cpp)
target_link_libraries(tier-messenger
  PRIVATE tier::messenger_ui tier::messenger_core tier::options)

include(GNUInstallDirs)
install(TARGETS tier-messenger RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
