# The messenger UI used by `tier messenger` (apps/tier): an FTXUI terminal
# interface over a pluggable Transport (src/transport.hpp), with a local SQLite
# store. The store is its own library so it can be unit tested without the
# terminal UI. Built only when TIER_MESSENGER=ON (see the top-level
# CMakeLists); depends on the vendored SQLite and FTXUI.
find_package(Threads REQUIRED)
add_library(tier_messenger_core STATIC src/store.cpp)
add_library(tier::messenger_core ALIAS tier_messenger_core)
target_include_directories(tier_messenger_core PUBLIC src)
target_link_libraries(tier_messenger_core
  PUBLIC tier::core tier::app tier::sqlite tier::options
  PRIVATE tier::crypto)

add_library(tier_messenger_ui STATIC src/ui.cpp)
add_library(tier::messenger_ui ALIAS tier_messenger_ui)
target_link_libraries(tier_messenger_ui
  PUBLIC tier::messenger_core tier::options
  PRIVATE ftxui::component ftxui::dom ftxui::screen Threads::Threads)
