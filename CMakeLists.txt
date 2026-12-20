cmake_minimum_required(VERSION 3.25)

# A release build gets its version from the release tag via
# TIER_VERSION_OVERRIDE. Local builds derive a development version from the
# nearest Git tag.
set(TIER_VERSION_OVERRIDE "" CACHE STRING "Explicit version to embed in Tier binaries")
if(TIER_VERSION_OVERRIDE)
  set(_tier_version "${TIER_VERSION_OVERRIDE}")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
  execute_process(
    COMMAND git describe --tags --match "v[0-9]*" --long --dirty
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    RESULT_VARIABLE _git_describe_result
    OUTPUT_VARIABLE _git_describe
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
  if(NOT _git_describe_result EQUAL 0)
    message(FATAL_ERROR
      "Cannot determine version: no reachable vX.Y.Z tag. "
      "Pass -DTIER_VERSION_OVERRIDE=X.Y.Z")
  endif()
  if(_git_describe MATCHES "^v([0-9]+\\.[0-9]+\\.[0-9]+)-0-g[0-9a-f]+$")
    set(_tier_version "${CMAKE_MATCH_1}")
  elseif(_git_describe MATCHES "^v([0-9]+\\.[0-9]+\\.[0-9]+)-([0-9]+)-g([0-9a-f]+)(-dirty)?$")
    set(_tier_version "${CMAKE_MATCH_1}-dev.${CMAKE_MATCH_2}+g${CMAKE_MATCH_3}")
    if(CMAKE_MATCH_4)
      string(APPEND _tier_version ".dirty")
    endif()
  else()
    message(FATAL_ERROR "Cannot parse Git version description: '${_git_describe}'")
  endif()
else()
  message(FATAL_ERROR
    "Cannot determine version without Git metadata. "
    "Pass -DTIER_VERSION_OVERRIDE=X.Y.Z")
endif()

if(NOT _tier_version MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$")
  message(FATAL_ERROR "Invalid Tier version '${_tier_version}'")
endif()
set(TIER_VERSION "${_tier_version}")
string(REGEX MATCH "^[0-9]+\\.[0-9]+\\.[0-9]+" TIER_PROJECT_VERSION "${TIER_VERSION}")
project(tier-core LANGUAGES C CXX VERSION ${TIER_PROJECT_VERSION})

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(TIER_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" ON)
option(TIER_WERROR "Treat warnings as errors" ON)
option(TIER_FUZZ "Build libFuzzer targets (requires Clang)" OFF)

# Single statically-linked node binary; vendored deps build static too.
set(BUILD_SHARED_LIBS OFF CACHE BOOL "Build shared libraries" FORCE)

# Directories created implicitly by install() must be world-readable (0755),
# independent of the build user's umask; otherwise the packaged /usr, /etc, ...
# inherit a restrictive mode that would be wrong in the .deb.
set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE
    GROUP_READ GROUP_EXECUTE
    WORLD_READ WORLD_EXECUTE)

include(cmake/CompilerOptions.cmake)
include(cmake/Sanitizers.cmake)

# Vendored dependencies (configured, then built uninstrumented). Added after the
# Tier interface targets so sanitizer/warning flags on tier::options never reach
# third-party code.
include(cmake/Openssl.cmake)
include(cmake/Ngtcp2.cmake)
include(cmake/Lmdb.cmake)

enable_testing()

add_subdirectory(libs/core)
add_subdirectory(libs/crypto)
add_subdirectory(libs/keystore)
add_subdirectory(libs/codec)
add_subdirectory(libs/gateway)
add_subdirectory(libs/ledger)
add_subdirectory(libs/state)
add_subdirectory(libs/modules/multisig)
add_subdirectory(libs/consensus)
add_subdirectory(libs/msg)
add_subdirectory(libs/app)
add_subdirectory(libs/net)
# SQLite (vendored amalgamation, always present - not a submodule). Built
# unconditionally because tierctl's wallet uses it for its local store; the
# messenger uses it too.
add_subdirectory(vendor/sqlite)
add_subdirectory(apps/node)
add_subdirectory(apps/cli)
add_subdirectory(apps/vanity)
add_subdirectory(apps/agent)
# tier-messenger: an interactive TUI client (FTXUI) with a local SQLite store.
# Built and packaged by default, like tierd and tierctl; it needs the vendored
# FTXUI (a submodule) and SQLite. CI and the release both check out submodules
# recursively, so this builds everywhere. Set -DTIER_MESSENGER=OFF to skip it
# (e.g. a minimal node-only build with no FTXUI).
option(TIER_MESSENGER "Build the tier-messenger TUI client" ON)
if(TIER_MESSENGER)
  if(NOT EXISTS "${CMAKE_SOURCE_DIR}/vendor/ftxui/CMakeLists.txt")
    message(FATAL_ERROR
      "TIER_MESSENGER is ON but vendor/ftxui is empty; run "
      "`git submodule update --init vendor/ftxui` (or configure with "
      "-DTIER_MESSENGER=OFF for a node-only build)")
  endif()
  set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
  set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
  add_subdirectory(vendor/ftxui)
  add_subdirectory(apps/messenger)
endif()

# tier: the user-side client (messenger/wallet) over the tierd gateway socket.
# After the messenger block: with TIER_MESSENGER=ON it embeds the TUI
# (`tier messenger`) from tier::messenger_ui; without it, the CLI is built
# without that subcommand.
add_subdirectory(apps/tier)

add_subdirectory(tests)

if(TIER_FUZZ)
  add_subdirectory(fuzz)
endif()

# Install rules + CPack DEB packaging (used by `cpack -G DEB` after a Release
# build; harmless for development builds).
include(cmake/Packaging.cmake)
