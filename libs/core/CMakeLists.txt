# Bake the per-network policy files (top-level networks/) into a generated
# header. The files are the single source of truth; the binary never reads them
# at runtime. CONFIGURE_DEPENDS re-globs when a network file is added or removed.
set(TIER_NETWORKS_DIR "${CMAKE_SOURCE_DIR}/networks")
file(GLOB TIER_NETWORK_FILES CONFIGURE_DEPENDS "${TIER_NETWORKS_DIR}/*")
set(TIER_NETWORK_ENTRIES "")
# file(STRINGS) does not make CMake watch a file: without this an edit to a
# policy file (not an add or remove) left the generated table stale.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${TIER_NETWORK_FILES})
foreach(_net_file ${TIER_NETWORK_FILES})
  get_filename_component(_net_name "${_net_file}" NAME)
  # Only policy files are network names; skip the directory's own README.
  if(_net_name MATCHES "\\.")
    continue()
  endif()
  if(NOT _net_name MATCHES "^[a-z0-9-]+$")
    message(FATAL_ERROR "networks/: invalid network name '${_net_name}' (expected [a-z0-9-])")
  endif()
  set(_net_range "")
  set(_net_witnesses "")
  file(STRINGS "${_net_file}" _net_lines)
  foreach(_line ${_net_lines})
    if(_line MATCHES "^[ \t]*version_range[ \t]*=[ \t]*(.*)$")
      set(_net_range "${CMAKE_MATCH_1}")
      string(STRIP "${_net_range}" _net_range)
    elseif(_line MATCHES "^[ \t]*witnesses[ \t]*=[ \t]*(.*)$")
      set(_net_witnesses "${CMAKE_MATCH_1}")
      string(STRIP "${_net_witnesses}" _net_witnesses)
    endif()
  endforeach()
  if(_net_range MATCHES "[\"\\\\]")
    message(FATAL_ERROR "networks/${_net_name}: version_range contains an illegal character")
  endif()
  # The witness allowlist is hex ids, commas and blanks only; its full grammar
  # (64 hex per id) is enforced by parse_witness_list and a build-time test.
  if(NOT _net_witnesses MATCHES "^[0-9a-f, \t]*$")
    message(FATAL_ERROR "networks/${_net_name}: witnesses must be lowercase hex ids separated by commas")
  endif()
  string(APPEND TIER_NETWORK_ENTRIES "    {\"${_net_name}\", \"${_net_range}\", \"${_net_witnesses}\"},\n")
endforeach()
set(TIER_NETWORKS_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
configure_file(networks_table.hpp.in
  "${TIER_NETWORKS_GENERATED_DIR}/tier/core/networks_table.hpp" @ONLY)

add_library(tier_core STATIC
  src/version.cpp
  src/semver.cpp
  src/version_range.cpp
  src/membership.cpp
  src/address.cpp
  src/control.cpp
  src/admin.cpp
  src/swim.cpp
  src/witness.cpp
  src/printable.cpp)
add_library(tier::core ALIAS tier_core)

target_include_directories(tier_core PUBLIC include)
# The generated networks table is an implementation detail of version_range.cpp.
target_include_directories(tier_core PRIVATE "${TIER_NETWORKS_GENERATED_DIR}")
target_link_libraries(tier_core PUBLIC tier::options)
target_compile_definitions(tier_core PRIVATE TIER_VERSION="${TIER_VERSION}")
