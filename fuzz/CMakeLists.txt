if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(WARNING "tier: TIER_FUZZ requires Clang; skipping fuzz targets")
  return()
endif()

# Each decoder of untrusted input gets a libFuzzer target (see the security
# process in the spec). fuzz_frame drives the wire-frame length-prefix decoder
# (tier::net::framing::take_frame), which is header-only, so it needs the net and
# crypto include paths but not the heavy transport library.
add_executable(fuzz_frame fuzz_frame.cpp)
target_link_libraries(fuzz_frame PRIVATE tier::options)
target_include_directories(fuzz_frame PRIVATE
  "${CMAKE_SOURCE_DIR}/libs/net/include"
  "${CMAKE_SOURCE_DIR}/libs/crypto/include")
target_compile_options(fuzz_frame PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_frame PRIVATE -fsanitize=fuzzer)

# Decoder of the canonical object codec (untrusted signed-object bytes). Asserts
# the one-encoding invariant encode(decode(x)) == x on every accepted input.
add_executable(fuzz_codec fuzz_codec.cpp)
target_link_libraries(fuzz_codec PRIVATE tier::codec tier::crypto tier::options)
target_compile_options(fuzz_codec PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_codec PRIVATE -fsanitize=fuzzer)

# Decoder of the membership control message (untrusted peer input).
add_executable(fuzz_membership fuzz_membership.cpp)
target_link_libraries(fuzz_membership PRIVATE tier::core tier::options)
target_compile_options(fuzz_membership PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_membership PRIVATE -fsanitize=fuzzer)

# Decoders of the SWIM probe messages (ping / ack / ping_req).
add_executable(fuzz_control fuzz_control.cpp)
target_link_libraries(fuzz_control PRIVATE tier::core tier::options)
target_compile_options(fuzz_control PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_control PRIVATE -fsanitize=fuzzer)

# Parsers of the version string (gossiped PeerInfo::version) and the version
# range (TIER_VERSION_RANGE) - untrusted / operator input.
add_executable(fuzz_semver fuzz_semver.cpp)
target_link_libraries(fuzz_semver PRIVATE tier::core tier::options)
target_compile_options(fuzz_semver PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_semver PRIVATE -fsanitize=fuzzer)

# Decoders of the sealed application message and the enc_keys announce
# (untrusted peer input, with real signature/decrypt paths behind them).
add_executable(fuzz_sealed fuzz_sealed.cpp)
target_link_libraries(fuzz_sealed PRIVATE tier::msg tier::crypto tier::core tier::options)
target_compile_options(fuzz_sealed PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_sealed PRIVATE -fsanitize=fuzzer)

add_executable(fuzz_presence fuzz_presence.cpp)
target_link_libraries(fuzz_presence PRIVATE tier::msg tier::crypto tier::core tier::options)
target_compile_options(fuzz_presence PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_presence PRIVATE -fsanitize=fuzzer)

# Parser and verifier of validator registry files (untrusted pull requests).
add_executable(fuzz_registration fuzz_registration.cpp)
target_link_libraries(fuzz_registration PRIVATE tier::msg tier::crypto tier::core tier::options)
target_compile_options(fuzz_registration PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_registration PRIVATE -fsanitize=fuzzer)

add_executable(fuzz_user fuzz_user.cpp)
target_link_libraries(fuzz_user PRIVATE tier::msg tier::crypto tier::core tier::options)
target_compile_options(fuzz_user PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_user PRIVATE -fsanitize=fuzzer)

add_executable(fuzz_holepunch fuzz_holepunch.cpp)
target_link_libraries(fuzz_holepunch PRIVATE tier::msg tier::crypto tier::core tier::options)
target_compile_options(fuzz_holepunch PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_holepunch PRIVATE -fsanitize=fuzzer)

# Decoders of the application frame (layer 2, remote-controlled inner plaintext)
# and the admin stream-event push records.
add_executable(fuzz_app fuzz_app.cpp)
target_link_libraries(fuzz_app PRIVATE tier::app tier::core tier::options)
target_compile_options(fuzz_app PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_app PRIVATE -fsanitize=fuzzer)

# Decoders of the PBFT shard-ordering messages (untrusted committee-member input);
# asserts the canonical round-trip on every accepted message.
add_executable(fuzz_pbft fuzz_pbft.cpp)
target_link_libraries(fuzz_pbft PRIVATE tier::consensus tier::codec tier::crypto tier::options)
target_compile_options(fuzz_pbft PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_pbft PRIVATE -fsanitize=fuzzer)

# The shard catch-up sync decoders (a peer's request/response during recovery).
add_executable(fuzz_shard_sync fuzz_shard_sync.cpp)
target_link_libraries(fuzz_shard_sync PRIVATE tier::consensus tier::codec tier::crypto tier::options)
target_compile_options(fuzz_shard_sync PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_shard_sync PRIVATE -fsanitize=fuzzer)

# The multisig registry's requests and records (folded by apply()), its
# queries, the spend authorization every validator decodes (verify_spend), and
# the members' coordination parcels.
add_executable(fuzz_multisig fuzz_multisig.cpp)
target_link_libraries(fuzz_multisig PRIVATE tier::module_multisig tier::state tier::codec tier::crypto tier::options)
target_compile_options(fuzz_multisig PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_multisig PRIVATE -fsanitize=fuzzer)

# The instrument registry's requests, records and queries (folded by apply()
# under the system module), and its asset rules over decoded transfers.
add_executable(fuzz_instruments fuzz_instruments.cpp)
target_link_libraries(fuzz_instruments PRIVATE tier::module_system tier::module_instruments tier::module_multisig tier::state tier::ledger tier::codec tier::crypto tier::options)
target_compile_options(fuzz_instruments PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_instruments PRIVATE -fsanitize=fuzzer)

# Keeper records, signed access, peer frames, pages and sync changes.
add_executable(fuzz_keeper fuzz_keeper.cpp)
target_link_libraries(fuzz_keeper PRIVATE tier::keeper tier::codec tier::crypto tier::options)
target_compile_options(fuzz_keeper PRIVATE -fsanitize=fuzzer)
target_link_options(fuzz_keeper PRIVATE -fsanitize=fuzzer)

# The one list of fuzz targets: every target above. `fuzz_all` builds them and
# fuzz_targets.txt names them for the runner (test/ci/fuzz-targets.sh), so a
# target added here is built and run by CI with no other list to update.
get_property(_tier_fuzz_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
list(FILTER _tier_fuzz_targets INCLUDE REGEX "^fuzz_")
add_custom_target(fuzz_all DEPENDS ${_tier_fuzz_targets})
string(REPLACE ";" "\n" _tier_fuzz_lines "${_tier_fuzz_targets}")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/fuzz_targets.txt" "${_tier_fuzz_lines}\n")
