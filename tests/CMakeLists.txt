add_executable(test_version test_version.cpp)
target_link_libraries(test_version PRIVATE tier::core tier::options)
add_test(NAME version COMMAND test_version)

add_executable(test_identity test_identity.cpp)
target_link_libraries(test_identity PRIVATE tier::crypto tier::options)
add_test(NAME identity COMMAND test_identity)

add_executable(test_crypto_primitives test_crypto_primitives.cpp)
target_link_libraries(test_crypto_primitives PRIVATE tier::crypto tier::options)
add_test(NAME crypto_primitives COMMAND test_crypto_primitives)

add_executable(test_keystore test_keystore.cpp)
target_link_libraries(test_keystore PRIVATE tier::keystore tier::crypto tier::options)
add_test(NAME keystore COMMAND test_keystore)

add_executable(test_gateway_protocol test_gateway_protocol.cpp)
target_link_libraries(test_gateway_protocol PRIVATE tier::gateway tier::options)
add_test(NAME gateway_protocol COMMAND test_gateway_protocol)

add_executable(test_mailbox test_mailbox.cpp "${CMAKE_SOURCE_DIR}/apps/node/src/mailbox.cpp")
target_include_directories(test_mailbox PRIVATE "${CMAKE_SOURCE_DIR}/apps/node/src")
target_link_libraries(test_mailbox PRIVATE tier::crypto tier::sqlite tier::options)
add_test(NAME mailbox COMMAND test_mailbox)

add_executable(test_gateway_listener test_gateway_listener.cpp)
target_link_libraries(test_gateway_listener PRIVATE tier::net tier::options)
add_test(NAME gateway_listener COMMAND test_gateway_listener)

add_executable(test_thin_relay test_thin_relay.cpp)
target_link_libraries(test_thin_relay PRIVATE tier::net tier::msg tier::crypto tier::options)
add_test(NAME thin_relay COMMAND test_thin_relay)

add_executable(test_gateway_server test_gateway_server.cpp
  "${CMAKE_SOURCE_DIR}/apps/node/src/gateway_server.cpp"
  "${CMAKE_SOURCE_DIR}/apps/node/src/mailbox.cpp")
target_include_directories(test_gateway_server PRIVATE "${CMAKE_SOURCE_DIR}/apps/node/src")
target_link_libraries(test_gateway_server PRIVATE tier::net tier::gateway tier::crypto tier::sqlite tier::options)
add_test(NAME gateway_server COMMAND test_gateway_server)

# apps/tier client core against an in-process gateway: keyring encrypt/unlock,
# envelope wrap/unwrap, and two clients exchanging a sealed message and its
# receipt through tierd's gateway without the node ever opening it.
add_executable(test_tier_client test_tier_client.cpp
  "${CMAKE_SOURCE_DIR}/apps/node/src/gateway_server.cpp"
  "${CMAKE_SOURCE_DIR}/apps/node/src/mailbox.cpp")
target_include_directories(test_tier_client PRIVATE "${CMAKE_SOURCE_DIR}/apps/node/src")
target_link_libraries(test_tier_client PRIVATE tier::client_core tier::net
  tier::gateway tier::crypto tier::sqlite tier::options Threads::Threads)
add_test(NAME tier_client COMMAND test_tier_client)

# `tier messenger` network path (SessionTransport) against an in-process
# gateway; only when the messenger UI library is built.
if(TARGET tier::messenger_core)
  add_executable(test_tier_messenger_transport test_tier_messenger_transport.cpp
    "${CMAKE_SOURCE_DIR}/apps/tier/src/messenger_transport.cpp"
    "${CMAKE_SOURCE_DIR}/apps/node/src/gateway_server.cpp"
    "${CMAKE_SOURCE_DIR}/apps/node/src/mailbox.cpp")
  target_include_directories(test_tier_messenger_transport
    PRIVATE "${CMAKE_SOURCE_DIR}/apps/node/src")
  target_link_libraries(test_tier_messenger_transport PRIVATE tier::client_core
    tier::messenger_core tier::net tier::gateway tier::crypto tier::sqlite
    tier::options Threads::Threads)
  add_test(NAME tier_messenger_transport COMMAND test_tier_messenger_transport)
endif()

# apps/tier wallet logic without a network: genesis ingest, payment planning,
# parcel verification, change, receipt of coins and spending them again.
add_executable(test_tier_wallet test_tier_wallet.cpp)
target_link_libraries(test_tier_wallet PRIVATE tier::client_core tier::options)
add_test(NAME tier_wallet COMMAND test_tier_wallet)

# apps/node TransferProxy against an in-process committee on loopback: quorum
# commit, no-quorum timeout, and the local vote of a member proxy node.
add_executable(test_transfer_proxy test_transfer_proxy.cpp
  "${CMAKE_SOURCE_DIR}/apps/node/src/transfer_proxy.cpp")
target_include_directories(test_transfer_proxy PRIVATE "${CMAKE_SOURCE_DIR}/apps/node/src")
target_link_libraries(test_transfer_proxy PRIVATE tier::net tier::ledger tier::consensus
  tier::codec tier::crypto tier::core tier::options)
add_test(NAME transfer_proxy COMMAND test_transfer_proxy)

add_executable(test_ed25519_strict test_ed25519_strict.cpp)
target_link_libraries(test_ed25519_strict PRIVATE tier::crypto tier::options)
add_test(NAME ed25519_strict COMMAND test_ed25519_strict)

add_executable(test_codec test_codec.cpp)
target_link_libraries(test_codec PRIVATE tier::codec tier::crypto tier::options)
add_test(NAME codec COMMAND test_codec)

add_executable(test_ledger_quorum test_ledger_quorum.cpp)
target_link_libraries(test_ledger_quorum PRIVATE tier::ledger tier::codec tier::crypto tier::options)
add_test(NAME ledger_quorum COMMAND test_ledger_quorum)

add_executable(test_ledger_store test_ledger_store.cpp)
target_link_libraries(test_ledger_store PRIVATE tier::ledger tier::crypto tier::options)
add_test(NAME ledger_store COMMAND test_ledger_store)

add_executable(test_ledger_spend test_ledger_spend.cpp)
target_link_libraries(test_ledger_spend PRIVATE tier::ledger tier::codec tier::crypto tier::options)
add_test(NAME ledger_spend COMMAND test_ledger_spend)

add_executable(test_ledger_lmdb test_ledger_lmdb.cpp)
target_link_libraries(test_ledger_lmdb PRIVATE tier::ledger tier::crypto tier::options)
add_test(NAME ledger_lmdb COMMAND test_ledger_lmdb)

add_executable(test_ledger_integration test_ledger_integration.cpp)
target_link_libraries(test_ledger_integration PRIVATE tier::ledger tier::codec tier::crypto tier::options)
add_test(NAME ledger_integration COMMAND test_ledger_integration)

add_executable(test_ledger_payment_wire test_ledger_payment_wire.cpp)
target_link_libraries(test_ledger_payment_wire PRIVATE tier::ledger tier::codec tier::crypto tier::core tier::options)
add_test(NAME ledger_payment_wire COMMAND test_ledger_payment_wire)

add_executable(test_backup test_backup.cpp)
target_link_libraries(test_backup PRIVATE tier::backup tier::sqlite tier::lmdb tier::options)
add_test(NAME backup COMMAND test_backup)

add_executable(test_ledger_genesis test_ledger_genesis.cpp)
target_link_libraries(test_ledger_genesis PRIVATE tier::ledger tier::codec tier::crypto tier::options)
target_compile_definitions(test_ledger_genesis PRIVATE TIER_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
add_test(NAME ledger_genesis COMMAND test_ledger_genesis)

add_executable(test_ledger_payment_client test_ledger_payment_client.cpp)
target_link_libraries(test_ledger_payment_client PRIVATE tier::ledger tier::codec tier::crypto tier::options)
add_test(NAME ledger_payment_client COMMAND test_ledger_payment_client)

# Stateful module substrate (libs/state) M0: Module contract, registry, fold.
add_executable(test_state_substrate test_state_substrate.cpp)
target_link_libraries(test_state_substrate PRIVATE tier::state tier::codec tier::crypto tier::options)
add_test(NAME state_substrate COMMAND test_state_substrate)

# Multisig module v2 (libs/modules/multisig): proposals, votes, execution.
add_executable(test_multisig_module test_multisig_module.cpp)
target_link_libraries(test_multisig_module PRIVATE tier::module_multisig tier::state tier::ledger tier::consensus tier::net tier::codec tier::crypto tier::options)
add_test(NAME multisig_module COMMAND test_multisig_module)

# Asset registry (libs/modules/assets) under the system registry
# module, and its asset rules in validate_transfer: mints, freezes, pauses,
# seizures, the burn address.
add_executable(test_assets test_assets.cpp)
target_link_libraries(test_assets PRIVATE tier::module_system tier::module_assets tier::module_multisig tier::state tier::ledger tier::codec tier::crypto tier::options)
add_test(NAME assets COMMAND test_assets)

# Keepers: records, placement, signed access, frames, the SQLite store.
add_executable(test_keeper test_keeper.cpp)
target_link_libraries(test_keeper PRIVATE tier::keeper tier::core tier::codec tier::crypto tier::options tier::sqlite)
add_test(NAME keeper COMMAND test_keeper)

# Shard consensus (libs/consensus) M2: minimal PBFT over an in-memory network.
add_executable(test_pbft test_pbft.cpp)
target_link_libraries(test_pbft PRIVATE tier::consensus tier::ledger tier::net tier::codec tier::crypto tier::options)
add_test(NAME pbft COMMAND test_pbft)

# M3/M4 end to end: multisig module under a PBFT shard authorizing an MDA-coin
# spend, accepted by the ledger's validate_transfer.
add_executable(test_shard_multisig_e2e test_shard_multisig_e2e.cpp)
target_link_libraries(test_shard_multisig_e2e PRIVATE tier::consensus tier::module_multisig tier::state tier::ledger tier::codec tier::crypto tier::options)
add_test(NAME shard_multisig_e2e COMMAND test_shard_multisig_e2e)

# Shard persistence/recovery (design section 4): durable committed log on
# SQLite, snapshot + tail replay, identity binding, tamper detection. Links
# sqlite directly to corrupt a row for the tamper case.
add_executable(test_shard_persist test_shard_persist.cpp)
target_link_libraries(test_shard_persist PRIVATE tier::consensus tier::state tier::ledger tier::codec tier::crypto tier::sqlite tier::options)
add_test(NAME shard_persist COMMAND test_shard_persist)

# Catch-up of a lagging replica (design section 6): fetch the committed tail from
# a peer and re-verify every entry before folding it.
add_executable(test_shard_catchup test_shard_catchup.cpp)
target_link_libraries(test_shard_catchup PRIVATE tier::consensus tier::state tier::ledger tier::codec tier::crypto tier::sqlite tier::options)
add_test(NAME shard_catchup COMMAND test_shard_catchup)

# The node's shard wiring (apps/node shard_service), compiled straight from the
# node source and driven over an in-memory bus (no libs/net).
add_executable(test_shard_service test_shard_service.cpp ${CMAKE_SOURCE_DIR}/apps/node/src/shard_service.cpp)
target_link_libraries(test_shard_service PRIVATE tier::consensus tier::module_multisig tier::module_system tier::state tier::ledger tier::core tier::codec tier::crypto tier::options)
add_test(NAME shard_service COMMAND test_shard_service)

# tierctl wallet store (SQLite), compiled straight from the CLI source, and
# the unconfirmed-spend protocol of tierctl wallet pay on it.
add_executable(test_cli_wallet test_cli_wallet.cpp
  "${CMAKE_SOURCE_DIR}/apps/cli/src/wallet_store.cpp"
  "${CMAKE_SOURCE_DIR}/apps/cli/src/wallet_pay.cpp")
target_include_directories(test_cli_wallet PRIVATE "${CMAKE_SOURCE_DIR}/apps/cli/src")
target_link_libraries(test_cli_wallet PRIVATE tier::ledger tier::codec tier::crypto tier::sqlite tier::options)
add_test(NAME cli_wallet COMMAND test_cli_wallet)

add_executable(test_sealed test_sealed.cpp)
target_link_libraries(test_sealed PRIVATE tier::msg tier::crypto tier::core tier::options)
add_test(NAME sealed COMMAND test_sealed)

add_executable(test_messaging test_messaging.cpp)
target_link_libraries(test_messaging PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME messaging COMMAND test_messaging)

add_executable(test_discovery test_discovery.cpp)
target_link_libraries(test_discovery PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME discovery COMMAND test_discovery)
set_tests_properties(discovery PROPERTIES TIMEOUT 60)

add_executable(test_multi_identity test_multi_identity.cpp)
target_link_libraries(test_multi_identity PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME multi_identity COMMAND test_multi_identity)
set_tests_properties(multi_identity PROPERTIES TIMEOUT 90)

add_executable(test_fault_injection test_fault_injection.cpp)
target_link_libraries(test_fault_injection PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME fault_injection COMMAND test_fault_injection)
set_tests_properties(fault_injection PROPERTIES TIMEOUT 120)

add_executable(test_user_directory test_user_directory.cpp)
target_link_libraries(test_user_directory PRIVATE tier::net tier::core tier::options)
add_test(NAME user_directory COMMAND test_user_directory)

add_executable(test_holepunch test_holepunch.cpp)
target_link_libraries(test_holepunch PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME holepunch COMMAND test_holepunch)
set_tests_properties(holepunch PROPERTIES TIMEOUT 120)

add_executable(test_relay test_relay.cpp)
target_link_libraries(test_relay PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME relay COMMAND test_relay)
set_tests_properties(relay PROPERTIES TIMEOUT 90)

add_executable(test_cross_family test_cross_family.cpp)
target_link_libraries(test_cross_family PRIVATE tier::net tier::msg tier::core tier::crypto tier::options)
add_test(NAME cross_family COMMAND test_cross_family)
set_tests_properties(cross_family PROPERTIES TIMEOUT 90)

add_executable(test_agent_envelope test_agent_envelope.cpp)
target_link_libraries(test_agent_envelope PRIVATE tier::agent_core tier::options)
add_test(NAME agent_envelope COMMAND test_agent_envelope)

add_executable(test_agent_core test_agent_core.cpp)
target_link_libraries(test_agent_core PRIVATE tier::agent_core tier::core tier::options)
add_test(NAME agent_core COMMAND test_agent_core)

add_executable(test_web_server test_web_server.cpp)
target_link_libraries(test_web_server PRIVATE tier::agent_core tier::options)
add_test(NAME web_server COMMAND test_web_server)

add_executable(test_membership test_membership.cpp)
target_link_libraries(test_membership PRIVATE tier::core tier::options)
add_test(NAME membership COMMAND test_membership)

add_executable(test_address test_address.cpp)
target_link_libraries(test_address PRIVATE tier::core tier::options)
add_test(NAME address COMMAND test_address)

add_executable(test_presence test_presence.cpp)
target_link_libraries(test_presence PRIVATE tier::msg tier::crypto tier::core tier::options)
add_test(NAME presence COMMAND test_presence)

add_executable(test_user test_user.cpp)
target_link_libraries(test_user PRIVATE tier::msg tier::crypto tier::core tier::options)
add_test(NAME user COMMAND test_user)

add_executable(test_app test_app.cpp)
target_link_libraries(test_app PRIVATE tier::app tier::msg tier::core tier::options)
add_test(NAME app COMMAND test_app)

add_executable(test_rendezvous test_rendezvous.cpp)
target_link_libraries(test_rendezvous PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME rendezvous COMMAND test_rendezvous)

add_executable(test_presence_registry test_presence_registry.cpp)
target_link_libraries(test_presence_registry PRIVATE tier::net tier::core tier::options)
add_test(NAME presence_registry COMMAND test_presence_registry)

add_executable(test_semver test_semver.cpp)
target_link_libraries(test_semver PRIVATE tier::core tier::options)
add_test(NAME semver COMMAND test_semver)

add_executable(test_version_range test_version_range.cpp)
target_link_libraries(test_version_range PRIVATE tier::core tier::options)
add_test(NAME version_range COMMAND test_version_range)

add_executable(test_control test_control.cpp)
target_link_libraries(test_control PRIVATE tier::core tier::options)
add_test(NAME control COMMAND test_control)

add_executable(test_send_queue test_send_queue.cpp)
target_link_libraries(test_send_queue PRIVATE tier::options tier::core)
target_include_directories(test_send_queue PRIVATE
  "${CMAKE_SOURCE_DIR}/libs/net/include")
add_test(NAME send_queue COMMAND test_send_queue)

# The node config parser is a header in the daemon's source dir (apps/node/src),
# unit tested here without building the daemon.
add_executable(test_config test_config.cpp)
target_link_libraries(test_config PRIVATE tier::options)
target_include_directories(test_config PRIVATE
  "${CMAKE_SOURCE_DIR}/apps/node/src")
add_test(NAME config COMMAND test_config)

# The preset -> roles table (tier::core) and the preset/roles precedence policy
# (apps/node/src/roles.hpp), unit tested without building the daemon.
add_executable(test_presets test_presets.cpp)
target_link_libraries(test_presets PRIVATE tier::core tier::options)
target_include_directories(test_presets PRIVATE
  "${CMAKE_SOURCE_DIR}/apps/node/src")
add_test(NAME presets COMMAND test_presets)

add_executable(test_net_backend test_net_backend.cpp)
target_link_libraries(test_net_backend PRIVATE tier::net tier::options)
add_test(NAME net_backend COMMAND test_net_backend)

add_executable(test_endpoint test_endpoint.cpp)
target_link_libraries(test_endpoint PRIVATE tier::net tier::crypto tier::options)
add_test(NAME endpoint COMMAND test_endpoint)
set_tests_properties(endpoint PROPERTIES TIMEOUT 30)

add_executable(test_node test_node.cpp)
target_link_libraries(test_node PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME node COMMAND test_node)
set_tests_properties(node PROPERTIES TIMEOUT 30)

add_executable(test_gossip test_gossip.cpp)
target_link_libraries(test_gossip PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME gossip COMMAND test_gossip)
set_tests_properties(gossip PROPERTIES TIMEOUT 60)

add_executable(test_bootstrap test_bootstrap.cpp)
target_link_libraries(test_bootstrap PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME bootstrap COMMAND test_bootstrap)
set_tests_properties(bootstrap PROPERTIES TIMEOUT 120)

add_executable(test_network test_network.cpp)
target_link_libraries(test_network PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME network COMMAND test_network)
set_tests_properties(network PROPERTIES TIMEOUT 60)

add_executable(test_ipv6 test_ipv6.cpp)
target_link_libraries(test_ipv6 PRIVATE tier::net tier::crypto tier::options)
add_test(NAME ipv6 COMMAND test_ipv6)
set_tests_properties(ipv6 PROPERTIES TIMEOUT 30)

add_executable(test_swim test_swim.cpp)
target_link_libraries(test_swim PRIVATE tier::core tier::options)
add_test(NAME swim COMMAND test_swim)
set_tests_properties(swim PROPERTIES TIMEOUT 30)

add_executable(test_swim_net test_swim_net.cpp)
target_link_libraries(test_swim_net PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME swim_net COMMAND test_swim_net)
set_tests_properties(swim_net PROPERTIES TIMEOUT 60)

add_executable(test_mesh test_mesh.cpp)
target_link_libraries(test_mesh PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME mesh COMMAND test_mesh)
set_tests_properties(mesh PROPERTIES TIMEOUT 60)

add_executable(test_topology test_topology.cpp)
target_link_libraries(test_topology PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME topology COMMAND test_topology)
set_tests_properties(topology PROPERTIES TIMEOUT 60)

add_executable(test_multiaddr test_multiaddr.cpp)
target_link_libraries(test_multiaddr PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME multiaddr COMMAND test_multiaddr)
set_tests_properties(multiaddr PROPERTIES TIMEOUT 30)

add_executable(test_dualstack test_dualstack.cpp)
target_link_libraries(test_dualstack PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME dualstack COMMAND test_dualstack)
set_tests_properties(dualstack PROPERTIES TIMEOUT 60)

add_executable(test_seeds test_seeds.cpp)
target_link_libraries(test_seeds PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME seeds COMMAND test_seeds)
set_tests_properties(seeds PROPERTIES TIMEOUT 60)

add_executable(test_symmetric test_symmetric.cpp)
target_link_libraries(test_symmetric PRIVATE tier::net tier::crypto tier::options)
add_test(NAME symmetric COMMAND test_symmetric)
set_tests_properties(symmetric PROPERTIES TIMEOUT 30)

add_executable(test_admin test_admin.cpp)
target_link_libraries(test_admin PRIVATE tier::core tier::options)
add_test(NAME admin COMMAND test_admin)

add_executable(test_admin_listener test_admin_listener.cpp)
target_link_libraries(test_admin_listener PRIVATE tier::net tier::core tier::options)
add_test(NAME admin_listener COMMAND test_admin_listener)
set_tests_properties(admin_listener PROPERTIES TIMEOUT 30)

# Messenger store (tier messenger), only when the TUI is built.
if(TIER_MESSENGER)
  add_executable(test_messenger_store test_messenger_store.cpp)
  target_link_libraries(test_messenger_store
    PRIVATE tier::messenger_core tier::core tier::options)
  add_test(NAME messenger_store COMMAND test_messenger_store)
endif()

# Every Tier application binary reports the version baked at configure time.
foreach(_version_target IN ITEMS
    tierd tierctl tier-agent tier-vanity tier)
  if(TARGET ${_version_target})
    add_test(NAME "${_version_target}_version"
      COMMAND "${CMAKE_COMMAND}"
        "-DEXECUTABLE=$<TARGET_FILE:${_version_target}>"
        "-DEXPECTED_OUTPUT=${_version_target} ${TIER_VERSION}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_version.cmake")
  endif()
endforeach()

# Witness role: allowlist/activation (tier::core), the prober on a fake
# transport, the [witness] config table and JSON document (apps/node/src
# headers) and HTTP framing; then the same over live nodes and a real socket.
add_executable(test_witness test_witness.cpp)
target_link_libraries(test_witness PRIVATE tier::net tier::core tier::codec tier::ledger tier::keeper tier::module_assets tier::state tier::options)
target_include_directories(test_witness PRIVATE
  "${CMAKE_SOURCE_DIR}/apps/node/src")
add_test(NAME witness COMMAND test_witness)

add_executable(test_witness_net test_witness_net.cpp)
target_link_libraries(test_witness_net
  PRIVATE tier::net tier::core tier::crypto tier::options)
add_test(NAME witness_net COMMAND test_witness_net)
set_tests_properties(witness_net PROPERTIES TIMEOUT 60)

# Validator registry entries (tier::msg) and the admin reply that carries them.
add_executable(test_registration test_registration.cpp)
target_link_libraries(test_registration
  PRIVATE tier::msg tier::crypto tier::core tier::options)
add_test(NAME registration COMMAND test_registration)

# tierctl validator-verify on a generated fixture registry: the good tree
# passes, each bad tree (wrong file name, wrong network directory, tampered
# signed field, address registered twice) fails.
if(TARGET tierctl)
  set(_registry_fixtures "${CMAKE_CURRENT_BINARY_DIR}/registry-fixtures")
  add_test(NAME registry_fixtures
    COMMAND test_registration "${_registry_fixtures}")
  set_tests_properties(registry_fixtures PROPERTIES FIXTURES_SETUP registry)
  add_test(NAME registry_verify_good
    COMMAND tierctl validator-verify "${_registry_fixtures}/good")
  set_tests_properties(registry_verify_good PROPERTIES FIXTURES_REQUIRED registry)
  foreach(_bad IN ITEMS name network signature duplicate)
    add_test(NAME registry_verify_bad_${_bad}
      COMMAND tierctl validator-verify "${_registry_fixtures}/bad-${_bad}")
    set_tests_properties(registry_verify_bad_${_bad} PROPERTIES
      FIXTURES_REQUIRED registry WILL_FAIL TRUE)
  endforeach()

  # The repository's own validator registry (validators/<network>/*.toml):
  # every registration proposed by pull request is checked here.
  add_test(NAME validator_registry
    COMMAND tierctl validator-verify "${CMAKE_SOURCE_DIR}/validators")
endif()
