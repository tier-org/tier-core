# Debian packaging via CPack. Produces a single .deb carrying the statically
# linked tierd binary, a hardened systemd unit, and a default environment
# file. Driven by `cpack -G DEB` from the build tree after a Release build.
#
# The vendored transport/crypto (ngtcp2, wolfSSL) and the C++ runtime are linked
# statically, so the only shared dependency is glibc; dpkg-shlibdeps derives the
# exact `libc6 (>= X)` floor from the built binary. That floor is set by the
# glibc of the build host, which is why release builds run on the oldest Ubuntu
# we intend to support.

include(GNUInstallDirs)

# systemd unit and the operator-editable environment file. The unit goes to
# ${libdir}/systemd/system (/usr/lib/systemd/system under the /usr prefix CPack
# uses); the env file is an absolute-path conffile under /etc.
install(FILES "${CMAKE_SOURCE_DIR}/packaging/systemd/tierd.service"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/systemd/system")
install(FILES "${CMAKE_SOURCE_DIR}/packaging/tierd.env"
        DESTINATION "/etc/tier")
# Structured node configuration (roles, network, seeds, version policy). Shipped
# as a template, NOT into /etc: postinst copies it to /etc/tier/tierd.toml on a
# first install only. The active config is then no conffile, so an upgrade never
# asks about it or changes it (a conffile prompt would also make
# unattended-upgrades skip the package), and the template may change freely.
install(FILES "${CMAKE_SOURCE_DIR}/packaging/tierd.toml"
        DESTINATION "share/tier")

# Ready-made example configs (client, validator), both preset-based. These go
# beside the template - NOT /etc, so they are plain reference files overwritten
# on upgrade (not conffiles) and never read by the daemon - and not the doc dir,
# which minimized installs (cloud and container images) leave out, while
# scripts/install.sh copies a preset from here. Operators copy what they need
# into /etc/tier/tierd.toml. "ganesha" is intentionally not shipped as an
# example (experimental, operated by us).
install(FILES "${CMAKE_SOURCE_DIR}/packaging/tierd.client.toml"
              "${CMAKE_SOURCE_DIR}/packaging/tierd.validator.toml"
        DESTINATION "share/tier")

# Per-network genesis (committee 0, foundation multisig, emission), resolved by
# tierd and `tier wallet` as /usr/share/tier/genesis/<network>.json (see
# tier/core/genesis_path.hpp). Shipping it switches the payment layer on for
# mainnet validators; tests/test_ledger_genesis.cpp pins its content.
install(FILES "${CMAKE_SOURCE_DIR}/genesis/mainnet.json"
        DESTINATION "share/tier/genesis")

set(CPACK_GENERATOR "DEB")
set(CPACK_STRIP_FILES TRUE)  # strip symbols from the packaged binary for size
set(CPACK_PACKAGE_NAME "tierd")
set(CPACK_PACKAGE_VERSION "${TIER_VERSION}")
set(CPACK_PACKAGE_CONTACT "Eugene Khashin <adastreamer@gmail.com>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "Node daemon for Tier, a decentralized encrypted messaging/payments network")
set(CPACK_DEBIAN_PACKAGE_DESCRIPTION
    "Node daemon for Tier, a decentralized network for encrypted messaging and payments. QUIC transport (ngtcp2 + OpenSSL) with Ed25519 certificate-bound identity, managed by systemd.")

set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Eugene Khashin <adastreamer@gmail.com>")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
# Derive the libc6 (>= X) dependency from the built ELF rather than hardcoding.
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
# tierd_<version>_<arch>.deb
set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")

set(_tier_debian "${CMAKE_SOURCE_DIR}/packaging/debian")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${_tier_debian}/conffiles;${_tier_debian}/postinst;${_tier_debian}/prerm;${_tier_debian}/postrm")

include(CPack)
