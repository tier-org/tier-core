#pragma once

#include <string>

// Where the `tier` client keeps its state, and how it finds the local tierd.
//
//   $TIER_HOME (default ~/.tier, 0700)
//     messenger/keystore/<label>.json   0600, passphrase-encrypted identity
//     wallet/keystore/<label>.json      0600 (reserved for the wallet port)
//
// Keystores are separate per app on purpose: the messenger keeps its key
// unlocked in memory while running, the wallet must not (money).
namespace tier::client {

// $TIER_HOME, else $HOME/.tier, else the passwd home dir + /.tier.
[[nodiscard]] std::string tier_home();

// <home>/messenger/keystore
[[nodiscard]] std::string messenger_keystore_dir(const std::string& home);

// $TIER_CLIENT_SOCK, else /run/tierd/client.sock (tierd's gateway socket).
[[nodiscard]] std::string client_socket_path();

// $TIER_NETWORK, else the default network. Must match the tierd network: it is
// bound into every signature, so a mismatch makes peers reject our records.
[[nodiscard]] std::string network_name();

// mkdir -p `dir` and chmod every created component to 0700. false on failure.
bool ensure_private_dir(const std::string& dir);

}  // namespace tier::client
