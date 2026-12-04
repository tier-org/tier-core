#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "tier/core/membership.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"

namespace tier::msg {

// A validator registration: the file an operator adds to the public validator
// registry (validators/<network>/<node_id>.toml in the tier-core repository)
// to announce a node. It proves that whoever submits it controls the node key -
// the node signs it - without the key ever leaving the node.
//
// Signed fields: network, public key (and so node_id = SHA-256 of it), the
// node's advertised addresses and the signing time. The signature covers a
// canonical binary payload (registration_payload), not the TOML text, so the
// file's layout and the optional fields can change without breaking it.
// `operator` and `contact` are optional, unsigned and free to edit (e.g. in the
// GitHub web editor before proposing the file).
//
// The registry is a public list for people and tooling (status pages, a future
// genesis validator set); nothing in the protocol reads it.
struct ValidatorRegistration {
  std::string network;
  tier::crypto::Ed25519PublicKey public_key{};
  std::vector<std::string> addresses;  // "ip:port" / "[ipv6]:port", sorted
  std::uint64_t signed_at = 0;         // unix seconds
  std::vector<tier::crypto::Byte> signature;
  std::string operator_name;  // optional, unsigned
  std::string contact;        // optional, unsigned
};

// Limits a registration must respect.
inline constexpr std::size_t kMaxRegistrationAddresses = 4;
inline constexpr std::size_t kMaxRegistrationFreeText = 128;

// SHA-256 of the public key: the node id the file is named after.
[[nodiscard]] tier::core::PeerId registration_node_id(
    const ValidatorRegistration& reg);

// The canonical bytes the node signs:
//   "tier-validator-registration-v1" 0x00
//   [network_len:1][network]
//   [public_key:32]
//   [address_count:1] then per address [len:1][address]
//   [signed_at:8 BE]
[[nodiscard]] std::vector<tier::crypto::Byte> registration_payload(
    const ValidatorRegistration& reg);

// Build and sign a registration for `identity`. Addresses are de-duplicated,
// sorted and capped at kMaxRegistrationAddresses.
[[nodiscard]] ValidatorRegistration sign_registration(
    const tier::crypto::NodeIdentity& identity, std::string network,
    std::vector<std::string> addresses, std::uint64_t signed_at);

// Render as the registry TOML file.
[[nodiscard]] std::string render_registration(const ValidatorRegistration& reg);

// Parse the registry TOML. Returns std::nullopt and sets `error` on a syntax
// error, an unknown or duplicate key, or a missing required field. Does not
// check the signature - see verify_registration.
[[nodiscard]] std::optional<ValidatorRegistration> parse_registration(
    std::string_view text, std::string& error);

// Why `address` cannot be registered, or an empty string if it can: it must be
// "ip:port" / "[ipv6]:port" with a public IP (not unspecified, loopback,
// link-local, private, CGNAT or multicast).
[[nodiscard]] std::string check_registration_address(const std::string& address);

// Full check of one registration: the network name, every address (a concrete
// IPv4/IPv6 literal with a port), the optional fields' limits, and the
// signature against the public key. `now_unix` bounds signed_at (no more than a
// day in the future). Returns an empty string when valid, else the reason.
[[nodiscard]] std::string verify_registration(const ValidatorRegistration& reg,
                                              std::uint64_t now_unix);

}  // namespace tier::msg
