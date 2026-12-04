#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "tier/core/membership.hpp"

namespace tier::core {

// The witness role (see Role::witness) is restricted to an allowlist of node
// ids baked in per network from the `witnesses` line of networks/<name>. The
// allowlist is keyed by node id, not by address: an id is the hash of the key
// that signs the node's membership record, so a record naming a listed id is
// authentic wherever it travels, while an address can be copied into anyone's
// record.
//
// Enforcement has two sides:
//   - the node itself runs the witness (and advertises the bit) only when it is
//     listed, configured and holds the role - see witness_activation;
//   - every node interprets the witness bit of a record only for a listed id -
//     see effective_roles. A modified binary may set the bit, but nobody
//     treats it as a witness.

// Parse an allowlist spec: 64-hex ids separated by commas and/or blanks, e.g.
// "e215...e8, 8bfa...77". Hex must be lowercase. An empty spec is an empty list.
// Returns std::nullopt on a malformed id. Duplicates are kept once.
[[nodiscard]] std::optional<std::vector<PeerId>> parse_witness_list(
    std::string_view spec);

// The witness allowlist baked in for a network (empty for a network without a
// file - every private network - or with an empty list).
[[nodiscard]] std::vector<PeerId> network_witnesses(std::string_view network);

[[nodiscard]] bool is_listed_witness(const std::vector<PeerId>& allowlist,
                                     const PeerId& id) noexcept;

// The roles of a record as this node interprets them: the advertised set with
// the witness bit cleared unless `id` is on the allowlist.
[[nodiscard]] RoleSet effective_roles(const std::vector<PeerId>& allowlist,
                                      const PeerId& id, RoleSet roles) noexcept;

// Whether this node runs the witness, and why not when it does not.
struct WitnessActivation {
  bool active = false;
  // The roles to advertise: the requested set, with the witness bit cleared
  // when the witness does not run (so the record never claims a role the node
  // does not perform).
  RoleSet roles = 0;
  // Empty when active, or when the witness role was not requested at all
  // (nothing to report). Otherwise a one-line reason for the operator log.
  std::string reason;
};

// The witness runs only when all three hold: the requested roles include
// witness (directly or through the ganesha preset), the operator configured it
// (a [witness] section in tierd.toml), and `self` is on the allowlist.
[[nodiscard]] WitnessActivation witness_activation(
    RoleSet requested, bool configured, const std::vector<PeerId>& allowlist,
    const PeerId& self);

}  // namespace tier::core
