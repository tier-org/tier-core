#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "tier/core/membership.hpp"  // PeerId

namespace tier::core {

// Text form of a 32-byte identity id, encoded with bech32m (BIP350) under the
// implicit human-readable prefix "tier". The prefix is folded into the checksum
// but NOT printed, so the primary form is prefix-less ("elided") and looks like
// a random bech32 string; a "tier1..."-prefixed form is also available for
// display. Both carry the same bytes and decode back to the same id.
//
// The checksum catches typos and foreign-network addresses (a string built for
// another network's implicit prefix fails verification here), with a false-pass
// probability of 2^-30. It is error detection, not authentication: a well-formed
// address only means "a valid tier id string", never "a registered identity".
//
// Network-agnostic by design: the same id yields the same address on every tier
// network (mainnet, testnet, ...). Replay protection belongs in signed
// transactions (network id + recent anchor + nullifier/nonce), not in the
// address, so there is deliberately no per-network tagging here.

// 32-byte id -> 58-char elided address (52 data + 6 checksum, no visible prefix).
[[nodiscard]] std::string address_from_id(const PeerId& id);

// 32-byte id -> 63-char "tier1..." address (same bytes, visible prefix).
[[nodiscard]] std::string address_from_id_prefixed(const PeerId& id);

// Parse either form back to the id, verifying the bech32m checksum under the
// implicit "tier" prefix. Returns nullopt on any checksum/format error: a typo,
// a foreign-network address, a wrong length, an out-of-charset char, non-zero
// padding, or a mixed-case string (rejected per BIP173). Accepts all-lowercase
// or all-uppercase input.
[[nodiscard]] std::optional<PeerId> id_from_address(std::string_view address);

// State-module (multisig) addresses: the same bech32m over the 32-byte MDA, but
// under the implicit prefix "tierm", so a module address fails verification as
// a key address and the other way round - paying a multisig cannot be confused
// with paying a person. Printed like a key address, without a visible prefix
// (58 chars, so every tier address has one length); parsing also accepts the
// "tierm1"-prefixed form.
[[nodiscard]] std::string module_address_from_id(const PeerId& id);
[[nodiscard]] std::optional<PeerId> module_id_from_address(std::string_view address);
// Asset addresses: the same bech32m over the 32-byte asset id, under the
// implicit prefix "tiera", so an asset address fails verification as a key or a
// module address (an asset is not something anyone can be paid at). Printed
// without a visible prefix (58 chars); parsing also accepts "tiera1...".
[[nodiscard]] std::string asset_address_from_id(const PeerId& id);
[[nodiscard]] std::optional<PeerId> asset_id_from_address(std::string_view address);

}  // namespace tier::core
