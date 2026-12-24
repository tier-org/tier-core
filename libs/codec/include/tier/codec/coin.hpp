#pragma once

#include <cstdint>
#include <string_view>

#include "tier/codec/defs.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

class Encoder;
class Decoder;

inline constexpr std::string_view kCoinDomain = "tier-coin-v1";
inline constexpr std::string_view kModuleAddressDomain = "tier-mda-v1";
inline constexpr std::string_view kMarkerDomain = "tier-marker-v1";

// Reserved owner.kind values (payments-v0 2.2 + stateful-modules sections 8/10).
// The codec carries kind as an opaque u8; which values are valid, and how each
// authorizes a spend, is a ledger-layer rule (see libs/ledger/spend).
inline constexpr std::uint8_t kOwnerKindSingleKey = 1;  // one Ed25519 key (id = sha256(pub))
inline constexpr std::uint8_t kOwnerKindMultisig = 2;   // reserved: on-ledger multisig
inline constexpr std::uint8_t kOwnerKindModule = 3;     // MDA: authority = shard quorum certificate
inline constexpr std::uint8_t kOwnerKindStakeLock = 4;  // reserved
inline constexpr std::uint8_t kOwnerKindTimeLock = 5;   // reserved

// A coin's owner: a tagged 32-byte id. kind selects how a spend is authorized
// (payments-v0 2.2: 1 = single Ed25519 key; 2 = on-ledger multisig; module /
// stake-lock / time-lock reserved). The codec carries kind as an opaque u8 and
// does not judge which values are valid - that is a ledger-layer rule.
struct Owner {
  std::uint8_t kind = 0;
  tier::crypto::Digest256 id{};
};

// Owner as a sub-field of a larger object: [kind:1][id:32].
void encode_owner(Encoder& e, const Owner& owner);
[[nodiscard]] Owner decode_owner(Decoder& d);  // throws CodecError on short read

// coin_id = SHA-256("tier-coin-v1" || 0x00 || source_hash || u16 output_index).
// source_hash is the creating transaction's tx_hash, or network_id for a genesis
// coin. The amount, owner and asset_id come from the creating output, not from
// the id. See payments-v0-design.md section 4.3.
[[nodiscard]] tier::crypto::Digest256 compute_coin_id(
    const tier::crypto::Digest256& source_hash, std::uint16_t output_index);

// Module Deterministic Address (MDA): the keyless owner id of a module instance.
//   id = tagged_hash("tier-mda-v1", [module_type:2 BE] || seeds)
// No preimage key exists (the id is not sha256 of any pubkey), so a kind=module
// coin cannot be spent by a signature; its spend is authorized by a quorum
// certificate of the shard that runs the module. `module_type` is the module's
// type_tag; `seeds` make the instance unique within that type. See
// stateful-modules-shards-design.md section 8.
[[nodiscard]] tier::crypto::Digest256 compute_module_address(
    std::uint16_t module_type, ByteSpan seeds);

// A marker: a zero-value, one-time "coin" of a module instance. A transaction
// spends it as an input like any coin, so the validators' double-spend guard
// (lock / spent by coin_id) lets each marker be used exactly once - the
// module's replay protection with no state of its own. Its id is derived, never
// created by a transaction:
//   coin_id = tagged_hash("tier-marker-v1", module_id || marker)
[[nodiscard]] tier::crypto::Digest256 compute_marker_coin_id(
    const tier::crypto::Digest256& module_id, const tier::crypto::Digest256& marker);

}  // namespace tier::codec
