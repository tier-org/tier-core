#pragma once

#include <cstdint>
#include <string_view>

#include "tier/codec/defs.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

class Encoder;
class Decoder;

inline constexpr std::string_view kCoinDomain = "tier-coin-v1";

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

}  // namespace tier::codec
