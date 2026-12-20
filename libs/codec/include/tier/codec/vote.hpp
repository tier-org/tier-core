#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "tier/codec/defs.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

inline constexpr std::uint8_t kVoteFormat = 1;
inline constexpr std::string_view kVoteDomain = "tier-vote-v1";

using Signature = std::array<Byte, tier::crypto::kEd25519SignatureSize>;

// The exact message a committee member signs when it votes for a transaction
// (a preimage, signed directly - not hashed first, since it is already short):
//   "tier-vote-v1" || 0x00 || network_id || committee_hash || tx_hash
// See payments-v0-design.md section 4.5. (A transfer, being large, is hashed to
// tx_hash first and the owner signs that hash - section 4.4; votes do not need
// the extra hash.)
[[nodiscard]] std::vector<Byte> vote_signing_input(
    const tier::crypto::Digest256& network_id,
    const tier::crypto::Digest256& committee_hash,
    const tier::crypto::Digest256& tx_hash);

// A committee member's signature over vote_input. Transported, not itself
// hashed; the signature inside covers vote_input, not this encoding.
struct Vote {
  tier::crypto::Ed25519PublicKey member_key{};
  Signature signature{};
};

// [format:1=1][member_key:32][signature:64]
[[nodiscard]] std::vector<Byte> encode_vote(const Vote& v);
[[nodiscard]] std::optional<Vote> decode_vote(ByteSpan input);

}  // namespace tier::codec
