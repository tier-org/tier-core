#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "tier/codec/defs.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

// First concrete object type on the codec, and the one the whole payment layer
// anchors to: a committee version (the signed, versioned validator set). See
// payments-v0-design.md section 4.2. A later lib (libs/ledger) adds the
// version-chain protocol on top; here we only encode/decode and hash it.

inline constexpr std::uint8_t kCommitteeVersionFormat = 1;
inline constexpr std::size_t kMaxCommitteeMembers = 64;
inline constexpr std::string_view kCommitteeDomain = "tier-committee-v1";

struct CommitteeMember {
  tier::crypto::Ed25519PublicKey node_key{};
  std::uint32_t weight = 0;
};

struct CommitteeVersion {
  tier::crypto::Digest256 network_id{};
  std::uint64_t number = 0;          // 0 = genesis, then +1
  tier::crypto::Digest256 prev_hash{};  // hash of version number-1 (zero for 0)
  std::vector<CommitteeMember> members;  // 1..64, strictly ascending by node_key
};

// Canonical bytes:
//   [format:1=1][network_id:32][number:8 BE][prev_hash:32]
//   [member_count:1] then per member [node_key:32][weight:4 BE]
// Throws CodecError if members is empty, exceeds kMaxCommitteeMembers, or is not
// strictly ascending by node_key (so a non-canonical object is never emitted).
[[nodiscard]] std::vector<Byte> encode_committee_version(
    const CommitteeVersion& cv);

// Returns std::nullopt on any malformed, over-limit, non-canonical (unsorted or
// duplicate members, empty set), unknown-version, or trailing-byte input.
[[nodiscard]] std::optional<CommitteeVersion> decode_committee_version(
    ByteSpan input);

// tagged_hash(kCommitteeDomain, encode_committee_version(cv)).
[[nodiscard]] tier::crypto::Digest256 committee_version_hash(
    const CommitteeVersion& cv);

}  // namespace tier::codec
