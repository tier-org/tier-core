#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/defs.hpp"
#include "tier/codec/vote.hpp"  // Signature
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

inline constexpr std::uint8_t kCertificateFormat = 1;
// A committee has at most 64 members (see kMaxCommitteeMembers), so a u64 bitmap
// covers every member and the signer count never exceeds 64.
inline constexpr std::size_t kMaxCertificateSigners = 64;

// A quorum certificate: the >2/3 aggregate of member votes for one transaction,
// bound to a committee version. Not itself hashed or signed - it carries the
// member signatures (each over its vote_input). The authority/threshold check
// against the committee version lives in libs/ledger. See
// payments-v0-design.md section 4.5.
struct Certificate {
  std::uint64_t committee_number = 0;
  tier::crypto::Digest256 committee_hash{};
  tier::crypto::Digest256 tx_hash{};
  // Bit i set means member i of the committee (in the version's member order)
  // signed. Bits at or above the committee size must be zero (a ledger-layer
  // check; the codec only enforces the count below).
  std::uint64_t signer_bitmap = 0;
  // One signature per set bit, in ascending bit order.
  std::vector<Signature> signatures;
};

// [format:1=1][committee_number:8][committee_hash:32][tx_hash:32]
//   [signer_bitmap:8][sig_count:1] then sig_count x [signature:64]
// encode throws CodecError if sig_count != popcount(signer_bitmap) or > 64.
[[nodiscard]] std::vector<Byte> encode_certificate(const Certificate& c);

// Returns std::nullopt on unknown version, a signer count above 64, a count that
// does not equal popcount(signer_bitmap) (inconsistent), truncation, or trailing
// bytes.
[[nodiscard]] std::optional<Certificate> decode_certificate(ByteSpan input);

}  // namespace tier::codec
