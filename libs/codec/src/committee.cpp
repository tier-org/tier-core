#include "tier/codec/committee.hpp"

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"

namespace tier::codec {
namespace {

// Strictly ascending by node_key: enforces both sorted order and uniqueness,
// which is what makes the encoding canonical.
[[nodiscard]] bool members_strictly_ascending(
    const std::vector<CommitteeMember>& members) {
  for (std::size_t i = 1; i < members.size(); ++i) {
    if (!(members[i - 1].node_key < members[i].node_key)) {
      return false;
    }
  }
  return true;
}

}  // namespace

std::vector<Byte> encode_committee_version(const CommitteeVersion& cv) {
  if (cv.members.empty() || cv.members.size() > kMaxCommitteeMembers) {
    throw CodecError("committee: member count out of range");
  }
  if (!members_strictly_ascending(cv.members)) {
    throw CodecError("committee: members not strictly ascending by node_key");
  }
  Encoder e;
  e.u8(kCommitteeVersionFormat);
  e.fixed(cv.network_id);
  e.u64(cv.number);
  e.fixed(cv.prev_hash);
  e.count_u8(cv.members.size());
  for (const auto& m : cv.members) {
    e.fixed(m.node_key);
    e.u32(m.weight);
  }
  return e.take();
}

std::optional<CommitteeVersion> decode_committee_version(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kCommitteeVersionFormat) {
      return std::nullopt;  // unknown format version
    }
    CommitteeVersion cv;
    cv.network_id = d.fixed<tier::crypto::kDigest256Size>();
    cv.number = d.u64();
    cv.prev_hash = d.fixed<tier::crypto::kDigest256Size>();
    const std::size_t n = d.count_u8(kMaxCommitteeMembers);
    if (n == 0) {
      return std::nullopt;  // at least one member required
    }
    cv.members.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      CommitteeMember m;
      m.node_key = d.fixed<tier::crypto::kEd25519PublicKeySize>();
      m.weight = d.u32();
      cv.members.push_back(m);
    }
    if (!members_strictly_ascending(cv.members)) {
      return std::nullopt;  // non-canonical: unsorted or duplicate members
    }
    d.expect_end();  // reject trailing bytes
    return cv;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

tier::crypto::Digest256 committee_version_hash(const CommitteeVersion& cv) {
  return tagged_hash(kCommitteeDomain, encode_committee_version(cv));
}

}  // namespace tier::codec
