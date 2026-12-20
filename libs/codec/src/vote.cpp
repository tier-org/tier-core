#include "tier/codec/vote.hpp"

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"

namespace tier::codec {

std::vector<Byte> vote_signing_input(
    const tier::crypto::Digest256& network_id,
    const tier::crypto::Digest256& committee_hash,
    const tier::crypto::Digest256& tx_hash) {
  std::vector<Byte> buf;
  buf.reserve(kVoteDomain.size() + 1 + 3 * tier::crypto::kDigest256Size);
  for (const char c : kVoteDomain) {
    buf.push_back(static_cast<Byte>(c));
  }
  buf.push_back(Byte{0});
  buf.insert(buf.end(), network_id.begin(), network_id.end());
  buf.insert(buf.end(), committee_hash.begin(), committee_hash.end());
  buf.insert(buf.end(), tx_hash.begin(), tx_hash.end());
  return buf;
}

std::vector<Byte> encode_vote(const Vote& v) {
  Encoder e;
  e.u8(kVoteFormat);
  e.fixed(v.member_key);
  e.fixed(v.signature);
  return e.take();
}

std::optional<Vote> decode_vote(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kVoteFormat) {
      return std::nullopt;
    }
    Vote v;
    v.member_key = d.fixed<tier::crypto::kEd25519PublicKeySize>();
    v.signature = d.fixed<tier::crypto::kEd25519SignatureSize>();
    d.expect_end();
    return v;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

}  // namespace tier::codec
