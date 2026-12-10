#include "tier/codec/coin.hpp"

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"

namespace tier::codec {

void encode_owner(Encoder& e, const Owner& owner) {
  e.u8(owner.kind);
  e.fixed(owner.id);
}

Owner decode_owner(Decoder& d) {
  Owner owner;
  owner.kind = d.u8();
  owner.id = d.fixed<tier::crypto::kDigest256Size>();
  return owner;
}

tier::crypto::Digest256 compute_coin_id(
    const tier::crypto::Digest256& source_hash, std::uint16_t output_index) {
  Encoder e;
  e.fixed(source_hash);
  e.u16(output_index);
  return tagged_hash(kCoinDomain, e.bytes());
}

}  // namespace tier::codec
