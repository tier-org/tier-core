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

tier::crypto::Digest256 compute_module_address(std::uint16_t module_type,
                                               ByteSpan seeds) {
  Encoder e;
  e.u16(module_type);
  e.fixed(seeds);
  return tagged_hash(kModuleAddressDomain, e.bytes());
}

tier::crypto::Digest256 compute_marker_coin_id(const tier::crypto::Digest256& module_id,
                                               const tier::crypto::Digest256& marker) {
  Encoder e;
  e.fixed(module_id);
  e.fixed(marker);
  return tagged_hash(kMarkerDomain, e.bytes());
}

}  // namespace tier::codec
