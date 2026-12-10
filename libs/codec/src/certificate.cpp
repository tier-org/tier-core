#include "tier/codec/certificate.hpp"

#include <bit>

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"

namespace tier::codec {

std::vector<Byte> encode_certificate(const Certificate& c) {
  const std::size_t set_bits =
      static_cast<std::size_t>(std::popcount(c.signer_bitmap));
  if (c.signatures.size() != set_bits) {
    throw CodecError("certificate: signature count != popcount(signer_bitmap)");
  }
  if (c.signatures.size() > kMaxCertificateSigners) {
    throw CodecError("certificate: too many signers");
  }
  Encoder e;
  e.u8(kCertificateFormat);
  e.u64(c.committee_number);
  e.fixed(c.committee_hash);
  e.fixed(c.tx_hash);
  e.u64(c.signer_bitmap);
  e.count_u8(c.signatures.size());
  for (const auto& sig : c.signatures) {
    e.fixed(sig);
  }
  return e.take();
}

std::optional<Certificate> decode_certificate(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kCertificateFormat) {
      return std::nullopt;
    }
    Certificate c;
    c.committee_number = d.u64();
    c.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
    c.tx_hash = d.fixed<tier::crypto::kDigest256Size>();
    c.signer_bitmap = d.u64();
    const std::size_t n = d.count_u8(kMaxCertificateSigners);
    if (n != static_cast<std::size_t>(std::popcount(c.signer_bitmap))) {
      return std::nullopt;  // count must match the bitmap exactly
    }
    c.signatures.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      c.signatures.push_back(d.fixed<tier::crypto::kEd25519SignatureSize>());
    }
    d.expect_end();
    return c;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

}  // namespace tier::codec
