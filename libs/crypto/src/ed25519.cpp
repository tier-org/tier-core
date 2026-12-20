#include "tier/crypto/ed25519.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <openssl/evp.h>

#include "openssl_backend.hpp"

namespace tier::crypto {
namespace {

// Group order L = 2^252 + 27742317777372353535851937790883648493, little-endian
// (RFC 8032). A canonical scalar S satisfies S < L.
constexpr std::array<Byte, 32> kOrderL = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
    0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};

// Field prime p = 2^255 - 19, little-endian. A canonically encoded point has
// y < p (with the sign bit of byte 31 cleared).
constexpr std::array<Byte, 32> kFieldP = {
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};

// The 7 small-order point encodings on Ed25519 (orders 1,2,4,8), high bit of
// byte 31 cleared. libsodium's blacklist; both sign variants of each are
// covered by masking byte 31 before comparison.
constexpr std::array<std::array<Byte, 32>, 7> kSmallOrder = {{
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
     0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
     0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
    {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
     0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
     0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
    {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
    {0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
    {0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}};

// True if the 32-byte little-endian value `v` is strictly less than `bound`.
[[nodiscard]] bool less_than(const Byte v[32], const std::array<Byte, 32>& bound) {
  for (std::size_t i = 32; i-- > 0;) {
    if (v[i] != bound[i]) {
      return v[i] < bound[i];
    }
  }
  return false;  // equal is not less-than
}

// S canonical: S < L.
[[nodiscard]] bool scalar_is_canonical(const Byte s[32]) {
  return less_than(s, kOrderL);
}

// Point encoding canonical: y < p, with the sign bit (byte 31 high bit) ignored.
[[nodiscard]] bool point_is_canonical(const Byte p[32]) {
  std::array<Byte, 32> y{};
  for (std::size_t i = 0; i < 32; ++i) {
    y[i] = p[i];
  }
  y[31] = static_cast<Byte>(y[31] & 0x7f);
  return less_than(y.data(), kFieldP);
}

// Point of small order (order dividing 8). Compares against the blacklist with
// the sign bit of byte 31 masked, so both sign variants match.
[[nodiscard]] bool has_small_order(const Byte p[32]) {
  for (const auto& entry : kSmallOrder) {
    bool match = true;
    for (std::size_t j = 0; j < 31; ++j) {
      if (p[j] != entry[j]) {
        match = false;
        break;
      }
    }
    if (match && static_cast<Byte>(p[31] & 0x7f) == entry[31]) {
      return true;
    }
  }
  return false;
}

}  // namespace

bool ed25519_verify_strict(const Ed25519PublicKey& public_key, ByteSpan message,
                           ByteSpan signature) {
  if (signature.size() != kEd25519SignatureSize) {
    return false;
  }
  const Byte* r = signature.data();          // R: first 32 bytes
  const Byte* s = signature.data() + 32;     // S: last 32 bytes
  const Byte* a = public_key.data();         // A: public key
  // Pre-filter: reject the edge cases OpenSSL's equation alone does not.
  if (!scalar_is_canonical(s)) {             // S >= L
    return false;
  }
  if (!point_is_canonical(r) || !point_is_canonical(a)) {  // y >= p
    return false;
  }
  if (has_small_order(r) || has_small_order(a)) {          // order | 8
    return false;
  }
  // Cofactorless group equation and remaining checks from OpenSSL.
  return Ed25519Verifier(public_key).verify(message, signature);
}

Ed25519Verifier::Ed25519Verifier(const Ed25519PublicKey& public_key) noexcept
    : public_key_(public_key) {}

bool Ed25519Verifier::verify(ByteSpan message, ByteSpan signature) const {
  if (signature.size() != kEd25519SignatureSize) {
    return false;
  }
  detail::EvpPkey pkey(EVP_PKEY_new_raw_public_key(
      EVP_PKEY_ED25519, nullptr, public_key_.data(), public_key_.size()));
  if (!pkey) {
    return false;
  }
  detail::EvpMdCtx ctx(EVP_MD_CTX_new());
  if (!ctx ||
      EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
    return false;
  }
  // Ed25519 is a one-shot (PureEdDSA) scheme: no streaming, md is NULL.
  return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                          message.data(), message.size()) == 1;
}

Ed25519Signer::Ed25519Signer(const Ed25519Seed& seed,
                             const Ed25519PublicKey& public_key) noexcept
    : seed_(seed), public_key_(public_key) {}

std::vector<Byte> Ed25519Signer::sign(ByteSpan message) const {
  detail::EvpPkey pkey(EVP_PKEY_new_raw_private_key(
      EVP_PKEY_ED25519, nullptr, seed_.data(), seed_.size()));
  if (!pkey) {
    detail::throw_ossl("EVP_PKEY_new_raw_private_key");
  }
  detail::EvpMdCtx ctx(EVP_MD_CTX_new());
  if (!ctx) {
    detail::throw_ossl("EVP_MD_CTX_new");
  }
  if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
    detail::throw_ossl("EVP_DigestSignInit");
  }
  std::size_t sig_len = 0;
  if (EVP_DigestSign(ctx.get(), nullptr, &sig_len, message.data(),
                     message.size()) != 1) {
    detail::throw_ossl("EVP_DigestSign (size)");
  }
  std::vector<Byte> signature(sig_len);
  if (EVP_DigestSign(ctx.get(), signature.data(), &sig_len, message.data(),
                     message.size()) != 1) {
    detail::throw_ossl("EVP_DigestSign");
  }
  signature.resize(sig_len);
  return signature;
}

std::vector<Byte> Ed25519Signer::public_key() const {
  return std::vector<Byte>(public_key_.begin(), public_key_.end());
}

}  // namespace tier::crypto
