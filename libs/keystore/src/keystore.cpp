#include "tier/keystore/keystore.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>

#include "tier/crypto/aead.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/kdf.hpp"
#include "tier/crypto/random.hpp"

namespace tier::keystore {
namespace {

constexpr std::size_t kSaltLen = 16;

// Overwrite a buffer so a secret does not linger; written through volatile so
// the compiler may not elide it.
void secure_zero(void* p, std::size_t n) {
  auto* vp = static_cast<volatile unsigned char*>(p);
  while (n-- != 0) {
    *vp++ = 0;
  }
}

const char* const kHex = "0123456789abcdef";

std::string to_hex(ByteSpan b) {
  std::string out;
  out.reserve(b.size() * 2);
  for (const auto v : b) {
    out.push_back(kHex[v >> 4]);
    out.push_back(kHex[v & 0x0F]);
  }
  return out;
}

std::optional<int> hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return std::nullopt;
}

std::optional<std::vector<Byte>> from_hex(std::string_view s) {
  if (s.size() % 2 != 0) {
    return std::nullopt;
  }
  std::vector<Byte> out;
  out.reserve(s.size() / 2);
  for (std::size_t i = 0; i < s.size(); i += 2) {
    const auto hi = hex_nibble(s[i]);
    const auto lo = hex_nibble(s[i + 1]);
    if (!hi || !lo) {
      return std::nullopt;
    }
    out.push_back(static_cast<Byte>((*hi << 4) | *lo));
  }
  return out;
}

// Append `s` as a JSON string literal (escaping the characters that must be).
void append_json_string(std::string& out, std::string_view s) {
  out.push_back('"');
  for (const char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          out += "\\u00";
          out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0x0F]);
          out.push_back(kHex[static_cast<unsigned char>(c) & 0x0F]);
        } else {
          out.push_back(c);
        }
    }
  }
  out.push_back('"');
}

// One JSON value at doc[i] (a string, unescaped, or a bare token); `i` ends
// just past it. `was_string` says whether it was quoted.
std::optional<std::string> json_value(std::string_view doc, std::size_t& i,
                                      bool& was_string) {
  if (i >= doc.size()) {
    return std::nullopt;
  }
  if (doc[i] == '"') {
    was_string = true;
    ++i;
    std::string out;
    while (i < doc.size()) {
      const char c = doc[i++];
      if (c == '"') {
        return out;
      }
      if (c == '\\') {
        if (i >= doc.size()) {
          return std::nullopt;
        }
        const char e = doc[i++];
        switch (e) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            if (i + 4 > doc.size()) {
              return std::nullopt;
            }
            int cp = 0;
            for (int k = 0; k < 4; ++k) {
              const auto nib = hex_nibble(doc[i + static_cast<std::size_t>(k)]);
              if (!nib) {
                return std::nullopt;
              }
              cp = (cp << 4) | *nib;
            }
            i += 4;
            // This schema only ever emits \u00XX control escapes; accept those.
            if (cp > 0xFF) {
              return std::nullopt;
            }
            out.push_back(static_cast<char>(cp));
            break;
          }
          default:
            return std::nullopt;
        }
      } else {
        out.push_back(c);
      }
    }
    return std::nullopt;  // unterminated string
  }
  // Bare token (number / keyword): read until a delimiter.
  was_string = false;
  std::string out;
  while (i < doc.size() && doc[i] != ',' && doc[i] != '}' && doc[i] != ' ' &&
         doc[i] != '\t' && doc[i] != '\n' && doc[i] != '\r') {
    out.push_back(doc[i++]);
  }
  if (out.empty()) {
    return std::nullopt;
  }
  return out;
}

bool json_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

// Tolerant reader for a flat JSON object: return the value of `key`. On return
// `was_string` says whether the value was quoted; a quoted value is unescaped.
// nullopt if the key is absent or the document is malformed. Not a general
// parser - only what this fixed schema needs, but it never throws or overruns.
// It walks the object key by key, so a value that reads like a key (a label
// named "salt") is never taken for one.
std::optional<std::string> json_field(std::string_view doc, std::string_view key,
                                      bool& was_string) {
  std::size_t i = 0;
  while (i < doc.size() && json_space(doc[i])) {
    ++i;
  }
  if (i >= doc.size() || doc[i] != '{') {
    return std::nullopt;
  }
  ++i;
  for (;;) {
    while (i < doc.size() && json_space(doc[i])) {
      ++i;
    }
    if (i >= doc.size() || doc[i] != '"') {
      return std::nullopt;  // '}' (key absent) or malformed
    }
    bool key_is_string = false;
    const auto k = json_value(doc, i, key_is_string);
    if (!k) {
      return std::nullopt;
    }
    const bool key_matches = (*k == key);
    while (i < doc.size() && json_space(doc[i])) {
      ++i;
    }
    if (i >= doc.size() || doc[i] != ':') {
      return std::nullopt;
    }
    ++i;
    while (i < doc.size() && json_space(doc[i])) {
      ++i;
    }
    bool is_str = false;
    auto v = json_value(doc, i, is_str);
    if (!v) {
      return std::nullopt;
    }
    if (key_matches) {
      was_string = is_str;
      return v;
    }
    while (i < doc.size() && json_space(doc[i])) {
      ++i;
    }
    if (i >= doc.size() || doc[i] != ',') {
      return std::nullopt;  // end of the object: key absent
    }
    ++i;
  }
}

std::optional<std::uint32_t> parse_u32(const std::string& s) {
  if (s.empty() || s.size() > 10) {
    return std::nullopt;
  }
  std::uint64_t v = 0;
  for (const char c : s) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    v = v * 10 + static_cast<std::uint64_t>(c - '0');
  }
  if (v > 0xFFFFFFFFULL) {
    return std::nullopt;
  }
  return static_cast<std::uint32_t>(v);
}

}  // namespace

std::vector<Byte> encrypt(const std::string& label, ByteSpan seed,
                          const std::string& passphrase) {
  if (seed.size() != tier::crypto::kEd25519SeedSize) {
    throw std::invalid_argument("keystore: seed must be 32 bytes");
  }
  const auto pub = tier::crypto::NodeIdentity::from_seed(seed).public_key();

  std::array<Byte, kSaltLen> salt{};
  tier::crypto::AeadNonce nonce{};
  tier::crypto::random_bytes(salt);
  tier::crypto::random_bytes(nonce);

  const auto key_vec = tier::crypto::pbkdf2_sha256(
      ByteSpan(reinterpret_cast<const Byte*>(passphrase.data()),
               passphrase.size()),
      salt, kDefaultIterations, tier::crypto::kAeadKeySize);
  tier::crypto::AeadKey key{};
  std::copy(key_vec.begin(), key_vec.end(), key.begin());

  // The label is authenticated (AAD): editing it on disk breaks decryption.
  const ByteSpan aad(reinterpret_cast<const Byte*>(label.data()), label.size());
  const auto ct = tier::crypto::aead_seal(key, nonce, aad, seed);
  secure_zero(key.data(), key.size());

  std::string out;
  out.reserve(256);
  out += "{\"v\":1,\"label\":";
  append_json_string(out, label);
  out += ",\"pubkey\":\"";
  out += to_hex(pub);
  out += "\",\"kdf\":\"pbkdf2-sha256\",\"iter\":";
  out += std::to_string(kDefaultIterations);
  out += ",\"salt\":\"";
  out += to_hex(salt);
  out += "\",\"cipher\":\"chacha20-poly1305\",\"nonce\":\"";
  out += to_hex(nonce);
  out += "\",\"ct\":\"";
  out += to_hex(ct);
  out += "\"}\n";
  return std::vector<Byte>(out.begin(), out.end());
}

std::optional<Header> read_header(ByteSpan json) {
  const std::string_view doc(reinterpret_cast<const char*>(json.data()),
                             json.size());
  bool is_str = false;
  const auto label = json_field(doc, "label", is_str);
  if (!label || !is_str) {
    return std::nullopt;
  }
  const auto pub_hex = json_field(doc, "pubkey", is_str);
  if (!pub_hex || !is_str) {
    return std::nullopt;
  }
  const auto pub = from_hex(*pub_hex);
  if (!pub || pub->size() != tier::crypto::kEd25519PublicKeySize) {
    return std::nullopt;
  }
  Header h;
  h.label = *label;
  std::copy(pub->begin(), pub->end(), h.pubkey.begin());
  return h;
}

std::optional<Ed25519Seed> decrypt(ByteSpan json,
                                   const std::string& passphrase) {
  const std::string_view doc(reinterpret_cast<const char*>(json.data()),
                             json.size());
  bool is_str = false;
  const auto label = json_field(doc, "label", is_str);
  if (!label || !is_str) {
    return std::nullopt;
  }
  const auto pub_hex = json_field(doc, "pubkey", is_str);
  const auto salt_hex = json_field(doc, "salt", is_str);
  const auto nonce_hex = json_field(doc, "nonce", is_str);
  const auto ct_hex = json_field(doc, "ct", is_str);
  const auto iter_tok = json_field(doc, "iter", is_str);
  if (!pub_hex || !salt_hex || !nonce_hex || !ct_hex || !iter_tok) {
    return std::nullopt;
  }
  const auto iter = parse_u32(*iter_tok);
  const auto pub = from_hex(*pub_hex);
  const auto salt = from_hex(*salt_hex);
  const auto nonce_v = from_hex(*nonce_hex);
  const auto ct = from_hex(*ct_hex);
  if (!iter || *iter == 0 || *iter > kMaxIterations || !pub || !salt || !nonce_v || !ct) {
    return std::nullopt;
  }
  if (pub->size() != tier::crypto::kEd25519PublicKeySize ||
      nonce_v->size() != tier::crypto::kAeadNonceSize) {
    return std::nullopt;
  }

  const auto key_vec = tier::crypto::pbkdf2_sha256(
      ByteSpan(reinterpret_cast<const Byte*>(passphrase.data()),
               passphrase.size()),
      *salt, *iter, tier::crypto::kAeadKeySize);
  tier::crypto::AeadKey key{};
  std::copy(key_vec.begin(), key_vec.end(), key.begin());
  tier::crypto::AeadNonce nonce{};
  std::copy(nonce_v->begin(), nonce_v->end(), nonce.begin());

  const ByteSpan aad(reinterpret_cast<const Byte*>(label->data()),
                     label->size());
  auto pt = tier::crypto::aead_open(key, nonce, aad, *ct);
  secure_zero(key.data(), key.size());
  if (!pt || pt->size() != tier::crypto::kEd25519SeedSize) {
    if (pt) {
      secure_zero(pt->data(), pt->size());
    }
    return std::nullopt;
  }

  Ed25519Seed seed{};
  std::copy(pt->begin(), pt->end(), seed.begin());
  secure_zero(pt->data(), pt->size());

  // Consistency: the recovered seed must reproduce the stored public key.
  const auto got = tier::crypto::NodeIdentity::from_seed(seed).public_key();
  if (!std::equal(got.begin(), got.end(), pub->begin())) {
    secure_zero(seed.data(), seed.size());
    return std::nullopt;
  }
  return seed;
}

}  // namespace tier::keystore
