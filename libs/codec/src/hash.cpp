#include "tier/codec/hash.hpp"

#include <vector>

#include "tier/crypto/hash.hpp"

namespace tier::codec {

tier::crypto::Digest256 tagged_hash(std::string_view domain, ByteSpan encoding) {
  std::vector<Byte> buf;
  buf.reserve(domain.size() + 1 + encoding.size());
  for (const char c : domain) {
    buf.push_back(static_cast<Byte>(c));
  }
  buf.push_back(Byte{0});
  buf.insert(buf.end(), encoding.begin(), encoding.end());
  return tier::crypto::sha256(buf);
}

}  // namespace tier::codec
