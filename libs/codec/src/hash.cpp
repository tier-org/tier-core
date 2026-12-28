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

tier::crypto::Digest256 network_bound(const tier::crypto::Digest256& network_id,
                                      const tier::crypto::Digest256& digest) {
  std::vector<Byte> buf;
  buf.reserve(network_id.size() + digest.size());
  buf.insert(buf.end(), network_id.begin(), network_id.end());
  buf.insert(buf.end(), digest.begin(), digest.end());
  return tagged_hash(kNetworkBindDomain, ByteSpan(buf.data(), buf.size()));
}

}  // namespace tier::codec
