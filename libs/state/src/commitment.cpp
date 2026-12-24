#include "tier/codec/encoder.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/state/module.hpp"

namespace tier::state {
namespace {

constexpr char kCommitDomain[] = "tier-shard-v2";

void put_writes(tier::codec::Encoder& e, const WriteSet& writes) {
  e.count_u32(writes.size());
  for (const auto& [k, v] : writes) {
    e.bytes_u32(ByteSpan(k.data(), k.size()));
    e.boolean(v.has_value());
    if (v) {
      e.bytes_u32(ByteSpan(v->data(), v->size()));
    }
  }
}

tier::crypto::Digest256 hash_of(const tier::codec::Encoder& e) {
  const auto& b = e.bytes();
  return tier::crypto::sha256(ByteSpan(b.data(), b.size()));
}

}  // namespace

tier::crypto::Digest256 genesis_commitment(const WriteSet& init) {
  tier::codec::Encoder e;
  e.fixed(ByteSpan(reinterpret_cast<const Byte*>(kCommitDomain),
                   sizeof(kCommitDomain) - 1));
  e.u8(0);
  put_writes(e, init);
  return hash_of(e);
}

tier::crypto::Digest256 next_commitment(const tier::crypto::Digest256& prev,
                                        ByteSpan request, const WriteSet& writes,
                                        const std::vector<Output>& outputs) {
  tier::codec::Encoder e;
  e.fixed(ByteSpan(reinterpret_cast<const Byte*>(kCommitDomain),
                   sizeof(kCommitDomain) - 1));
  e.u8(1);
  e.fixed(ByteSpan(prev.data(), prev.size()));
  const auto rh = tier::crypto::sha256(request);
  e.fixed(ByteSpan(rh.data(), rh.size()));
  put_writes(e, writes);
  e.count_u32(outputs.size());
  for (const auto& o : outputs) {
    e.u16(o.type);
    e.bytes_u32(ByteSpan(o.payload.data(), o.payload.size()));
  }
  return hash_of(e);
}

}  // namespace tier::state
