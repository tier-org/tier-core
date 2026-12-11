#include "tier/ledger/genesis.hpp"

#include "tier/codec/coin.hpp"  // encode_owner / decode_owner
#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"

namespace tier::ledger {

using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;

std::vector<tier::crypto::Byte> encode_genesis(const GenesisFile& genesis) {
  if (genesis.outputs.size() > kMaxGenesisOutputs) {
    throw CodecError("genesis: output count out of range");
  }
  if (genesis.committee.number != 0) {
    throw CodecError("genesis: committee must be version 0");
  }
  // Throws on an invalid committee (empty/oversize/unsorted members).
  const auto committee_bytes =
      tier::codec::encode_committee_version(genesis.committee);
  if (committee_bytes.size() > kMaxCommitteeBytes) {
    throw CodecError("genesis: committee too large");
  }

  Encoder e;
  e.u8(kGenesisFormat);
  e.bytes_u16(committee_bytes);
  e.count_u16(genesis.outputs.size());
  for (const auto& out : genesis.outputs) {
    if (out.amount == 0) {
      throw CodecError("genesis: output amount must be > 0");
    }
    tier::codec::encode_owner(e, out.owner);
    e.u32(out.asset_id);
    e.u64(out.amount);
  }
  return e.take();
}

std::optional<GenesisFile> decode_genesis(tier::crypto::ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kGenesisFormat) {
      return std::nullopt;
    }
    GenesisFile g;
    const auto committee_bytes = d.bytes_u16(kMaxCommitteeBytes);
    auto cv = tier::codec::decode_committee_version(committee_bytes);
    if (!cv || cv->number != 0) {
      return std::nullopt;
    }
    g.committee = std::move(*cv);
    const std::size_t count = d.count_u16(kMaxGenesisOutputs);
    g.outputs.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
      Output out;
      out.owner = tier::codec::decode_owner(d);
      out.asset_id = d.u32();
      out.amount = d.u64();
      if (out.amount == 0) {
        throw CodecError("genesis: output amount must be > 0");
      }
      g.outputs.push_back(out);
    }
    d.expect_end();
    return g;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<Output> VectorGenesisCoins::output(
    std::uint16_t genesis_index) const {
  if (genesis_index >= outputs_.size()) {
    return std::nullopt;
  }
  return outputs_[genesis_index];
}

const tier::codec::CommitteeVersion* VectorCommitteeSet::find(
    std::uint64_t number, const Digest256& hash) const {
  for (const auto& cv : versions_) {
    if (cv.number == number &&
        tier::codec::committee_version_hash(cv) == hash) {
      return &cv;
    }
  }
  return nullptr;
}

}  // namespace tier::ledger
