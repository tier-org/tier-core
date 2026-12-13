#include "tier/consensus/shard.hpp"

#include <optional>
#include <utility>

#include "tier/codec/encoder.hpp"
#include "tier/crypto/hash.hpp"

namespace tier::consensus {

tier::crypto::Digest256 result_commitment(
    ByteSpan state, const std::vector<tier::state::Output>& outputs) {
  tier::codec::Encoder e;
  e.bytes_u32(state);
  e.count_u16(outputs.size());
  for (const auto& o : outputs) {
    e.u16(o.type);
    e.bytes_u32(o.payload);
  }
  return tier::crypto::sha256(e.bytes());
}

Shard::Shard(const tier::state::Module& module, ByteSpan config,
             tier::codec::CommitteeVersion committee, std::uint16_t self_index,
             const tier::crypto::Ed25519Signer& signer, PbftConfig cfg,
             SendFn send)
    : module_(&module),
      instance_(tier::state::Instance::create(module, config)) {
  auto execute = [this](ByteSpan request) -> std::optional<tier::crypto::Digest256> {
    const tier::state::ApplyResult r = module_->apply(instance_.state(), request);
    if (!r.ok) {
      return std::nullopt;
    }
    return result_commitment(ByteSpan(r.state.data(), r.state.size()),
                             r.outputs);
  };
  auto decide = [this](const Decision& d) {
    tier::state::ApplyResult r =
        instance_.submit(ByteSpan(d.request.data(), d.request.size()));
    CommittedResult cr;
    cr.seq = d.seq;
    cr.request = d.request;
    cr.result_digest = d.result_digest;
    cr.certificate = d.certificate;
    cr.outputs = std::move(r.outputs);
    committed_.push_back(std::move(cr));
  };
  replica_ = std::make_unique<PbftReplica>(std::move(committee), self_index,
                                           signer, cfg, std::move(execute),
                                           std::move(send), std::move(decide));
}

}  // namespace tier::consensus
