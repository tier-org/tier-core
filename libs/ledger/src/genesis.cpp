#include "tier/ledger/genesis.hpp"

#include "tier/codec/committee.hpp"  // committee_version_hash

namespace tier::ledger {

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
