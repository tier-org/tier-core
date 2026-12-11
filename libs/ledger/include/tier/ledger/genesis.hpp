#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include "tier/codec/committee.hpp"  // CommitteeVersion
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"  // GenesisCoins, Output

// The per-network bootstrap file (libs/ledger): committee version 0 plus the
// ordered creating outputs of the coins that exist at that committee's start -
// analogous to a chain's genesis.json (validator set + allocations in one
// file). Loaded identically by every validator and by clients.
//
// A running node holds no CommitteeVersion otherwise (membership gossip is not a
// weighted signed set), so this file is where committee 0 comes from. In v0 a
// member's committee key is its node identity key, and genesis-coin spend
// authority is an ordinary owner signature (the holder of the key with
// sha256(pub) == outputs[i].owner.id); no minter privilege exists.
//
// A genesis coin's genesis_index is its position in the output list; its coin_id
// is compute_coin_id(committee.network_id, index) and is NOT stored. Existence
// of a genesis coin is proven by the list, which validate_transfer reads through
// GenesisCoins; genesis coins are never written to the lock/spent store
// (free == absent).
namespace tier::ledger {

inline constexpr std::uint8_t kGenesisFormat = 1;
inline constexpr std::size_t kMaxGenesisOutputs = 65535;  // genesis_index is u16
inline constexpr std::size_t kMaxCommitteeBytes = 4096;   // 64 members fit easily

struct GenesisFile {
  tier::codec::CommitteeVersion committee;  // must be number 0
  std::vector<Output> outputs;
};

// [format:1][committee_len:u16][committee bytes][coin_count:u16]
//   coin_count x Output ( [owner.kind:1][owner.id:32][asset_id:4][amount:8] )
// encode throws CodecError on an over-limit output count, a zero amount, a
// non-genesis committee (number != 0), or an invalid committee (the committee
// codec's own rules), so an invalid file is never emitted.
[[nodiscard]] std::vector<tier::crypto::Byte> encode_genesis(const GenesisFile& genesis);

// Returns std::nullopt on unknown format, a malformed/non-genesis committee, a
// count above kMaxGenesisOutputs, a zero output amount, truncation, or trailing
// bytes.
[[nodiscard]] std::optional<GenesisFile> decode_genesis(tier::crypto::ByteSpan input);

// A GenesisCoins backed by a decoded output list: index -> output.
class VectorGenesisCoins final : public GenesisCoins {
 public:
  explicit VectorGenesisCoins(std::vector<Output> outputs)
      : outputs_(std::move(outputs)) {}
  [[nodiscard]] std::optional<Output> output(
      std::uint16_t genesis_index) const override;

 private:
  std::vector<Output> outputs_;
};

// A CommitteeSet backed by a fixed list of versions (the bootstrap supplies v0;
// later versions may be appended as the chain learns them). find() matches both
// the version number and the hash, as the interface requires.
class VectorCommitteeSet final : public CommitteeSet {
 public:
  explicit VectorCommitteeSet(std::vector<tier::codec::CommitteeVersion> versions)
      : versions_(std::move(versions)) {}
  [[nodiscard]] const tier::codec::CommitteeVersion* find(
      std::uint64_t number, const Digest256& hash) const override;

 private:
  std::vector<tier::codec::CommitteeVersion> versions_;
};

}  // namespace tier::ledger
