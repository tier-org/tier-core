#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include "tier/codec/committee.hpp"  // CommitteeVersion
#include "tier/crypto/ed25519.hpp"   // Ed25519PublicKey
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"  // GenesisCoins, Output

// The per-network bootstrap (libs/ledger): committee version 0 plus the ordered
// creating outputs of the coins that exist at that committee's start - the
// validator set and the allocations in one place, like a chain's genesis.json.
// The on-disk form is exactly that: a human-readable JSON file committed to the
// repository (genesis/<network>.json), parsed by load_genesis_json
// (genesis_json.hpp). This struct is the parsed in-memory result; there is no
// binary on-disk format and no per-node generation step - one file is authored
// once and read identically by every validator and client.
//
// A running node holds no CommitteeVersion otherwise (membership gossip is not a
// weighted signed set), so this file is where committee 0 comes from. In v0 a
// member's committee key is its node identity key, and genesis-coin spend
// authority is an ordinary owner signature (the holder of the key with
// sha256(pub) == outputs[i].owner.id); no minter privilege exists.
//
// committee.network_id is DERIVED from the content (compute_network_id in
// genesis_json.hpp), not supplied: the identity commits to the exact committee
// and allocation. A genesis coin's genesis_index is its position in the output
// list; its coin_id is compute_coin_id(committee.network_id, index) and is NOT
// stored. Existence of a genesis coin is proven by the list, which
// validate_transfer reads through GenesisCoins; genesis coins are never written
// to the lock/spent store (free == absent).
namespace tier::ledger {

inline constexpr std::size_t kMaxGenesisOutputs = 65535;  // genesis_index is u16
inline constexpr std::size_t kMaxGenesisModules = 255;    // module_index is u8

// A state-module instance declared at genesis (e.g. the foundation multisig that
// custodies the emission). The instance address (mda) is keyless and derived
// from a random creation salt only - compute_module_address(type, salt) - so the
// signer set can be rotated later without moving the address or the coins it
// owns. `threshold`/`members` are the INITIAL signer set the module starts from;
// they are committed into network_id but are mutable state once the shard runs.
struct GenesisModule {
  std::uint16_t type = 0;
  Digest256 salt{};                                   // 32-byte MDA seed
  std::uint16_t threshold = 0;
  std::vector<tier::crypto::Ed25519PublicKey> members;
  Digest256 mda{};  // computed: compute_module_address(type, salt)
};

struct GenesisFile {
  tier::codec::CommitteeVersion committee;  // must be number 0
  std::vector<Output> outputs;
  std::vector<GenesisModule> modules;  // declared state-module instances
};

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
