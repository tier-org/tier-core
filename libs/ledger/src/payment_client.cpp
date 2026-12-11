#include "tier/ledger/payment_client.hpp"

#include <algorithm>

#include "tier/codec/coin.hpp"       // compute_coin_id
#include "tier/codec/committee.hpp"  // committee_version_hash
#include "tier/crypto/hash.hpp"      // sha256

namespace tier::ledger {

std::optional<Transfer> build_genesis_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    std::uint16_t genesis_index, const Output& coin, const Owner& recipient,
    std::uint64_t amount, std::uint64_t fee) {
  if (amount == 0) {
    return std::nullopt;
  }
  // The owner key must actually own the coin (v0: single-key owner, kind 1).
  if (coin.owner.kind != 1 ||
      coin.owner.id != tier::crypto::sha256(owner.public_key_bytes())) {
    return std::nullopt;
  }
  // Conservation: amount + fee must not exceed the coin (no unsigned overflow).
  if (amount > coin.amount || fee > coin.amount - amount) {
    return std::nullopt;
  }
  const std::uint64_t change = coin.amount - amount - fee;

  Transfer t;
  t.body.network_id = committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(committee);

  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(committee.network_id, genesis_index);
  in.owner_pub = owner.public_key_bytes();
  in.source = tier::codec::InputSource::genesis;
  in.genesis_index = genesis_index;
  t.body.inputs = {in};

  t.body.outputs.push_back(Output{recipient, coin.asset_id, amount});
  if (change > 0) {
    const Owner change_owner{1, tier::crypto::sha256(owner.public_key_bytes())};
    t.body.outputs.push_back(Output{change_owner, coin.asset_id, change});
  }
  t.body.fee = fee;

  const auto h = tier::codec::transfer_tx_hash(t.body);
  const auto raw = owner.sign(h);
  Signature w{};
  std::copy(raw.begin(), raw.end(), w.begin());
  t.witnesses = {w};
  // A genesis input needs no input proof.
  return t;
}

}  // namespace tier::ledger
