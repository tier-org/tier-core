#include "tier/ledger/payment_client.hpp"

#include <algorithm>
#include <utility>

#include "tier/codec/coin.hpp"       // compute_coin_id
#include "tier/codec/committee.hpp"  // committee_version_hash
#include "tier/crypto/hash.hpp"      // sha256

namespace tier::ledger {
namespace {

using tier::codec::InputRef;
using tier::codec::InputSource;

// Shared tail of every single-input spend: validate ownership and conservation,
// build the recipient (and change) outputs, attach the input proofs, and sign
// the body. `input` is the fully built InputRef for the one coin being spent and
// `coin` its creating output (owner, asset_id, amount).
std::optional<Transfer> assemble_single_input_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    const InputRef& input, const Output& coin, const Owner& recipient,
    std::uint64_t amount, std::uint64_t fee,
    std::vector<InputProof> input_proofs) {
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
  t.body.inputs = {input};
  t.body.outputs.push_back(Output{recipient, coin.asset_id, amount});
  if (change > 0) {
    const Owner change_owner{1, tier::crypto::sha256(owner.public_key_bytes())};
    t.body.outputs.push_back(Output{change_owner, coin.asset_id, change});
  }
  t.body.fee = fee;
  t.input_proofs = std::move(input_proofs);

  const auto h = tier::codec::transfer_tx_hash(t.body);
  const auto raw = owner.sign(h);
  Signature w{};
  std::copy(raw.begin(), raw.end(), w.begin());
  t.witnesses = {w};
  return t;
}

}  // namespace

std::optional<Transfer> build_genesis_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    std::uint16_t genesis_index, const Output& coin, const Owner& recipient,
    std::uint64_t amount, std::uint64_t fee) {
  InputRef in;
  in.coin_id = tier::codec::compute_coin_id(committee.network_id, genesis_index);
  in.owner_pub = owner.public_key_bytes();
  in.source = InputSource::genesis;
  in.genesis_index = genesis_index;
  // A genesis input needs no input proof.
  return assemble_single_input_spend(committee, owner, in, coin, recipient,
                                     amount, fee, {});
}

std::optional<Transfer> build_genesis_module_spend(
    const CommitteeVersion& committee, std::uint16_t genesis_index,
    const Output& coin, const Owner& recipient, std::uint64_t amount,
    std::uint64_t fee) {
  if (amount == 0) {
    return std::nullopt;
  }
  if (coin.owner.kind != tier::codec::kOwnerKindModule) {
    return std::nullopt;
  }
  // Conservation: amount + fee must not exceed the coin (no unsigned overflow).
  if (amount > coin.amount || fee > coin.amount - amount) {
    return std::nullopt;
  }
  const std::uint64_t change = coin.amount - amount - fee;

  InputRef in;
  in.coin_id = tier::codec::compute_coin_id(committee.network_id, genesis_index);
  in.owner_pub = {};  // module input: keyless, owner_pub must be zero
  in.source = InputSource::genesis;
  in.genesis_index = genesis_index;

  Transfer t;
  t.body.network_id = committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(committee);
  t.body.inputs = {in};
  t.body.outputs.push_back(Output{recipient, coin.asset_id, amount});
  if (change > 0) {
    // Change returns to the same module (its MDA), staying under the multisig.
    t.body.outputs.push_back(Output{coin.owner, coin.asset_id, change});
  }
  t.body.fee = fee;
  // A genesis input needs no input proof. Module input: witness must be zero.
  t.witnesses = {Signature{}};
  return t;
}

std::optional<Transfer> build_tx_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    const TransferBody& parent_body, const Certificate& parent_cert,
    std::uint16_t output_index, const Owner& recipient, std::uint64_t amount,
    std::uint64_t fee) {
  if (output_index >= parent_body.outputs.size()) {
    return std::nullopt;
  }
  const Output coin = parent_body.outputs[output_index];
  const auto parent_tx = tier::codec::transfer_tx_hash(parent_body);

  InputRef in;
  in.coin_id = tier::codec::compute_coin_id(parent_tx, output_index);
  in.owner_pub = owner.public_key_bytes();
  in.source = InputSource::transaction;
  in.parent_tx_hash = parent_tx;
  in.output_index = output_index;

  std::vector<InputProof> proofs;
  proofs.push_back(InputProof{parent_body, parent_cert});
  return assemble_single_input_spend(committee, owner, in, coin, recipient,
                                     amount, fee, std::move(proofs));
}

std::optional<Transfer> build_tx_module_spend(
    const CommitteeVersion& committee, const TransferBody& parent_body,
    const Certificate& parent_cert, std::uint16_t output_index,
    const Owner& recipient, std::uint64_t amount, std::uint64_t fee) {
  if (output_index >= parent_body.outputs.size() || amount == 0) {
    return std::nullopt;
  }
  const Output coin = parent_body.outputs[output_index];
  if (coin.owner.kind != tier::codec::kOwnerKindModule) {
    return std::nullopt;
  }
  if (amount > coin.amount || fee > coin.amount - amount) {
    return std::nullopt;
  }
  const std::uint64_t change = coin.amount - amount - fee;
  const auto parent_tx = tier::codec::transfer_tx_hash(parent_body);

  InputRef in;
  in.coin_id = tier::codec::compute_coin_id(parent_tx, output_index);
  in.owner_pub = {};  // module input: keyless
  in.source = InputSource::transaction;
  in.parent_tx_hash = parent_tx;
  in.output_index = output_index;

  Transfer t;
  t.body.network_id = committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(committee);
  t.body.inputs = {in};
  t.body.outputs.push_back(Output{recipient, coin.asset_id, amount});
  if (change > 0) {
    t.body.outputs.push_back(Output{coin.owner, coin.asset_id, change});
  }
  t.body.fee = fee;
  t.witnesses = {Signature{}};
  t.input_proofs.push_back(InputProof{parent_body, parent_cert});
  return t;
}

std::vector<OwnedOutput> scan_owned_outputs(
    const TransferBody& body, const tier::crypto::Digest256& owner_id) {
  std::vector<OwnedOutput> owned;
  const auto tx_hash = tier::codec::transfer_tx_hash(body);
  for (std::size_t i = 0; i < body.outputs.size(); ++i) {
    const Output& out = body.outputs[i];
    if (out.owner.kind != 1 || out.owner.id != owner_id) {
      continue;
    }
    const auto idx = static_cast<std::uint16_t>(i);
    owned.push_back(
        OwnedOutput{idx, out, tier::codec::compute_coin_id(tx_hash, idx)});
  }
  return owned;
}

}  // namespace tier::ledger
