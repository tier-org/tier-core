#include "tier/ledger/payment_client.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

#include "tier/codec/coin.hpp"       // compute_coin_id
#include "tier/codec/committee.hpp"  // committee_version_hash
#include "tier/crypto/hash.hpp"      // sha256

namespace tier::ledger {

using tier::codec::InputRef;
using tier::codec::InputSource;

std::optional<SpendCoin> tx_spend_coin(const TransferBody& parent_body,
                                       const Certificate& parent_cert,
                                       std::uint16_t output_index) {
  if (output_index >= parent_body.outputs.size()) {
    return std::nullopt;
  }
  SpendCoin c;
  c.coin = parent_body.outputs[output_index];
  c.source = InputSource::transaction;
  c.parent_body = parent_body;
  c.parent_cert = parent_cert;
  c.output_index = output_index;
  return c;
}

std::optional<Transfer> build_spend(const CommitteeVersion& committee,
                                    const tier::crypto::Ed25519Signer* owner,
                                    const std::vector<SpendCoin>& coins,
                                    const Owner& recipient, std::uint64_t amount,
                                    std::uint64_t fee) {
  if (amount == 0 || coins.empty() ||
      coins.size() > tier::codec::kMaxTransferInputs) {
    return std::nullopt;
  }
  // One owner for all inputs: the signer's key, or one module.
  Owner change_owner;
  if (owner != nullptr) {
    change_owner = Owner{1, tier::crypto::sha256(owner->public_key_bytes())};
  } else {
    change_owner = coins.front().coin.owner;
    if (change_owner.kind != tier::codec::kOwnerKindModule) {
      return std::nullopt;
    }
  }
  const tier::codec::AssetId asset = coins.front().coin.asset_id;
  std::uint64_t sum = 0;
  Transfer t;
  t.body.network_id = committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(committee);
  for (const auto& c : coins) {
    if (c.coin.owner.kind != change_owner.kind ||
        c.coin.owner.id != change_owner.id || c.coin.asset_id != asset) {
      return std::nullopt;
    }
    if (c.coin.amount > UINT64_MAX - sum) {
      return std::nullopt;
    }
    sum += c.coin.amount;
    InputRef in;
    if (owner != nullptr) {
      in.owner_pub = owner->public_key_bytes();
    }  // module input: keyless, owner_pub zero
    in.source = c.source;
    if (c.source == InputSource::genesis) {
      in.genesis_index = c.genesis_index;
      in.coin_id = tier::codec::compute_coin_id(committee.network_id, c.genesis_index);
    } else {
      if (c.output_index >= c.parent_body.outputs.size()) {
        return std::nullopt;
      }
      const Output& out = c.parent_body.outputs[c.output_index];
      if (out.owner.kind != c.coin.owner.kind || out.owner.id != c.coin.owner.id ||
          out.asset_id != c.coin.asset_id || out.amount != c.coin.amount) {
        return std::nullopt;  // the proof does not show this coin
      }
      in.parent_tx_hash = tier::codec::transfer_tx_hash(c.parent_body);
      in.output_index = c.output_index;
      in.coin_id = tier::codec::compute_coin_id(in.parent_tx_hash, c.output_index);
      t.input_proofs.push_back(InputProof{c.parent_body, c.parent_cert});
    }
    for (const auto& prev : t.body.inputs) {
      if (prev.coin_id == in.coin_id) {
        return std::nullopt;  // the same coin twice
      }
    }
    t.body.inputs.push_back(in);
  }
  // Conservation: amount + fee must not exceed the inputs (no overflow).
  if (amount > sum || fee > sum - amount) {
    return std::nullopt;
  }
  const std::uint64_t change = sum - amount - fee;
  t.body.outputs.push_back(Output{recipient, asset, amount});
  if (change > 0) {
    t.body.outputs.push_back(Output{change_owner, asset, change});
  }
  t.body.fee = fee;
  if (owner != nullptr) {
    const auto h = tier::codec::transfer_tx_hash(t.body);
    const auto raw = owner->sign(h);
    Signature w{};
    std::copy(raw.begin(), raw.end(), w.begin());
    t.witnesses.assign(t.body.inputs.size(), w);
  } else {
    t.witnesses.assign(t.body.inputs.size(), Signature{});
  }
  return t;
}

std::optional<Transfer> build_genesis_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    std::uint16_t genesis_index, const Output& coin, const Owner& recipient,
    std::uint64_t amount, std::uint64_t fee) {
  SpendCoin c;
  c.coin = coin;
  c.genesis_index = genesis_index;
  return build_spend(committee, &owner, {c}, recipient, amount, fee);
}

std::optional<Transfer> build_genesis_module_spend(
    const CommitteeVersion& committee, std::uint16_t genesis_index,
    const Output& coin, const Owner& recipient, std::uint64_t amount,
    std::uint64_t fee) {
  SpendCoin c;
  c.coin = coin;
  c.genesis_index = genesis_index;
  return build_spend(committee, nullptr, {c}, recipient, amount, fee);
}

std::optional<Transfer> build_tx_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    const TransferBody& parent_body, const Certificate& parent_cert,
    std::uint16_t output_index, const Owner& recipient, std::uint64_t amount,
    std::uint64_t fee) {
  const auto c = tx_spend_coin(parent_body, parent_cert, output_index);
  if (!c) {
    return std::nullopt;
  }
  return build_spend(committee, &owner, {*c}, recipient, amount, fee);
}

std::optional<Transfer> build_tx_module_spend(
    const CommitteeVersion& committee, const TransferBody& parent_body,
    const Certificate& parent_cert, std::uint16_t output_index,
    const Owner& recipient, std::uint64_t amount, std::uint64_t fee) {
  const auto c = tx_spend_coin(parent_body, parent_cert, output_index);
  if (!c) {
    return std::nullopt;
  }
  return build_spend(committee, nullptr, {*c}, recipient, amount, fee);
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
