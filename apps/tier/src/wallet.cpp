#include "wallet.hpp"

#include <fstream>
#include <iterator>
#include <limits>
#include <utility>

#include "session.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/core/genesis_path.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/genesis_json.hpp"
#include "tier/ledger/payment_client.hpp"
#include "tier/ledger/quorum.hpp"

namespace tier::client {
namespace {

std::string hex_of(tier::crypto::ByteSpan b) { return to_hex(b); }

tier::cli::WalletCoin owned_coin(const Wallet& w,
                                 const tier::ledger::OwnedOutput& owned,
                                 const std::vector<std::uint8_t>& parcel) {
  tier::cli::WalletCoin c;
  c.coin_id = hex_of(owned.coin_id);
  c.owner_id = w.owner_hex;
  c.asset_id = owned.output.asset_id;
  c.amount = owned.output.amount;
  c.source = 1;
  c.output_index = owned.output_index;
  c.proof = parcel;
  c.status = 0;
  return c;
}

}  // namespace

std::string wallet_keystore_dir(const std::string& home) {
  return home + "/wallet/keystore";
}

std::string wallet_db_path(const std::string& home, const std::string& network) {
  return home + "/wallet/" + network + ".db";
}

tier::crypto::Digest256 owner_id_of(const tier::crypto::Ed25519PublicKey& pub) {
  return tier::crypto::sha256(tier::crypto::ByteSpan(pub.data(), pub.size()));
}

std::optional<tier::ledger::GenesisFile> load_genesis(const std::string& network,
                                                      std::string& err) {
  const auto path = tier::core::genesis_path_for(network);
  if (!path) {
    err = "no genesis for network " + network + " (set TIER_GENESIS)";
    return std::nullopt;
  }
  std::ifstream in(*path, std::ios::binary);
  if (!in) {
    err = "cannot open genesis " + *path;
    return std::nullopt;
  }
  const std::string raw((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
  std::string why;
  auto gen = tier::ledger::load_genesis_json(raw, network, &why);
  if (!gen) {
    err = "bad genesis " + *path + ": " + why;
    return std::nullopt;
  }
  return gen;
}

std::optional<Wallet> open_wallet(const std::string& db_path,
                                  const std::string& network,
                                  tier::ledger::GenesisFile genesis,
                                  const tier::crypto::Ed25519PublicKey& owner,
                                  std::string& err) {
  auto store = tier::cli::WalletStore::open(db_path);
  if (!store) {
    err = "cannot open wallet " + db_path;
    return std::nullopt;
  }
  const auto& net_id = genesis.committee.network_id;
  if (!store->bind_network(network, hex_of(net_id))) {
    err = "wallet " + db_path + " belongs to a different network";
    return std::nullopt;
  }
  Wallet w{std::move(genesis), std::move(*store), owner_id_of(owner), {}};
  w.owner_hex = hex_of(w.owner_id);
  for (std::size_t i = 0; i < w.genesis.outputs.size(); ++i) {
    const auto& out = w.genesis.outputs[i];
    if (out.owner.kind != 1 || out.owner.id != w.owner_id) {
      continue;
    }
    tier::cli::WalletCoin c;
    c.coin_id = hex_of(tier::codec::compute_coin_id(
        w.genesis.committee.network_id, static_cast<std::uint16_t>(i)));
    c.owner_id = w.owner_hex;
    c.asset_id = out.asset_id;
    c.amount = out.amount;
    c.source = 0;
    c.genesis_index = static_cast<std::uint16_t>(i);
    c.status = 0;
    w.store.add_coin(c);
  }
  return w;
}

std::optional<PlannedSpend> plan_payment(const Wallet& w,
                                         const tier::crypto::NodeIdentity& id,
                                         const tier::crypto::Digest256& to_owner,
                                         std::uint64_t amount, std::uint64_t fee,
                                         std::string& err) {
  if (amount == 0) {
    err = "amount must be positive";
    return std::nullopt;
  }
  if (owner_id_of(id.public_key()) != w.owner_id) {
    err = "identity does not own this wallet view";
    return std::nullopt;
  }
  if (fee > std::numeric_limits<std::uint64_t>::max() - amount) {
    err = "amount + fee overflows";
    return std::nullopt;
  }
  const std::uint64_t need = amount + fee;
  std::optional<tier::cli::WalletCoin> chosen;
  for (const auto& c : w.store.spendable(w.owner_hex)) {
    if (c.asset_id == 0 && c.amount >= need) {
      chosen = c;
      break;
    }
  }
  if (!chosen) {
    err = "no single spendable coin covers " + std::to_string(need) +
          " (asset 0); multi-input spends are not in v0";
    return std::nullopt;
  }
  const tier::ledger::Owner recipient{1, to_owner};
  std::optional<tier::ledger::Transfer> transfer;
  if (chosen->source == 0) {
    if (!chosen->genesis_index) {
      err = "stored genesis coin has no index";
      return std::nullopt;
    }
    const tier::codec::Output coin{tier::ledger::Owner{1, w.owner_id},
                                   chosen->asset_id, chosen->amount};
    transfer = tier::ledger::build_genesis_spend(
        w.genesis.committee, id.signer(), *chosen->genesis_index, coin,
        recipient, amount, fee);
  } else {
    const auto parent = tier::ledger::decode_transfer_commit(
        tier::crypto::ByteSpan(chosen->proof.data(), chosen->proof.size()));
    if (!parent || !chosen->output_index) {
      err = "stored coin proof is corrupt";
      return std::nullopt;
    }
    transfer = tier::ledger::build_tx_spend(
        w.genesis.committee, id.signer(), parent->transfer.body, parent->cert,
        *chosen->output_index, recipient, amount, fee);
  }
  if (!transfer) {
    err = "cannot build transfer";
    return std::nullopt;
  }
  return PlannedSpend{std::move(*transfer), std::move(*chosen)};
}

std::optional<tier::ledger::CommitMessage> verify_parcel(
    const tier::ledger::GenesisFile& genesis, tier::crypto::ByteSpan parcel) {
  auto msg = tier::ledger::decode_transfer_commit(parcel);
  if (!msg) {
    return std::nullopt;
  }
  const auto committee_hash =
      tier::codec::committee_version_hash(genesis.committee);
  if (msg->transfer.body.network_id != genesis.committee.network_id ||
      msg->cert.committee_hash != committee_hash ||
      msg->cert.tx_hash != tier::ledger::transfer_hash(msg->transfer) ||
      !tier::ledger::verify_certificate(msg->cert, genesis.committee)) {
    return std::nullopt;
  }
  return msg;
}

void apply_own_spend(Wallet& w, const PlannedSpend& spend,
                     const std::vector<std::uint8_t>& parcel) {
  const auto tx_hash = tier::ledger::transfer_hash(spend.transfer);
  w.store.mark_spent(spend.coin.coin_id, hex_of(tx_hash));
  for (const auto& owned :
       tier::ledger::scan_owned_outputs(spend.transfer.body, w.owner_id)) {
    w.store.add_coin(owned_coin(w, owned, parcel));
  }
}

std::vector<tier::cli::WalletCoin> ingest_parcel(
    Wallet& w, const std::vector<std::uint8_t>& parcel) {
  std::vector<tier::cli::WalletCoin> added;
  const auto msg = verify_parcel(
      w.genesis, tier::crypto::ByteSpan(parcel.data(), parcel.size()));
  if (!msg) {
    return added;
  }
  // Store the canonical re-encoding as the proof a later spend will carry.
  const auto proof = tier::ledger::encode_transfer_commit(msg->transfer, msg->cert);
  for (const auto& owned :
       tier::ledger::scan_owned_outputs(msg->transfer.body, w.owner_id)) {
    auto c = owned_coin(w, owned, proof);
    w.store.add_coin(c);
    added.push_back(std::move(c));
  }
  return added;
}

}  // namespace tier::client
