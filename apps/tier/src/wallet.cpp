#include "wallet.hpp"

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <utility>

#include "session.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/core/control.hpp"
#include "tier/core/genesis_path.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/genesis_json.hpp"
#include "tier/ledger/payment_client.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/modules/multisig/multisig.hpp"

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

// The ledger's view of a stored coin owned by `owner`: its genesis index, or
// its parent transaction and certificate from the stored proof.
std::optional<tier::ledger::SpendCoin> spend_coin_of(const tier::cli::WalletCoin& c,
                                                     const tier::ledger::Owner& owner,
                                                     std::string& err) {
  if (c.source == 0) {
    if (!c.genesis_index) {
      err = "stored genesis coin " + c.coin_id + " has no index";
      return std::nullopt;
    }
    tier::ledger::SpendCoin s;
    s.coin = tier::codec::Output{owner, c.asset_id, c.amount};
    s.genesis_index = *c.genesis_index;
    return s;
  }
  const auto parent = tier::ledger::decode_transfer_commit(
      tier::crypto::ByteSpan(c.proof.data(), c.proof.size()));
  auto s = parent && c.output_index
               ? tier::ledger::tx_spend_coin(parent->transfer.body,
                                             parent->cert, *c.output_index)
               : std::nullopt;
  if (!s) {
    err = "stored proof of coin " + c.coin_id + " is corrupt";
    return std::nullopt;
  }
  return s;
}

// Build the spend of `coins` (owned by `owner`; signed by `id`, or keyless
// for a module) paying `recipient`.
std::optional<PlannedSpend> build_planned(const Wallet& w,
                                          const tier::crypto::NodeIdentity* id,
                                          const tier::ledger::Owner& owner,
                                          std::vector<tier::cli::WalletCoin> coins,
                                          const tier::ledger::Owner& recipient,
                                          std::uint64_t amount, std::uint64_t fee,
                                          std::string& err) {
  std::vector<tier::ledger::SpendCoin> in;
  in.reserve(coins.size());
  for (const auto& c : coins) {
    auto s = spend_coin_of(c, owner, err);
    if (!s) {
      return std::nullopt;
    }
    in.push_back(std::move(*s));
  }
  auto transfer = tier::ledger::build_spend(
      w.genesis.committee, id != nullptr ? &id->signer() : nullptr, in, recipient,
      amount, fee);
  if (!transfer) {
    err = "cannot build the transfer from the chosen coins";
    return std::nullopt;
  }
  return PlannedSpend{std::move(*transfer), std::move(coins)};
}

bool coin_less(const tier::cli::WalletCoin& a, const tier::cli::WalletCoin& b) {
  return a.amount != b.amount ? a.amount < b.amount : a.coin_id < b.coin_id;
}

// Every multisig instance the wallet tracks, as (MDA, hex).
std::vector<std::pair<tier::crypto::Digest256, std::string>> known_modules(
    const Wallet& w) {
  std::vector<std::pair<tier::crypto::Digest256, std::string>> out;
  for (const auto& m : w.store.multisigs()) {
    const auto pk = parse_pubkey_hex(m.mda);  // any 32-byte hex
    if (!pk) {
      continue;
    }
    tier::crypto::Digest256 d{};
    std::copy(pk->begin(), pk->end(), d.begin());
    out.emplace_back(d, m.mda);
  }
  return out;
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
  // Genesis coins of the multisigs we track (owner id = the MDA).
  register_genesis_multisig(w.store, w.genesis);
  const auto modules = known_modules(w);
  for (std::size_t i = 0; i < w.genesis.outputs.size(); ++i) {
    const auto& out = w.genesis.outputs[i];
    if (out.owner.kind != tier::codec::kOwnerKindModule) {
      continue;
    }
    for (const auto& [mda, mda_hex] : modules) {
      if (out.owner.id != mda) {
        continue;
      }
      tier::cli::WalletCoin c;
      c.coin_id = hex_of(tier::codec::compute_coin_id(
          w.genesis.committee.network_id, static_cast<std::uint16_t>(i)));
      c.owner_id = mda_hex;
      c.asset_id = out.asset_id;
      c.amount = out.amount;
      c.source = 0;
      c.genesis_index = static_cast<std::uint16_t>(i);
      c.status = 0;
      w.store.add_coin(c);
    }
  }
  return w;
}

std::optional<PlannedSpend> plan_payment(const Wallet& w,
                                         const tier::crypto::NodeIdentity& id,
                                         const tier::crypto::Digest256& to_owner,
                                         std::uint64_t amount, std::uint64_t fee,
                                         std::string& err) {
  return plan_payment_to(w, id, tier::ledger::Owner{1, to_owner}, amount, fee,
                         err);
}

std::optional<std::vector<tier::cli::WalletCoin>> select_coins(
    std::vector<tier::cli::WalletCoin> candidates, std::uint64_t need,
    std::string& err) {
  std::sort(candidates.begin(), candidates.end(), coin_less);
  for (const auto& c : candidates) {
    if (c.amount >= need) {
      return std::vector<tier::cli::WalletCoin>{c};  // smallest that covers
    }
  }
  // Largest first until covered.
  std::vector<tier::cli::WalletCoin> picked;
  std::uint64_t sum = 0;
  std::uint64_t total = 0;
  for (const auto& c : candidates) {
    total = c.amount > UINT64_MAX - total ? UINT64_MAX : total + c.amount;
  }
  for (auto it = candidates.rbegin();
       it != candidates.rend() && sum < need &&
       picked.size() < tier::codec::kMaxTransferInputs;
       ++it) {
    picked.push_back(*it);
    sum = it->amount > UINT64_MAX - sum ? UINT64_MAX : sum + it->amount;
  }
  if (sum < need) {
    if (total < need) {
      err = "not enough funds: " + std::to_string(total) +
            " spendable (asset 0), " + std::to_string(need) + " needed";
    } else {
      err = "paying " + std::to_string(need) + " takes more than " +
            std::to_string(tier::codec::kMaxTransferInputs) +
            " coins; merge small coins first (`tier wallet consolidate`)";
    }
    return std::nullopt;
  }
  // Drop the smallest picked coins the others already cover.
  std::sort(picked.begin(), picked.end(), coin_less);
  while (picked.size() > 1 && sum - picked.front().amount >= need) {
    sum -= picked.front().amount;
    picked.erase(picked.begin());
  }
  return picked;
}

std::optional<PlannedSpend> plan_payment_to(const Wallet& w,
                                            const tier::crypto::NodeIdentity& id,
                                            const tier::ledger::Owner& recipient,
                                            std::uint64_t amount,
                                            std::uint64_t fee, std::string& err) {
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
  std::vector<tier::cli::WalletCoin> free;
  for (auto& c : w.store.spendable(w.owner_hex)) {
    if (c.asset_id == 0) {
      free.push_back(std::move(c));
    }
  }
  auto coins = select_coins(std::move(free), amount + fee, err);
  if (!coins) {
    return std::nullopt;
  }
  return build_planned(w, &id, tier::ledger::Owner{1, w.owner_id},
                       std::move(*coins), recipient, amount, fee, err);
}

std::optional<PlannedSpend> plan_consolidation(const Wallet& w,
                                               const tier::crypto::NodeIdentity& id,
                                               std::uint64_t fee, std::string& err) {
  if (owner_id_of(id.public_key()) != w.owner_id) {
    err = "identity does not own this wallet view";
    return std::nullopt;
  }
  std::vector<tier::cli::WalletCoin> coins;
  for (auto& c : w.store.spendable(w.owner_hex)) {  // smallest first
    if (c.asset_id == 0 && coins.size() < tier::codec::kMaxTransferInputs) {
      coins.push_back(std::move(c));
    }
  }
  if (coins.size() < 2) {
    err = "nothing to merge: fewer than two spendable coins";
    return std::nullopt;
  }
  std::uint64_t sum = 0;
  for (const auto& c : coins) {
    if (c.amount > UINT64_MAX - sum) {
      err = "coin amounts overflow";
      return std::nullopt;
    }
    sum += c.amount;
  }
  if (fee >= sum) {
    err = "the fee takes the whole amount";
    return std::nullopt;
  }
  const tier::ledger::Owner self{1, w.owner_id};
  return build_planned(w, &id, self, std::move(coins), self, sum - fee, fee, err);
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
  for (const auto& c : spend.coins) {
    w.store.mark_spent(c.coin_id, hex_of(tx_hash));
  }
  w.store.drop_pending(hex_of(tx_hash));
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
  const auto& body = msg->transfer.body;
  for (const auto& owned : tier::ledger::scan_owned_outputs(body, w.owner_id)) {
    auto c = owned_coin(w, owned, proof);
    w.store.add_coin(c);
    added.push_back(std::move(c));
  }
  // Outputs owned by a multisig we track: its incoming payments and its change.
  const auto tx_hash = tier::ledger::transfer_hash(msg->transfer);
  const auto modules = known_modules(w);
  for (std::size_t i = 0; i < body.outputs.size(); ++i) {
    const auto& out = body.outputs[i];
    if (out.owner.kind != tier::codec::kOwnerKindModule) {
      continue;
    }
    for (const auto& [mda, mda_hex] : modules) {
      if (out.owner.id != mda) {
        continue;
      }
      const auto idx = static_cast<std::uint16_t>(i);
      tier::cli::WalletCoin c;
      c.coin_id = hex_of(tier::codec::compute_coin_id(tx_hash, idx));
      c.owner_id = mda_hex;
      c.asset_id = out.asset_id;
      c.amount = out.amount;
      c.source = 1;
      c.output_index = idx;
      c.proof = proof;
      c.status = 0;
      if (!w.store.coin(c.coin_id)) {
        w.store.add_coin(c);
        added.push_back(std::move(c));
      }
    }
  }
  // Coins of ours this transfer consumed (a multisig spend another member
  // submitted, or our own spend from another device) are spent now.
  // A coin in one of our pending spends is spent now too: in that spend (it
  // committed), or in another one (that pending spend can never commit; its
  // other coins are free again).
  const std::string tx_hex = hex_of(tx_hash);
  for (const auto& in : body.inputs) {
    const auto c = w.store.coin(hex_of(in.coin_id));
    if (!c || c->status == 2) {
      continue;
    }
    if (c->status == 1 && c->spent_tx != tx_hex) {
      (void)w.store.abandon_pending(c->spent_tx);
    }
    w.store.mark_spent(c->coin_id, tx_hex);
  }
  w.store.drop_pending(tx_hex);
  return added;
}

std::optional<PlannedSpend> plan_multisig_spend(
    const Wallet& w, const tier::crypto::Digest256& mda,
    const tier::ledger::Owner& recipient, std::uint64_t amount,
    std::uint64_t fee, const std::set<std::string>& busy, std::string& err) {
  if (amount == 0) {
    err = "amount must be positive";
    return std::nullopt;
  }
  if (fee > std::numeric_limits<std::uint64_t>::max() - amount) {
    err = "amount + fee overflows";
    return std::nullopt;
  }
  std::vector<tier::cli::WalletCoin> free;
  for (auto& c : w.store.spendable(hex_of(mda))) {
    if (c.asset_id == 0 && busy.count(c.coin_id) == 0) {
      free.push_back(std::move(c));
    }
  }
  auto coins = select_coins(std::move(free), amount + fee, err);
  if (!coins) {
    err = "multisig: " + err +
          " (free coins this wallet knows; coins of open proposals and "
          "authorized or unconfirmed spends are skipped)";
    return std::nullopt;
  }
  return build_planned(w, nullptr,
                       tier::ledger::Owner{tier::codec::kOwnerKindModule, mda},
                       std::move(*coins), recipient, amount, fee, err);
}

std::optional<tier::ledger::Transfer> module_transfer_from_body(
    const Wallet& w, const tier::ledger::TransferBody& body, std::string& err) {
  tier::ledger::Transfer t;
  t.body = body;
  t.witnesses.assign(body.inputs.size(), tier::ledger::Signature{});
  for (const auto& in : body.inputs) {
    if (in.source != tier::codec::InputSource::transaction) {
      continue;
    }
    const std::string id = hex_of(in.coin_id);
    const auto c = w.store.coin(id);
    const auto parent =
        c ? tier::ledger::decode_transfer_commit(
                tier::crypto::ByteSpan(c->proof.data(), c->proof.size()))
          : std::nullopt;
    if (!parent ||
        tier::ledger::transfer_hash(parent->transfer) != in.parent_tx_hash) {
      err = "this wallet has no proof for input coin " + id +
            " (run `tier wallet receive` to take in the multisig's parcels)";
      return std::nullopt;
    }
    t.input_proofs.push_back(
        tier::ledger::InputProof{parent->transfer.body, parent->cert});
  }
  return t;
}

namespace {

std::optional<std::uint16_t> member_index(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer, std::string& err) {
  const auto& pub = signer.public_key();
  for (std::size_t i = 0; i < members.size(); ++i) {
    if (members[i] == pub) {
      return static_cast<std::uint16_t>(i);
    }
  }
  err = "the signer is not a member of the multisig";
  return std::nullopt;
}

}  // namespace

std::optional<tier::ledger::GenesisModule> genesis_multisig(
    const tier::ledger::GenesisFile& genesis, std::string& err) {
  std::optional<tier::ledger::GenesisModule> found;
  for (const auto& m : genesis.modules) {
    if (m.type != tier::modules::multisig::kType) {
      continue;
    }
    if (found) {
      err = "genesis declares more than one multisig module";
      return std::nullopt;
    }
    found = m;
  }
  if (!found) {
    err = "genesis declares no multisig module";
  }
  return found;
}

void register_genesis_multisig(tier::cli::WalletStore& store,
                               const tier::ledger::GenesisFile& genesis) {
  std::string err;
  const auto mod = genesis_multisig(genesis, err);
  if (!mod) {
    return;
  }
  const std::string mda = hex_of(mod->mda);
  if (store.multisig_by_mda(mda)) {
    return;
  }
  tier::cli::WalletMultisig m;
  m.label = "foundation";
  if (store.multisig(m.label)) {
    m.label += "-" + mda.substr(0, 8);
  }
  m.salt = hex_of(mod->salt);
  m.threshold = mod->threshold;
  for (const auto& k : mod->members) {
    m.members.push_back(hex_of(k));
  }
  m.mda = mda;
  (void)store.add_multisig(m);
}

std::vector<std::uint8_t> shard_submit_frame(
    const std::vector<std::uint8_t>& request) {
  constexpr std::uint8_t kSubmit = 2;  // ShardService::Kind::kSubmit
  std::vector<std::uint8_t> frame;
  frame.reserve(request.size() + 2);
  frame.push_back(
      static_cast<std::uint8_t>(tier::core::ControlType::shard_message));
  frame.push_back(kSubmit);
  frame.insert(frame.end(), request.begin(), request.end());
  return frame;
}

std::optional<std::vector<std::uint8_t>> multisig_approve_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer,
    const tier::crypto::Digest256& tx_hash, std::string& err,
    const std::vector<std::uint8_t>& body) {
  const auto idx = member_index(members, signer, err);
  if (!idx) {
    return std::nullopt;
  }
  const auto sig =
      signer.signer().sign(tier::crypto::ByteSpan(tx_hash.data(), tx_hash.size()));
  return shard_submit_frame(tier::modules::multisig::encode_spend_approve_with_body(
      tx_hash, *idx, tier::crypto::ByteSpan(sig.data(), sig.size()),
      tier::crypto::ByteSpan(body.data(), body.size())));
}

std::optional<std::vector<std::uint8_t>> multisig_settle_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer, std::uint64_t epoch,
    const std::vector<tier::crypto::Digest256>& txs, std::string& err) {
  namespace ms = tier::modules::multisig;
  if (txs.empty() || txs.size() > ms::kMaxSettleBatch) {
    err = "settle batch must hold 1.." + std::to_string(ms::kMaxSettleBatch) +
          " spends";
    return std::nullopt;
  }
  const auto idx = member_index(members, signer, err);
  if (!idx) {
    return std::nullopt;
  }
  const auto payload = ms::encode_settle_payload(epoch, txs);
  const tier::crypto::ByteSpan p(payload.data(), payload.size());
  const auto digest = ms::settle_digest(p);
  const auto sig =
      signer.signer().sign(tier::crypto::ByteSpan(digest.data(), digest.size()));
  return shard_submit_frame(
      ms::encode_settle(p, *idx, tier::crypto::ByteSpan(sig.data(), sig.size())));
}

std::optional<std::vector<std::uint8_t>> multisig_set_config_payload_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer,
    const std::vector<std::uint8_t>& payload, std::string& err) {
  namespace ms = tier::modules::multisig;
  const auto idx = member_index(members, signer, err);
  if (!idx) {
    return std::nullopt;
  }
  const tier::crypto::ByteSpan p(payload.data(), payload.size());
  const auto digest = ms::set_config_digest(p);
  const auto sig =
      signer.signer().sign(tier::crypto::ByteSpan(digest.data(), digest.size()));
  return shard_submit_frame(ms::encode_set_config_approve(
      p, *idx, tier::crypto::ByteSpan(sig.data(), sig.size())));
}

std::optional<std::vector<std::uint8_t>> multisig_set_config_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer, std::uint64_t epoch,
    std::uint16_t new_threshold,
    const std::vector<tier::crypto::Ed25519PublicKey>& new_members,
    std::string& err) {
  namespace ms = tier::modules::multisig;
  if (new_members.empty() || new_members.size() > ms::kMaxMembers ||
      new_threshold == 0 || new_threshold > new_members.size()) {
    err = "need 1..64 members and a threshold in 1..members";
    return std::nullopt;
  }
  const auto idx = member_index(members, signer, err);
  if (!idx) {
    return std::nullopt;
  }
  const auto payload =
      ms::encode_set_config_payload(epoch, new_threshold, new_members);
  const auto digest =
      ms::set_config_digest(tier::crypto::ByteSpan(payload.data(), payload.size()));
  const auto sig =
      signer.signer().sign(tier::crypto::ByteSpan(digest.data(), digest.size()));
  return shard_submit_frame(ms::encode_set_config_approve(
      tier::crypto::ByteSpan(payload.data(), payload.size()), *idx,
      tier::crypto::ByteSpan(sig.data(), sig.size())));
}

std::optional<tier::ledger::Transfer> plan_module_spend(
    const tier::ledger::GenesisFile& genesis, std::uint64_t coin_index,
    const tier::crypto::Digest256& to_owner, std::uint64_t amount,
    std::uint64_t fee, std::string& err) {
  if (coin_index >= genesis.outputs.size()) {
    err = "coin index " + std::to_string(coin_index) + " out of range (" +
          std::to_string(genesis.outputs.size()) + " genesis coins)";
    return std::nullopt;
  }
  const auto& coin = genesis.outputs[coin_index];
  if (coin.owner.kind != tier::codec::kOwnerKindModule) {
    err = "genesis coin " + std::to_string(coin_index) +
          " is not module-owned; use `tier wallet pay` for key-owned coins";
    return std::nullopt;
  }
  auto t = tier::ledger::build_genesis_module_spend(
      genesis.committee, static_cast<std::uint16_t>(coin_index), coin,
      tier::ledger::Owner{1, to_owner}, amount, fee);
  if (!t) {
    err = "cannot build the spend (amount 0, or amount + fee exceeds the coin)";
  }
  return t;
}

}  // namespace tier::client
