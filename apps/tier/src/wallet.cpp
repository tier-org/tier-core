#include "wallet.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <map>
#include <set>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <utility>

#include "session.hpp"
#include "tier/app/frame.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/core/control.hpp"
#include "tier/core/genesis_path.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/ledger/genesis_json.hpp"
#include "tier/ledger/payment_client.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/asset_name.hpp"
#include "tier/modules/assets/assets.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/msg/sealed.hpp"

namespace tier::client {
namespace {

std::string hex_of(tier::crypto::ByteSpan b) { return to_hex(b); }

tier::cli::WalletCoin owned_coin(const std::string& owner_hex,
                                 const tier::ledger::OwnedOutput& owned,
                                 const std::vector<std::uint8_t>& parcel) {
  tier::cli::WalletCoin c;
  c.coin_id = hex_of(owned.coin_id);
  c.owner_id = owner_hex;
  c.asset_id = owned.output.asset_id;
  c.amount = owned.output.amount;
  c.source = 1;
  c.output_index = owned.output_index;
  c.proof = parcel;
  c.status = 0;
  return c;
}

// The outputs of `body` owned by `owner` (any owner kind), with their coin ids.
std::vector<tier::ledger::OwnedOutput> owned_outputs(const tier::ledger::TransferBody& body,
                                                     const tier::ledger::Owner& owner) {
  std::vector<tier::ledger::OwnedOutput> out;
  const auto tx = tier::codec::transfer_tx_hash(body);
  for (std::size_t i = 0; i < body.outputs.size(); ++i) {
    const auto& o = body.outputs[i];
    if (o.owner.kind == owner.kind && o.owner.id == owner.id) {
      const auto idx = static_cast<std::uint16_t>(i);
      out.push_back(tier::ledger::OwnedOutput{idx, o, tier::codec::compute_coin_id(tx, idx)});
    }
  }
  return out;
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
  const auto parent =
      decode_commit_any(tier::crypto::ByteSpan(c.proof.data(), c.proof.size()));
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

// ---- Wire size of a spend (see spend_budget) ------------------------------

// What a commit adds to its transfer in a parcel: the app frame's header
// (version, type, flags, message id) and the commit's tag and u32 length.
constexpr std::size_t kParcelFraming = 1 + 2 + 1 + tier::app::kMsgIdLen + 5;
// One input beside its proof, at most: the largest input reference (a
// marker's: coin id, owner key, source, module id, marker) and its witness.
constexpr std::size_t kInputBytes = 32 + 32 + 1 + 32 + 32 + 64;
// An input proof's framing: the u32 lengths of the parent body and certificate.
constexpr std::size_t kProofFraming = 4 + 4;
// A transfer's fixed bytes: the body's u32 length; its format, network,
// committee, input and output counts, fee and memo; the authorization count.
constexpr std::size_t kTransferFixed = 4 + (1 + 32 + 32 + 1 + 1 + 8 + 32) + 1;
// One output: owner kind and id, asset, amount.
constexpr std::size_t kOutputBytes = 1 + 32 + 32 + 8;
// One module authorization beside its blob: the module id and the u32 length.
constexpr std::size_t kModuleAuthFraming = 32 + 4;

// What a transfer with `outputs` outputs and an authorization of `auth_bytes`
// (0: none) takes beside its coins.
std::size_t bytes_beside_coins(std::size_t outputs, std::size_t auth_bytes) {
  return kTransferFixed + outputs * kOutputBytes +
         (auth_bytes > 0 ? kModuleAuthFraming + auth_bytes : 0);
}

// The room the budget leaves for coins once `fixed` bytes are taken.
CoinRoom room_for_coins(const Wallet& w, std::size_t fixed, std::size_t inputs) {
  const std::size_t budget = spend_budget(w.genesis.committee);
  return CoinRoom{inputs, budget > fixed ? budget - fixed : 0};
}

// Does `t` fit the spend budget? Else `err` gives its size and `hint`.
bool fits_budget(const Wallet& w, const tier::ledger::Transfer& t, const std::string& hint,
                 std::string& err) {
  const std::size_t size = tier::ledger::encode_transfer(t).size();
  const std::size_t budget = spend_budget(w.genesis.committee);
  if (size <= budget) {
    return true;
  }
  err = "the transfer would take " + std::to_string(size) + " bytes, more than the " +
        std::to_string(budget) + " a committed transfer can carry to its recipients; " + hint;
  return false;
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
  if (!fits_budget(w, *transfer, "merge coins first (`tier wallet consolidate`)", err)) {
    return std::nullopt;
  }
  return PlannedSpend{std::move(*transfer), std::move(coins)};
}

bool coin_less(const tier::cli::WalletCoin& a, const tier::cli::WalletCoin& b) {
  return a.amount != b.amount ? a.amount < b.amount : a.coin_id < b.coin_id;
}

}  // namespace

std::size_t spend_budget(const tier::codec::CommitteeVersion& c) {
  // The certificate at its largest: every member signed.
  tier::codec::Certificate cert;
  const std::size_t n = std::min(c.members.size(), tier::codec::kMaxCertificateSigners);
  cert.signer_bitmap = n >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << n) - 1;
  cert.signatures.resize(n);
  const std::size_t fixed = kParcelFraming + tier::codec::encode_certificate(cert).size();
  return tier::msg::kMaxSealedPlaintext - fixed;
}

std::size_t coin_bytes(const tier::cli::WalletCoin& c) {
  if (c.source == 0) {
    return kInputBytes;
  }
  const auto parent = decode_commit_any(tier::crypto::ByteSpan(c.proof.data(), c.proof.size()));
  if (!parent) {
    return std::numeric_limits<std::size_t>::max();
  }
  try {
    return kInputBytes + kProofFraming +
           tier::codec::encode_transfer_body(parent->transfer.body).size() +
           tier::codec::encode_certificate(parent->cert).size();
  } catch (const tier::codec::CodecError&) {
    return std::numeric_limits<std::size_t>::max();
  }
}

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
  // The genesis multisigs are tracked by label; their coins come from keepers.
  register_genesis_multisig(w.store, w.genesis);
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
    std::string& err, const tier::codec::AssetId& asset_id, const CoinRoom& room) {
  std::sort(candidates.begin(), candidates.end(), coin_less);
  // Each coin's bytes, when the room bounds them (else none counted).
  const bool sized = room.bytes != std::numeric_limits<std::size_t>::max();
  std::vector<std::size_t> cost(candidates.size(), 0);
  if (sized) {
    for (std::size_t i = 0; i < candidates.size(); ++i) {
      cost[i] = coin_bytes(candidates[i]);
    }
  }
  for (std::size_t i = 0; i < candidates.size() && room.inputs > 0; ++i) {
    if (candidates[i].amount >= need && cost[i] <= room.bytes) {
      return std::vector<tier::cli::WalletCoin>{candidates[i]};  // smallest that covers
    }
  }
  // Largest first until covered, passing over a coin that does not fit.
  std::vector<std::size_t> picked;  // indices into candidates
  std::uint64_t sum = 0;
  std::uint64_t total = 0;
  std::size_t used = 0;
  for (const auto& c : candidates) {
    total = c.amount > UINT64_MAX - total ? UINT64_MAX : total + c.amount;
  }
  for (std::size_t k = candidates.size(); k > 0 && sum < need && picked.size() < room.inputs;
       --k) {
    const std::size_t i = k - 1;
    if (cost[i] > room.bytes - used) {
      continue;
    }
    picked.push_back(i);
    used += cost[i];
    const auto amount = candidates[i].amount;
    sum = amount > UINT64_MAX - sum ? UINT64_MAX : sum + amount;
  }
  if (sum < need) {
    if (total < need) {
      err = "not enough funds: " + std::to_string(total) + " spendable (" +
            tier::ledger::asset_name(asset_id) + "), " + std::to_string(need) + " needed";
    } else {
      err = "paying " + std::to_string(need) + " takes more coins than one transfer carries (" +
            std::to_string(room.inputs) + " at most" +
            (sized ? ", their proofs in " + std::to_string(room.bytes) + " bytes" : "") +
            "); merge small coins first (`tier wallet consolidate`)";
    }
    return std::nullopt;
  }
  // Drop the smallest picked coins the others already cover.
  std::sort(picked.begin(), picked.end());  // ascending (amount, coin_id)
  std::size_t drop = 0;
  while (picked.size() - drop > 1 && sum - candidates[picked[drop]].amount >= need) {
    sum -= candidates[picked[drop]].amount;
    ++drop;
  }
  std::vector<tier::cli::WalletCoin> out;
  out.reserve(picked.size() - drop);
  for (std::size_t j = drop; j < picked.size(); ++j) {
    out.push_back(std::move(candidates[picked[j]]));
  }
  return out;
}

std::optional<PlannedSpend> plan_payment_to(const Wallet& w,
                                            const tier::crypto::NodeIdentity& id,
                                            const tier::ledger::Owner& recipient,
                                            std::uint64_t amount,
                                            std::uint64_t fee, std::string& err,
                                            const tier::codec::AssetId& asset_id) {
  if (amount == 0) {
    err = "amount must be positive";
    return std::nullopt;
  }
  if (asset_id != tier::codec::kByteAsset && fee != 0) {
    err = "the fee is paid in BYTE: a payment of " + tier::ledger::asset_name(asset_id) +
          " takes fee 0";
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
    if (c.asset_id == asset_id) {
      free.push_back(std::move(c));
    }
  }
  // Room beside the payment and the change.
  auto coins = select_coins(std::move(free), amount + fee, err, asset_id,
                            room_for_coins(w, bytes_beside_coins(2, 0),
                                           tier::codec::kMaxTransferInputs));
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
  // Smallest first, passing over a coin whose proof does not fit the room.
  const CoinRoom room =
      room_for_coins(w, bytes_beside_coins(1, 0), tier::codec::kMaxTransferInputs);
  std::vector<tier::cli::WalletCoin> coins;
  std::size_t used = 0;
  for (auto& c : w.store.spendable(w.owner_hex)) {  // smallest first
    if (c.asset_id != tier::codec::kTierAsset || coins.size() >= room.inputs) {
      continue;
    }
    const std::size_t cost = coin_bytes(c);
    if (cost <= room.bytes - used) {
      used += cost;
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

std::vector<std::uint8_t> encode_bare_commit(const tier::ledger::TransferBody& body,
                                             const tier::codec::Certificate& cert) {
  return tier::keeper::encode_bare_commit(body, cert);
}

std::optional<tier::ledger::CommitMessage> decode_commit_any(tier::crypto::ByteSpan in) {
  if (in.empty() || in[0] != tier::keeper::kBareCommitTag) {
    return tier::ledger::decode_transfer_commit(in);
  }
  auto c = tier::keeper::decode_bare_commit(in);
  if (!c) {
    return std::nullopt;
  }
  tier::ledger::CommitMessage m;
  m.transfer.body = std::move(c->body);
  m.cert = std::move(c->cert);
  return m;
}

std::optional<tier::ledger::CommitMessage> verify_parcel(
    const tier::ledger::GenesisFile& genesis, tier::crypto::ByteSpan parcel) {
  auto msg = decode_commit_any(parcel);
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
    w.store.add_coin(owned_coin(w.owner_hex, owned, parcel));
  }
}


std::vector<tier::cli::WalletCoin> ingest_parcel_for(Wallet& w,
                                                     const std::vector<std::uint8_t>& parcel,
                                                     const tier::ledger::Owner& owner) {
  std::vector<tier::cli::WalletCoin> added;
  const auto msg = verify_parcel(
      w.genesis, tier::crypto::ByteSpan(parcel.data(), parcel.size()));
  if (!msg) {
    return added;
  }
  // Store the creating transfer and its certificate: exactly the input proof a
  // later spend carries (the payer's own input proofs are not needed).
  const auto proof = encode_bare_commit(msg->transfer.body, msg->cert);
  const auto& body = msg->transfer.body;
  const std::string owner_hex = hex_of(owner.id);
  for (const auto& owned : owned_outputs(body, owner)) {
    auto c = owned_coin(owner_hex, owned, proof);
    if (!w.store.coin(c.coin_id)) {
      w.store.add_coin(c);
      added.push_back(std::move(c));
    }
  }
  const auto tx_hash = tier::ledger::transfer_hash(msg->transfer);
  // Coins this transfer consumed (our own spend from another device, or a
  // multisig's spend another member executed) are spent now. A coin in one of
  // our pending spends is spent now too: in that spend (it committed), or in
  // another one (that pending spend can never commit; its other coins are free
  // again).
  const std::string tx_hex = hex_of(tx_hash);
  for (const auto& in : body.inputs) {
    const auto c = w.store.coin(hex_of(in.coin_id));
    if (!c || (c->status == 2 && !c->spent_tx.empty())) {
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

std::vector<tier::cli::WalletCoin> ingest_parcel(Wallet& w,
                                                 const std::vector<std::uint8_t>& parcel) {
  return ingest_parcel_for(w, parcel,
                           tier::ledger::Owner{tier::codec::kOwnerKindSingleKey, w.owner_id});
}

// ---- Multisig ----

namespace {
namespace ms = tier::modules::multisig;

std::string chunk_key(std::uint32_t index) {
  std::string k = std::to_string(index);
  return std::string(10 - std::min<std::size_t>(k.size(), 10), '0') + k;
}

std::optional<std::uint64_t> parse_amount(const std::string& s) {
  if (s.empty() || s.size() > 20) {
    return std::nullopt;
  }
  std::uint64_t v = 0;
  for (const char ch : s) {
    if (ch < '0' || ch > '9') {
      return std::nullopt;
    }
    const auto digit = static_cast<std::uint64_t>(ch - '0');
    if (v > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      return std::nullopt;
    }
    v = v * 10 + digit;
  }
  return v;
}

std::string trim(const std::string& v) {
  const auto b = v.find_first_not_of(" \t");
  const auto e = v.find_last_not_of(" \t");
  return b == std::string::npos ? std::string() : v.substr(b, e - b + 1);
}

// An input spending coin `c` of the multisig `self` (keyless), with its proof
// appended to `t` when it is a transaction coin.
bool add_module_input(tier::ledger::Transfer& t, const tier::cli::WalletCoin& c,
                      const tier::ledger::Owner& self, const tier::crypto::Digest256& network_id,
                      std::string& err) {
  auto s = spend_coin_of(c, self, err);
  if (!s) {
    return false;
  }
  tier::codec::InputRef in;
  in.source = s->source;
  if (s->source == tier::codec::InputSource::genesis) {
    in.genesis_index = s->genesis_index;
    in.coin_id = tier::codec::compute_coin_id(network_id, s->genesis_index);
  } else {
    in.parent_tx_hash = tier::codec::transfer_tx_hash(s->parent_body);
    in.output_index = s->output_index;
    in.coin_id = tier::codec::compute_coin_id(in.parent_tx_hash, s->output_index);
    t.input_proofs.push_back(tier::ledger::InputProof{s->parent_body, s->parent_cert});
  }
  t.body.inputs.push_back(in);
  return true;
}

// Module signatures are over the network-bound digest (tier::codec::network_bound).
ms::Signature sign_digest(const tier::crypto::NodeIdentity& id,
                          const tier::crypto::Digest256& network_id,
                          const tier::crypto::Digest256& digest) {
  const auto d = tier::codec::network_bound(network_id, digest);
  const auto sig = id.signer().sign(tier::crypto::ByteSpan(d.data(), d.size()));
  ms::Signature out{};
  std::copy_n(sig.begin(), std::min(sig.size(), out.size()), out.begin());
  return out;
}

// The executor's index in `cfg`, when `executor` holds the registry lease.
std::optional<std::uint16_t> executor_check(const ms::ConfigView& cfg,
                                            const tier::crypto::NodeIdentity& executor,
                                            std::string& err) {
  const auto me = member_index(cfg.signers.members, executor.public_key());
  if (!me || !cfg.executor || *cfg.executor != *me) {
    err = "this identity is not the multisig's executor (claim it first)";
    return std::nullopt;
  }
  return me;
}

// A committed transfer of the multisig `mda_hex` that executed a part of one
// of its payouts the wallet knows: record the part as done ("D") and, for the
// first part, keep the transfer as the payout's anchor ("A"). Returns the
// part's index if it was one.
//
// Kept proposals are not all genuine (anyone can send one), so: a payout is
// its intent, and every kept proposal naming that intent gets the record (a
// copy under another epoch cannot take it from the real one); each intent is
// searched once; and a part past the first is searched for only in a payout
// proposed by a known signer (known_signers) or whose anchor is known here (a
// certified transfer the members approved), so a made-up proposal with many
// parts costs nothing per commit. Parts not yet done are tried first: an
// executor runs them in order.
// The multisig's signers as this wallet knows them (64 hex): those of the last
// registry answer it kept ("R"), and those it was added with.
std::set<std::string> known_signers(const tier::cli::WalletStore& store, const std::string& mda_hex) {
  std::set<std::string> out;
  for (const auto& it : store.ms_items(mda_hex, "R")) {
    const auto v = ms::decode_config_view(tier::crypto::ByteSpan(it.data.data(), it.data.size()));
    if (v && *v && hex_of((*v)->mda) == mda_hex) {
      for (const auto& k : (*v)->signers.members) {
        out.insert(hex_of(k));
      }
    }
  }
  if (const auto m = store.multisig_by_mda(mda_hex)) {
    out.insert(m->members.begin(), m->members.end());
  }
  return out;
}

std::optional<std::uint32_t> note_parts(const tier::crypto::Digest256& network_id,
                                        tier::cli::WalletStore& store,
                                        const std::string& mda_hex,
                                        const tier::ledger::TransferBody& body,
                                        const std::vector<std::uint8_t>& bare) {
  std::vector<tier::crypto::Digest256> markers;
  for (const auto& in : body.inputs) {
    if (in.source == tier::codec::InputSource::marker && hex_of(in.module_id) == mda_hex) {
      markers.push_back(in.marker);
    }
  }
  if (markers.empty()) {
    return std::nullopt;
  }
  struct Payout {
    std::uint64_t slot = 0;
    std::uint32_t parts = 0;
    bool by_signer = false;
    std::vector<std::string> subjects;
  };
  const auto signers = known_signers(store, mda_hex);
  std::map<tier::crypto::Digest256, Payout> payouts;
  for (const auto& pi : store.ms_items(mda_hex, "P")) {
    const auto decoded = ms::decode_proposal(network_id, pi.data);
    if (!decoded || decoded->kind != ms::kKindPay) {
      continue;
    }
    const ms::Proposal& p = *decoded;
    Payout& po = payouts[ms::intent_id(ms::Intent{p.mda, p.slot, p.root, p.parts})];
    po.slot = p.slot;
    po.parts = p.parts;
    po.by_signer = po.by_signer || signers.count(hex_of(p.creator)) != 0;
    if (std::find(po.subjects.begin(), po.subjects.end(), pi.subject) == po.subjects.end()) {
      po.subjects.push_back(pi.subject);
    }
  }
  const auto tx = hex_of(tier::codec::transfer_tx_hash(body));
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  for (const auto& [iid, po] : payouts) {
    std::uint32_t part = po.parts;  // po.parts: none of its parts
    if (markers.front() == ms::slot_marker(po.slot) && body.memo_hash == ms::anchor_memo(iid)) {
      part = 0;
    } else {
      std::set<std::uint32_t> done;
      bool anchored = false;
      for (const auto& subject : po.subjects) {
        anchored = anchored || !store.ms_items(mda_hex, "A", subject).empty();
        for (const auto& d : store.ms_items(mda_hex, "D", subject)) {
          done.insert(static_cast<std::uint32_t>(std::strtoul(d.key.c_str(), nullptr, 10)));
        }
      }
      if (!anchored && !po.by_signer) {
        continue;
      }
      for (int pass = 0; pass < 2 && part == po.parts; ++pass) {
        for (std::uint32_t i = 1; i < po.parts; ++i) {
          if ((done.count(i) == 0) == (pass == 0) && markers.front() == ms::part_marker(iid, i)) {
            part = i;
            break;
          }
        }
      }
    }
    if (part < po.parts) {
      for (const auto& subject : po.subjects) {
        if (part == 0) {
          (void)store.put_ms_item(tier::cli::MultisigItem{mda_hex, "A", subject, "", bare, now});
        }
        (void)store.put_ms_item(tier::cli::MultisigItem{
            mda_hex, "D", subject, chunk_key(part), std::vector<std::uint8_t>(tx.begin(), tx.end()),
            now});
      }
      return part;
    }
  }
  return std::nullopt;
}

}  // namespace

void note_executed_part(Wallet& w, const tier::crypto::Digest256& mda,
                        const tier::ledger::TransferBody& body, const tier::codec::Certificate& cert) {
  (void)note_parts(w.genesis.committee.network_id, w.store, hex_of(mda), body,
                   encode_bare_commit(body, cert));
}

std::optional<std::uint32_t> ingest_multisig_commit(Wallet& w, const tier::crypto::Digest256& mda,
                                                    const std::vector<std::uint8_t>& parcel) {
  const auto msg = verify_parcel(w.genesis, tier::crypto::ByteSpan(parcel.data(), parcel.size()));
  if (!msg) {
    return std::nullopt;
  }
  (void)ingest_parcel_for(w, parcel, tier::ledger::Owner{tier::codec::kOwnerKindModule, mda});
  return note_parts(w.genesis.committee.network_id, w.store, hex_of(mda), msg->transfer.body,
                    encode_bare_commit(msg->transfer.body, msg->cert));
}

std::vector<tier::ledger::GenesisModule> genesis_multisigs(
    const tier::ledger::GenesisFile& genesis) {
  std::vector<tier::ledger::GenesisModule> out;
  for (const auto& m : genesis.modules) {
    if (m.type == ms::kType) {
      out.push_back(m);
    }
  }
  return out;
}

void register_genesis_multisig(tier::cli::WalletStore& store,
                               const tier::ledger::GenesisFile& genesis) {
  bool first = true;
  for (const auto& mod : genesis_multisigs(genesis)) {
    const std::string mda = hex_of(mod.mda);
    const bool was_first = first;
    first = false;
    if (store.multisig_by_mda(mda)) {
      continue;
    }
    tier::cli::WalletMultisig m;
    m.label = was_first ? "foundation" : "genesis-" + mda.substr(0, 8);
    if (store.multisig(m.label)) {
      m.label += "-" + mda.substr(0, 8);
    }
    m.salt = hex_of(mod.salt);
    m.threshold = mod.threshold;
    for (const auto& k : mod.members) {
      m.members.push_back(hex_of(k));
    }
    m.mda = mda;
    (void)store.add_multisig(m);
  }
}

std::vector<std::uint8_t> shard_submit_frame(const std::vector<std::uint8_t>& request) {
  constexpr std::uint8_t kSubmit = 2;  // ShardService::Kind::kSubmit
  std::vector<std::uint8_t> frame;
  frame.reserve(request.size() + 2);
  frame.push_back(static_cast<std::uint8_t>(tier::core::ControlType::shard_message));
  frame.push_back(kSubmit);
  frame.insert(frame.end(), request.begin(), request.end());
  return frame;
}

std::optional<std::uint16_t> member_index(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::Ed25519PublicKey& key) {
  for (std::size_t i = 0; i < members.size(); ++i) {
    if (members[i] == key) {
      return static_cast<std::uint16_t>(i);
    }
  }
  return std::nullopt;
}

std::optional<ms::Payment> payment_to(const std::string& address, std::uint64_t amount,
                                      const tier::codec::AssetId& asset_id) {
  const auto r = parse_recipient(address);
  if (!r || amount == 0) {
    return std::nullopt;
  }
  ms::Payment p;
  p.output.asset_id = asset_id;
  p.output.amount = amount;
  if (r->module) {
    p.output.owner = tier::ledger::Owner{tier::codec::kOwnerKindModule, r->mda};
  } else {
    p.output.owner = tier::ledger::Owner{tier::codec::kOwnerKindSingleKey, owner_id_of(r->key)};
    p.hint = r->key;
  }
  return p;
}

std::optional<std::vector<ms::Payment>> parse_payments(const std::string& text,
                                                       std::string& err) {
  std::vector<ms::Payment> out;
  std::size_t line_no = 0;
  std::size_t at = 0;
  while (at <= text.size()) {
    const std::size_t nl = std::min(text.find('\n', at), text.size());
    std::string line = text.substr(at, nl - at);
    at = nl + 1;
    ++line_no;
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    const auto first = line.find_first_not_of(" \t");
    if (first == std::string::npos || line[first] == '#') {
      continue;
    }
    std::vector<std::string> fields;
    std::size_t from = 0;
    for (;;) {
      const auto comma = line.find(',', from);
      fields.push_back(trim(line.substr(from, comma == std::string::npos ? std::string::npos
                                                                         : comma - from)));
      if (comma == std::string::npos) {
        break;
      }
      from = comma + 1;
    }
    const auto amount = fields.size() >= 2 ? parse_amount(fields[1]) : std::nullopt;
    const auto asset = fields.size() == 3 ? tier::ledger::parse_asset_name(fields[2])
                                          : std::optional<tier::codec::AssetId>(tier::codec::kTierAsset);
    const bool shape = fields.size() == 2 || fields.size() == 3;
    const auto p = shape && amount && asset ? payment_to(fields[0], *amount, *asset) : std::nullopt;
    if (!p) {
      err = "line " + std::to_string(line_no) +
            ": expected <tier address>,<amount>[,<asset>] with a positive whole amount and an "
            "asset BYTE, TIER or an asset address";
      return std::nullopt;
    }
    out.push_back(*p);
  }
  if (out.empty()) {
    err = "no payments in the list";
    return std::nullopt;
  }
  return out;
}

std::vector<tier::codec::Output> outputs_of(const std::vector<ms::Payment>& payments) {
  std::vector<tier::codec::Output> out;
  out.reserve(payments.size());
  for (const auto& p : payments) {
    out.push_back(p.output);
  }
  return out;
}

std::uint32_t part_size_for(const std::vector<ms::Payment>& payments) {
  std::set<tier::codec::AssetId> assets;
  for (const auto& p : payments) {
    assets.insert(p.output.asset_id);
  }
  const std::size_t room = tier::codec::kMaxTransferOutputs -
                           std::min(assets.size(), tier::codec::kMaxTransferOutputs - 1);
  return static_cast<std::uint32_t>(std::clamp<std::size_t>(room, 1, ms::kMaxPartOutputs));
}

MultisigIntake ingest_multisig_records(Wallet& w, const tier::crypto::Digest256& mda,
                                       const std::vector<std::vector<std::uint8_t>>& records) {
  MultisigIntake in;
  const tier::ledger::Owner self{tier::codec::kOwnerKindModule, mda};
  const std::string mda_hex = hex_of(mda);
  std::set<std::string> held;
  for (const auto& bytes : records) {
    const auto r = tier::keeper::decode_record(tier::crypto::ByteSpan(bytes.data(), bytes.size()));
    if (!r || r->recipient != mda) {
      continue;
    }
    switch (r->type) {
      case tier::keeper::RecordType::utxo: {
        in.added += ingest_parcel_for(w, r->data, self).size();
        const auto msg = verify_parcel(w.genesis, r->data);
        if (msg) {
          const tier::ledger::TransferBody& body = msg->transfer.body;
          const auto bare = encode_bare_commit(body, msg->cert);
          for (const auto& o : owned_outputs(body, self)) {
            held.insert(hex_of(o.coin_id));
          }
          (void)note_parts(w.genesis.committee.network_id, w.store, mda_hex, body, bare);
        }
        break;
      }
      case tier::keeper::RecordType::genesis: {
        const auto index = tier::keeper::decode_genesis_data(r->data);
        if (!index || *index >= w.genesis.outputs.size()) {
          break;
        }
        const auto& out = w.genesis.outputs[*index];
        if (out.owner.kind != self.kind || out.owner.id != mda) {
          break;
        }
        tier::cli::WalletCoin c;
        c.coin_id = hex_of(tier::codec::compute_coin_id(w.genesis.committee.network_id, *index));
        c.owner_id = mda_hex;
        c.asset_id = out.asset_id;
        c.amount = out.amount;
        c.source = 0;
        c.genesis_index = index;
        if (!w.store.coin(c.coin_id)) {
          w.store.add_coin(c);
          ++in.added;
        }
        held.insert(c.coin_id);
        break;
      }
      case tier::keeper::RecordType::proposal:
      case tier::keeper::RecordType::message:
        in.parcels.push_back(r->data);
        break;
    }
  }
  for (const auto& c : w.store.coins()) {
    if (c.owner_id != mda_hex) {
      continue;
    }
    const bool kept = held.count(c.coin_id) != 0;
    if (c.status == 0 && !kept) {
      w.store.set_coin_status(c.coin_id, 2, "");
      ++in.gone;
    } else if (c.status == 2 && c.spent_tx.empty() && kept) {
      w.store.set_coin_status(c.coin_id, 0, "");
    }
  }
  in.coins = w.store.spendable(mda_hex).size();
  return in;
}

std::optional<PlannedSpend> plan_multisig_part(const Wallet& w, const ms::ConfigView& cfg,
                                               const ms::Proposal& p,
                                               const std::vector<ms::Payment>& payments,
                                               std::uint32_t index,
                                               const std::vector<ms::Approval>& approvals,
                                               const std::vector<std::uint8_t>& anchor_body,
                                               const tier::crypto::NodeIdentity& executor,
                                               std::string& err) {
  if (!executor_check(cfg, executor, err)) {
    return std::nullopt;
  }
  if (p.kind != ms::kKindPay || p.mda != cfg.mda) {
    err = "not a payout of this multisig";
    return std::nullopt;
  }
  const auto parts = ms::split_parts(outputs_of(payments), p.part_size);
  if (parts.size() != p.parts || index >= parts.size()) {
    err = "the payout's parts do not match its proposal";
    return std::nullopt;
  }
  if (index > 0 && anchor_body.empty()) {
    err = "part " + std::to_string(index) + " needs the payout's first part committed";
    return std::nullopt;
  }
  const ms::Intent intent{p.mda, p.slot, p.root, p.parts};
  const auto iid = ms::intent_id(intent);
  const tier::ledger::Owner self{tier::codec::kOwnerKindModule, cfg.mda};
  const std::string mda_hex = hex_of(cfg.mda);
  const auto& mine = parts[index];

  tier::codec::InputRef marker;
  marker.source = tier::codec::InputSource::marker;
  marker.module_id = cfg.mda;
  marker.marker = index == 0 ? ms::slot_marker(p.slot) : ms::part_marker(iid, index);
  marker.coin_id = tier::codec::compute_marker_coin_id(cfg.mda, marker.marker);
  // A spend of this marker sent but not committed may hold locks on some
  // validators: a different spend of the marker (other coins, or a cancel in
  // the slot) could split the committee and freeze it for good. That spend is
  // only ever sent again as itself.
  for (const auto& pend : w.store.pending_spends(mda_hex)) {
    const auto t = tier::ledger::decode_transfer_submit(
        tier::crypto::ByteSpan(pend.transfer.data(), pend.transfer.size()));
    if (!t) {
      continue;
    }
    for (const auto& in : t->body.inputs) {
      if (in.source == tier::codec::InputSource::marker && in.coin_id == marker.coin_id) {
        err = (index == 0 ? std::string("the slot") : "part " + std::to_string(index)) +
              " is in spend " + pend.tx_hash.substr(0, 16) +
              ", sent and not committed yet; it is only ever sent again as itself";
        return std::nullopt;
      }
    }
  }

  // The authorization but for the executor's signature (fixed size, made once
  // the body is known): what it takes counts against the room for coins.
  std::vector<tier::crypto::Digest256> leaves;
  leaves.reserve(parts.size());
  for (std::uint32_t i = 0; i < parts.size(); ++i) {
    leaves.push_back(ms::part_leaf(i, p.parts, parts[i]));
  }
  ms::SpendAuth a;
  a.kind = index == 0 ? ms::kAuthAnchor : ms::kAuthPart;
  a.epoch = cfg.epoch;
  a.slot = p.slot;
  a.root = p.root;
  a.parts = p.parts;
  a.part = index;
  a.paid = static_cast<std::uint8_t>(mine.size());
  a.path = ms::merkle_path(leaves, index);
  if (index > 0) {
    a.anchor_body = anchor_body;
  }
  a.approvals = approvals;
  std::size_t auth_bytes = 0;
  try {
    auth_bytes = ms::encode_spend_auth(a).size();
  } catch (const tier::codec::CodecError&) {
    err = "cannot build the part's authorization";
    return std::nullopt;
  }

  // The coins: per asset, what the part pays; a cancel (no payments) carries
  // one coin through unchanged (a transfer has at least one output).
  auto pool = w.store.spendable(mda_hex);
  std::vector<tier::cli::WalletCoin> chosen;
  std::map<tier::codec::AssetId, std::uint64_t> need;
  for (const auto& o : mine) {
    auto& n = need[o.asset_id];
    if (o.amount > std::numeric_limits<std::uint64_t>::max() - n) {
      err = "payment total overflows";
      return std::nullopt;
    }
    n += o.amount;
  }
  if (mine.empty()) {
    if (pool.empty()) {
      err = "the multisig has no coin to carry this cancel (fund it first)";
      return std::nullopt;
    }
    std::sort(pool.begin(), pool.end(), coin_less);
    chosen.push_back(pool.front());
  }
  // Room beside the marker, the payments, a change output per asset and the
  // authorization; each asset's coins take what the ones before left.
  CoinRoom room = room_for_coins(
      w, kInputBytes + bytes_beside_coins(mine.size() + need.size(), auth_bytes),
      tier::codec::kMaxTransferInputs - 1);
  for (const auto& c : chosen) {
    const std::size_t cost = coin_bytes(c);
    room.bytes = cost < room.bytes ? room.bytes - cost : 0;
    --room.inputs;
  }
  for (const auto& [asset, amount] : need) {
    std::vector<tier::cli::WalletCoin> cands;
    for (const auto& c : pool) {
      if (c.asset_id == asset) {
        cands.push_back(c);
      }
    }
    std::string why;
    auto sel = select_coins(std::move(cands), amount, why, asset, room);
    if (!sel) {
      err = tier::ledger::asset_name(asset) + ": " + why;
      const std::string own = "`tier wallet consolidate`";
      if (const auto at = err.find(own); at != std::string::npos) {
        err.replace(at, own.size(), "`tier wallet multisig consolidate`");
      }
      return std::nullopt;
    }
    for (const auto& c : *sel) {
      room.bytes -= coin_bytes(c);  // within the room: select_coins kept it so
      --room.inputs;
    }
    chosen.insert(chosen.end(), sel->begin(), sel->end());
  }
  if (chosen.size() > tier::codec::kMaxTransferInputs - 1) {
    err = "this part needs more than " + std::to_string(tier::codec::kMaxTransferInputs - 1) +
          " coins; run `tier wallet multisig consolidate` first";
    return std::nullopt;
  }

  tier::ledger::Transfer t;
  t.body.network_id = w.genesis.committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(w.genesis.committee);
  t.body.inputs.push_back(marker);
  std::map<tier::codec::AssetId, std::uint64_t> have;
  for (const auto& c : chosen) {
    if (!add_module_input(t, c, self, t.body.network_id, err)) {
      return std::nullopt;
    }
    have[c.asset_id] += c.amount;
  }
  t.body.outputs = mine;
  for (const auto& [asset, sum] : have) {
    const std::uint64_t change = sum - need[asset];
    if (change > 0) {
      t.body.outputs.push_back(tier::codec::Output{self, asset, change});
    }
  }
  t.body.fee = 0;
  if (index == 0) {
    t.body.memo_hash = ms::anchor_memo(iid);
  }
  t.witnesses.assign(t.body.inputs.size(), tier::ledger::Signature{});

  try {
    const auto tx = tier::codec::transfer_tx_hash(t.body);
    a.executor_sig = sign_digest(executor, w.genesis.committee.network_id, ms::executor_digest(tx));
    t.module_auths.push_back(tier::ledger::ModuleAuth{cfg.mda, ms::encode_spend_auth(a)});
  } catch (const tier::codec::CodecError&) {
    err = "cannot build the part's transfer";
    return std::nullopt;
  }
  if (!fits_budget(w, t, "merge the multisig's coins first (`tier wallet multisig consolidate`)",
                   err)) {
    return std::nullopt;
  }
  return PlannedSpend{std::move(t), std::move(chosen)};
}

std::optional<PlannedSpend> plan_multisig_consolidation(const Wallet& w,
                                                        const ms::ConfigView& cfg,
                                                        const tier::codec::AssetId& asset_id,
                                                        const tier::crypto::NodeIdentity& executor,
                                                        std::string& err) {
  if (!executor_check(cfg, executor, err)) {
    return std::nullopt;
  }
  const tier::ledger::Owner self{tier::codec::kOwnerKindModule, cfg.mda};
  std::vector<tier::cli::WalletCoin> pool;
  for (const auto& c : w.store.spendable(hex_of(cfg.mda))) {
    if (c.asset_id == asset_id) {
      pool.push_back(c);
    }
  }
  std::sort(pool.begin(), pool.end(), coin_less);
  // Smallest first, passing over a coin whose proof does not fit the room
  // (beside the one output and the authorization: its kind, epoch, signature).
  constexpr std::size_t kConsolidateAuth = 1 + 8 + 64;
  const CoinRoom room = room_for_coins(w, bytes_beside_coins(1, kConsolidateAuth),
                                       tier::codec::kMaxTransferInputs);
  std::vector<tier::cli::WalletCoin> coins;
  std::size_t used = 0;
  for (auto& c : pool) {
    const std::size_t cost = coin_bytes(c);
    if (coins.size() < room.inputs && cost <= room.bytes - used) {
      used += cost;
      coins.push_back(std::move(c));
    }
  }
  if (coins.size() < 2) {
    err = "fewer than two coins of that asset to merge";
    return std::nullopt;
  }
  tier::ledger::Transfer t;
  t.body.network_id = w.genesis.committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(w.genesis.committee);
  std::uint64_t sum = 0;
  for (const auto& c : coins) {
    if (!add_module_input(t, c, self, t.body.network_id, err)) {
      return std::nullopt;
    }
    if (c.amount > std::numeric_limits<std::uint64_t>::max() - sum) {
      err = "coin total overflows";
      return std::nullopt;
    }
    sum += c.amount;
  }
  t.body.outputs.push_back(tier::codec::Output{self, asset_id, sum});
  t.witnesses.assign(t.body.inputs.size(), tier::ledger::Signature{});
  try {
    ms::SpendAuth a;
    a.kind = ms::kAuthConsolidate;
    a.epoch = cfg.epoch;
    a.executor_sig = sign_digest(executor, w.genesis.committee.network_id, ms::executor_digest(tier::codec::transfer_tx_hash(t.body)));
    t.module_auths.push_back(tier::ledger::ModuleAuth{cfg.mda, ms::encode_spend_auth(a)});
  } catch (const tier::codec::CodecError&) {
    err = "cannot build the transfer";
    return std::nullopt;
  }
  if (!fits_budget(w, t, "a planning error (please report it)", err)) {
    return std::nullopt;
  }
  return PlannedSpend{std::move(t), std::move(coins)};
}

std::vector<ms::Approval> approvals_of(const tier::crypto::Digest256& network_id,
                                       const tier::cli::WalletStore& store,
                                       const ms::ConfigView& cfg,
                                       const tier::crypto::Digest256& subject) {
  std::vector<ms::Approval> out;
  std::set<std::uint16_t> seen;
  for (const auto& it : store.ms_items("", "V", hex_of(subject))) {
    const auto v = ms::decode_vote(it.data);
    if (v && v->approve && v->subject == subject && ms::vote_valid(network_id, *v, cfg.signers) &&
        seen.insert(v->member).second) {
      out.push_back(ms::Approval{v->member, v->sig});
      if (out.size() >= cfg.signers.threshold) {
        break;  // the threshold is enough: more only grows the request
      }
    }
  }
  return out;
}

namespace {

// The multisigs (64 hex) of the proposals kept with `subject`: what a chunk,
// vote or withdrawal (which name only the subject) belongs to.
std::set<std::string> proposal_mdas(const tier::cli::WalletStore& store,
                                    const tier::crypto::Digest256& subject) {
  std::set<std::string> out;
  for (const auto& it : store.ms_items_by_subject("P", hex_of(subject))) {
    out.insert(it.mda);
  }
  return out;
}

// Whether `key_hex` signs for the multisig of a kept proposal with `subject`.
bool signs_for_proposal(const tier::cli::WalletStore& store,
                        const tier::crypto::Digest256& subject, const std::string& key_hex) {
  for (const auto& mda : proposal_mdas(store, subject)) {
    if (known_signers(store, mda).count(key_hex) != 0) {
      return true;
    }
  }
  return false;
}

// 64 hex into a key; false if it is not that.
bool key_of_hex(const std::string& h, tier::crypto::Ed25519PublicKey& out) {
  if (h.size() != out.size() * 2) {
    return false;
  }
  const auto nibble = [](char ch) -> int {
    if (ch >= '0' && ch <= '9') {
      return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
      return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
      return ch - 'A' + 10;
    }
    return -1;
  };
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nibble(h[2 * i]);
    const int lo = nibble(h[(2 * i) + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}

// Whether a vote is signed by a signer of the multisig of a kept proposal it
// names, under a signer set this wallet knows for it (a registry answer it
// kept, or the one it was added with).
bool vote_signed_by_signer(const tier::crypto::Digest256& network_id,
                           const tier::cli::WalletStore& store, const ms::Vote& v) {
  const auto mdas = proposal_mdas(store, v.subject);
  for (const auto& mda : mdas) {
    for (const auto& it : store.ms_items(mda, "R")) {
      const auto cv = ms::decode_config_view(tier::crypto::ByteSpan(it.data.data(), it.data.size()));
      if (cv && *cv && hex_of((*cv)->mda) == mda && ms::vote_valid(network_id, v, (*cv)->signers)) {
        return true;
      }
    }
    if (const auto m = store.multisig_by_mda(mda)) {
      ms::SignerConfig c;
      c.threshold = m->threshold;
      bool parsed = true;
      for (const auto& k : m->members) {
        parsed = parsed && key_of_hex(k, c.members.emplace_back());
      }
      if (parsed && ms::vote_valid(network_id, v, c)) {  // a malformed record judges nothing
        return true;
      }
    }
  }
  return false;
}

}  // namespace

namespace {

// Parcels kept aside for proposals not here yet (ms_items kind "H"), at most
// this many: the oldest go first. They are acknowledged like any other, so
// they cannot fill the mailbox or the keepers; one pushed out here still
// comes again with the next sync from the multisig's keepers.
constexpr std::size_t kMaxHeldParcels = 256;

// Whether `key_hex` signs for one of the multisigs this wallet has.
bool signer_of_a_multisig(const tier::cli::WalletStore& store, const std::string& key_hex) {
  const auto all = store.multisigs();
  return std::any_of(all.begin(), all.end(), [&](const tier::cli::WalletMultisig& m) {
    return known_signers(store, m.mda).count(key_hex) != 0;
  });
}

}  // namespace

std::size_t store_coordination_all(Wallet& w,
                                   const std::vector<std::vector<std::uint8_t>>& parcels) {
  std::size_t kept = 0;
  for (const bool proposals : {true, false}) {
    for (const auto& p : parcels) {
      if ((!p.empty() && p[0] == ms::kTagProposal) == proposals && store_coordination(w, p)) {
        ++kept;
      }
    }
  }
  return kept;
}

bool store_coordination(Wallet& w, const std::vector<std::uint8_t>& parcel, std::string* what,
                        HeldParcel* held) {
  if (parcel.empty()) {
    return false;
  }
  // Parcels are kept only when signed by one of the multisig's signers as this
  // wallet knows them (anyone can send one; a stranger's would only grow the
  // store and every lookup of the proposal): a proposal only for a multisig
  // whose signers it knows, the rest only for a proposal it keeps. One refused
  // here is not lost: members leave their parcels with the multisig's keepers,
  // and every sync (sync_multisig) takes them all again, the signer set first
  // refreshed from the registry, proposals before the rest.
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  tier::cli::MultisigItem item;
  item.data = parcel;
  item.ts = now;
  const auto set_what = [&](const std::string& s) {
    if (what != nullptr) {
      *what = s;
    }
  };
  // Verified, refused only for what this wallet does not know yet.
  const auto hold = [&](const std::string& mda) {
    if (held != nullptr) {
      held->later = true;
      held->mda = mda;
    }
    return false;
  };
  // For a proposal kept here, but not signed for it by a signer known here:
  // held (the caller refreshes the signer set and tries again). For a
  // proposal not here yet: kept aside (kMaxHeldParcels), taken in when the
  // proposal comes. A chunk's or withdrawal's `creator` must sign for one of
  // this wallet's multisigs; a vote names only a member index, so any is kept
  // aside, within the bound.
  const auto hold_for = [&](const tier::crypto::Digest256& subject,
                            const std::string* creator) {
    const auto mdas = proposal_mdas(w.store, subject);
    if (!mdas.empty()) {
      return hold(*mdas.begin());
    }
    if (creator != nullptr && !signer_of_a_multisig(w.store, *creator)) {
      return false;
    }
    const tier::cli::MultisigItem aside{
        "", "H", hex_of(subject),
        hex_of(tier::crypto::sha256(tier::crypto::ByteSpan(parcel.data(), parcel.size()))),
        parcel, now};
    if (!w.store.put_ms_item_bounded(aside, kMaxHeldParcels)) {
      return false;  // kept aside already
    }
    set_what("a parcel for proposal " + aside.subject.substr(0, 8) +
             ", kept until the proposal comes");
    return true;
  };
  switch (parcel[0]) {
    case ms::kTagProposal: {
      const auto p = ms::decode_proposal(w.genesis.committee.network_id, parcel);
      if (!p) {
        return false;
      }
      // An asset / seize proposal's approvals are for `inner`: keep it only when
      // that is its payload's digest (what the members are shown).
      if ((p->kind == ms::kKindAsset || p->kind == ms::kKindSeize) &&
          asset_proposal_inner(p->kind, p->payload) != p->inner) {
        return false;
      }
      item.mda = hex_of(p->mda);
      if (known_signers(w.store, item.mda).count(hex_of(p->creator)) == 0) {
        return hold(item.mda);  // not proposed by a signer of this multisig as known here
      }
      item.kind = "P";
      item.subject = hex_of(ms::proposal_subject(*p));
      item.key = hex_of(p->creator);  // one per creator: nobody else's takes its place
      set_what("proposal " + item.subject.substr(0, 8));
      break;
    }
    case ms::kTagChunk: {
      const auto c = ms::decode_chunk(w.genesis.committee.network_id, parcel);
      if (!c) {
        return false;
      }
      if (!signs_for_proposal(w.store, c->subject, hex_of(c->creator))) {
        const std::string creator = hex_of(c->creator);
        return hold_for(c->subject, &creator);
      }
      item.kind = "C";
      item.subject = hex_of(c->subject);
      // Signed by whoever made it, which may not be the proposal's creator
      // (load_proposal takes only the creator's): keyed by content too, so a
      // stranger's chunk cannot take the real one's place.
      item.key = chunk_key(c->index) + ":" +
                 hex_of(tier::crypto::sha256(tier::crypto::ByteSpan(parcel.data(), parcel.size())));
      set_what("payments of proposal " + item.subject.substr(0, 8));
      break;
    }
    case ms::kTagVote: {
      const auto v = ms::decode_vote(parcel);
      if (!v) {
        return false;
      }
      if (!vote_signed_by_signer(w.genesis.committee.network_id, w.store, *v)) {
        return hold_for(v->subject, nullptr);
      }
      item.kind = "V";
      item.subject = hex_of(v->subject);
      // Keyed by the signature too: a forged vote (checked only where the
      // signer set is known) cannot take the place of the real one.
      item.key = std::to_string(v->member) + ":" + hex_of(v->sig);
      set_what(std::string(v->approve ? "approval" : "rejection") + " of proposal " +
               item.subject.substr(0, 8) + " by signer " + item.key);
      break;
    }
    case ms::kTagWithdraw: {
      const auto x = ms::decode_withdraw(w.genesis.committee.network_id, parcel);
      if (!x) {
        return false;
      }
      if (!signs_for_proposal(w.store, x->subject, hex_of(x->creator))) {
        const std::string creator = hex_of(x->creator);
        return hold_for(x->subject, &creator);
      }
      item.kind = "W";
      item.subject = hex_of(x->subject);
      item.key = hex_of(x->creator);
      set_what("withdrawal of proposal " + item.subject.substr(0, 8));
      break;
    }
    case tier::keeper::kBareCommitTag: {
      // A committed part of a payout (its anchor, shared by the executor).
      const auto msg = verify_parcel(w.genesis, parcel);
      if (!msg) {
        return false;
      }
      for (const auto& m : w.store.multisigs()) {
        if (note_parts(w.genesis.committee.network_id, w.store, m.mda, msg->transfer.body,
                       encode_bare_commit(msg->transfer.body, msg->cert))
                .has_value()) {
          set_what("a committed part of a payout of " + m.label);
          return true;
        }
      }
      return false;
    }
    default:
      return false;
  }
  if (!w.store.put_ms_item(item)) {
    return false;
  }
  if (item.kind == "P") {
    // What came for it before it did.
    for (const auto& aside : w.store.ms_items("", "H", item.subject)) {
      w.store.drop_ms_item(aside);
      (void)store_coordination(w, aside.data);
    }
  }
  return true;
}

namespace {

// One kept proposal of `subject_hex` with the payments its creator sent.
std::optional<FullProposal> load_one_proposal(const tier::crypto::Digest256& network_id,
                                              const tier::cli::WalletStore& store,
                                              const tier::cli::MultisigItem& item,
                                              const std::string& subject_hex) {
  auto p = ms::decode_proposal(network_id, item.data);
  if (!p) {
    return std::nullopt;
  }
  FullProposal f;
  f.proposal = std::move(*p);
  if (f.proposal.kind != ms::kKindPay) {
    f.complete = true;
    return f;
  }
  const std::uint64_t n = f.proposal.payments;
  const std::uint64_t chunks = (n + ms::kChunkPayments - 1) / ms::kChunkPayments;
  // The creator's chunk for every index, of the right size. Chunks signed by
  // anyone else are ignored; two different ones by the creator for one index
  // (it signed both) leave the proposal incomplete: nothing to choose between.
  std::vector<std::optional<ms::Chunk>> got(chunks);
  for (const auto& it : store.ms_items("", "C", subject_hex)) {
    auto c = ms::decode_chunk(network_id, it.data);
    if (!c || c->creator != f.proposal.creator || c->index >= chunks) {
      continue;
    }
    const std::uint64_t want = c->index + 1 < chunks
                                   ? ms::kChunkPayments
                                   : n - std::uint64_t{c->index} * ms::kChunkPayments;
    if (c->payments.size() != want) {
      continue;
    }
    auto& slot = got[c->index];
    if (slot && ms::chunk_digest(*slot) != ms::chunk_digest(*c)) {
      return f;
    }
    slot = std::move(*c);
  }
  std::vector<ms::Payment> all;
  all.reserve(n);
  for (const auto& c : got) {
    if (!c) {
      return f;  // a part not here yet
    }
    all.insert(all.end(), c->payments.begin(), c->payments.end());
  }
  if (ms::payments_match(f.proposal, all)) {
    f.payments = std::move(all);
    f.complete = true;
  }
  return f;
}

}  // namespace

std::optional<FullProposal> load_proposal(
    const tier::crypto::Digest256& network_id, const tier::cli::WalletStore& store,
    const std::string& mda_hex, const std::string& subject_hex,
    const std::vector<tier::crypto::Ed25519PublicKey>* members) {
  // Several proposals can share a subject (it binds what is approved, not who
  // proposed it or the memo), and anyone can send one. Prefer one made by a
  // current member, then one whose payments are all here: a stranger's copy
  // without its chunks must not leave the real payout incomplete.
  auto items = store.ms_items(mda_hex, "P", subject_hex);
  const auto by_member = [&](const tier::cli::MultisigItem& it) {
    if (members == nullptr) {
      return false;
    }
    const auto p = ms::decode_proposal(network_id, it.data);
    return p && std::find(members->begin(), members->end(), p->creator) != members->end();
  };
  std::stable_partition(items.begin(), items.end(), by_member);
  std::optional<FullProposal> first;
  for (const auto& it : items) {
    auto f = load_one_proposal(network_id, store, it, subject_hex);
    if (!f) {
      continue;
    }
    if (f->complete) {
      return f;
    }
    if (!first) {
      first = std::move(f);
    }
  }
  return first;
}

// ---- Exchange files ----

namespace {

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Hex to bytes; std::nullopt unless it is all hex pairs.
std::optional<std::vector<std::uint8_t>> bytes_of_hex(const std::string& hex) {
  if (hex.size() % 2 != 0) {
    return std::nullopt;
  }
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = hex_nibble(hex[i]);
    const int lo = hex_nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return out;
}

}  // namespace

std::string encode_exchange(const std::string& network,
                            const std::vector<std::vector<std::uint8_t>>& parcels) {
  std::string out = std::string(kExchangeHeader) + " " + network + "\n";
  for (const auto& p : parcels) {
    out += hex_of(tier::crypto::ByteSpan(p.data(), p.size()));
    out += '\n';
  }
  return out;
}

std::optional<std::vector<std::vector<std::uint8_t>>> decode_exchange(
    const std::string& network, const std::string& text, std::string& err) {
  const std::string header = std::string(kExchangeHeader) + " ";
  std::vector<std::vector<std::uint8_t>> out;
  bool seen_header = false;
  std::size_t at = 0;
  while (at < text.size()) {
    std::size_t end = text.find('\n', at);
    if (end == std::string::npos) {
      end = text.size();
    }
    std::string line = text.substr(at, end - at);
    at = end + 1;
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    if (line.compare(0, header.size(), header) == 0) {
      if (line.substr(header.size()) != network) {
        err = "the file is for network '" + line.substr(header.size()) + "', this wallet is on '" +
              network + "'";
        return std::nullopt;
      }
      seen_header = true;
      continue;
    }
    if (!seen_header) {
      err = std::string("not a multisig exchange file (no \"") + kExchangeHeader + "\" line first)";
      return std::nullopt;
    }
    auto bytes = bytes_of_hex(line);
    out.push_back(bytes ? std::move(*bytes) : std::vector<std::uint8_t>{});
  }
  if (!seen_header) {
    err = std::string("not a multisig exchange file (no \"") + kExchangeHeader + "\" line)";
    return std::nullopt;
  }
  return out;
}

std::vector<std::vector<std::uint8_t>> export_proposal(const tier::cli::WalletStore& store,
                                                       const std::string& mda_hex,
                                                       const std::string& subject_hex) {
  std::vector<std::vector<std::uint8_t>> out;
  const auto add = [&](const std::string& mda, const char* kind) {
    for (auto& it : store.ms_items(mda, kind, subject_hex)) {
      out.push_back(std::move(it.data));
    }
  };
  add(mda_hex, "P");
  add("", "C");
  add("", "V");
  add("", "W");
  add(mda_hex, "A");
  return out;
}

std::vector<std::vector<std::uint8_t>> export_coins(const tier::cli::WalletStore& store,
                                                    const std::string& mda_hex) {
  std::vector<std::vector<std::uint8_t>> out;
  std::set<std::vector<std::uint8_t>> seen;  // one transfer may hold several coins
  const auto mda = bytes_of_hex(mda_hex);
  for (auto& c : store.coins()) {
    if (c.owner_id != mda_hex || c.status != 0) {
      continue;
    }
    if (c.source == 1 && !c.proof.empty() && seen.insert(c.proof).second) {
      out.push_back(std::move(c.proof));
    } else if (c.source == 0 && c.genesis_index && mda && mda->size() == 32) {
      // A genesis coin: the keepers' genesis record for it (the coin itself is
      // in every wallet's genesis; the record says the multisig still holds it).
      tier::keeper::Record r;
      r.type = tier::keeper::RecordType::genesis;
      std::copy(mda->begin(), mda->end(), r.recipient.begin());
      r.data = tier::keeper::encode_genesis_data(*c.genesis_index);
      out.push_back(tier::keeper::encode_record(r));
    }
  }
  return out;
}

ImportOutcome import_parcel(Wallet& w, const std::vector<std::uint8_t>& parcel) {
  ImportOutcome r;
  if (parcel.empty()) {
    r.what = "not a parcel (not hex)";
    return r;
  }
  const std::uint8_t tag = parcel[0];
  if (tag == ms::kTagProposal || tag == ms::kTagChunk || tag == ms::kTagVote ||
      tag == ms::kTagWithdraw) {
    r.stored = store_coordination(w, parcel, &r.what);
    if (!r.stored) {
      r.what = "not stored: known already, or it does not verify on this network";
    }
    return r;
  }
  if (tag == static_cast<std::uint8_t>(tier::keeper::RecordType::genesis)) {
    // A genesis coin of a multisig (as export_coins writes it).
    const auto rec = tier::keeper::decode_record(tier::crypto::ByteSpan(parcel.data(), parcel.size()));
    const auto index = rec ? tier::keeper::decode_genesis_data(rec->data) : std::nullopt;
    const std::string owner_hex = rec ? hex_of(rec->recipient) : std::string();
    if (!rec || rec->type != tier::keeper::RecordType::genesis || !index ||
        *index >= w.genesis.outputs.size() ||
        w.genesis.outputs[*index].owner.kind != tier::codec::kOwnerKindModule ||
        w.genesis.outputs[*index].owner.id != rec->recipient ||
        !w.store.multisig_by_mda(owner_hex)) {
      r.what = "not stored: not a genesis coin of a multisig this wallet tracks";
      return r;
    }
    const auto& out = w.genesis.outputs[*index];
    tier::cli::WalletCoin c;
    c.coin_id = hex_of(tier::codec::compute_coin_id(w.genesis.committee.network_id, *index));
    c.owner_id = owner_hex;
    c.asset_id = out.asset_id;
    c.amount = out.amount;
    c.source = 0;
    c.genesis_index = index;
    if (w.store.coin(c.coin_id)) {
      r.what = "not stored: known already (a genesis coin of a multisig)";
      return r;
    }
    w.store.add_coin(c);
    r.stored = true;
    r.what = "a genesis coin of a multisig";
    return r;
  }
  if (!verify_parcel(w.genesis, tier::crypto::ByteSpan(parcel.data(), parcel.size()))) {
    r.what = "not stored: not a parcel, or a transfer this network's committee did not certify";
    return r;
  }
  // What the transfer adds of payout progress (an anchor, a part done):
  // store_coordination notes it again even when it is known.
  const auto progress = [&w]() {
    std::size_t n = 0;
    for (const auto& m : w.store.multisigs()) {
      n += w.store.ms_items(m.mda, "A").size() + w.store.ms_items(m.mda, "D").size();
    }
    return n;
  };
  const std::size_t before = progress();
  std::size_t coins = 0;
  for (const auto& m : w.store.multisigs()) {
    const auto raw = bytes_of_hex(m.mda);
    tier::crypto::Digest256 mda{};
    if (!raw || raw->size() != mda.size()) {
      continue;
    }
    std::copy(raw->begin(), raw->end(), mda.begin());
    coins += ingest_parcel_for(w, parcel, tier::ledger::Owner{tier::codec::kOwnerKindModule, mda})
                 .size();
  }
  std::string anchor;
  const bool noted = store_coordination(w, parcel, &anchor) && progress() > before;
  r.stored = coins > 0 || noted;
  if (coins > 0) {
    r.what = std::to_string(coins) + " coin(s) of a multisig";
  } else if (noted) {
    r.what = anchor;
  } else {
    r.what = "not stored: known already, or it pays no multisig this wallet tracks";
  }
  return r;
}

// ---- Assets (tokens) ----

namespace assets = tier::modules::assets;

std::optional<std::vector<ms::Payment>> parse_mint_list(const std::string& text,
                                                        const tier::codec::AssetId& asset_id,
                                                        std::string& err) {
  auto list = parse_payments(text, err);
  if (!list) {
    return std::nullopt;
  }
  if (list->size() > assets::kMaxMintOutputs) {
    err = "a mint takes at most " + std::to_string(assets::kMaxMintOutputs) + " recipients, not " +
          std::to_string(list->size());
    return std::nullopt;
  }
  for (auto& p : *list) {
    if (p.output.asset_id != tier::codec::kTierAsset) {  // an asset column given
      err = "a mint list is \"<tier address>,<amount>\" per line (no asset column)";
      return std::nullopt;
    }
    p.output.asset_id = asset_id;
  }
  return list;
}

tier::ledger::Transfer mint_transfer(const tier::ledger::GenesisFile& genesis,
                                     std::uint64_t nonce, const assets::MintRecord& r) {
  tier::ledger::Transfer t;
  t.body.network_id = genesis.committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(genesis.committee);
  tier::codec::InputRef marker;
  marker.source = tier::codec::InputSource::marker;
  marker.module_id = assets::assets_id();
  marker.marker = assets::mint_marker(r.asset_id, nonce);
  marker.coin_id = tier::codec::compute_marker_coin_id(marker.module_id, marker.marker);
  t.body.inputs.push_back(marker);
  t.body.outputs = r.outputs;
  t.body.fee = 0;
  t.witnesses.assign(t.body.inputs.size(), tier::ledger::Signature{});
  t.module_auths.push_back(tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_mint_auth()});
  return t;
}

std::optional<tier::ledger::SpendCoin> coin_in_commit(const tier::ledger::CommitMessage& commit,
                                                      const tier::crypto::Digest256& coin_id) {
  const auto& body = commit.transfer.body;
  const auto tx = tier::codec::transfer_tx_hash(body);
  for (std::size_t i = 0; i < body.outputs.size(); ++i) {
    const auto idx = static_cast<std::uint16_t>(i);
    if (tier::codec::compute_coin_id(tx, idx) == coin_id) {
      return tier::ledger::tx_spend_coin(body, commit.cert, idx);
    }
  }
  return std::nullopt;
}

std::optional<tier::ledger::SpendCoin> stored_spend_coin(const Wallet& w,
                                                         const std::string& coin_id,
                                                         std::string& err) {
  const auto c = w.store.coin(coin_id);
  if (!c) {
    err = "coin " + coin_id + " is not in this wallet";
    return std::nullopt;
  }
  if (c->source != 1 || c->proof.empty()) {
    err = "coin " + coin_id + " has no transaction proof here";
    return std::nullopt;
  }
  const auto commit = decode_commit_any(tier::crypto::ByteSpan(c->proof.data(), c->proof.size()));
  if (!commit || !c->output_index ||
      hex_of(tier::codec::compute_coin_id(tier::codec::transfer_tx_hash(commit->transfer.body),
                                          *c->output_index)) != coin_id) {
    err = "stored proof of coin " + coin_id + " is corrupt";
    return std::nullopt;
  }
  auto s = tier::ledger::tx_spend_coin(commit->transfer.body, commit->cert, *c->output_index);
  if (!s) {
    err = "stored proof of coin " + coin_id + " is corrupt";
  }
  return s;
}

std::optional<tier::ledger::Transfer> seize_transfer(
    const tier::ledger::GenesisFile& genesis, const std::vector<tier::ledger::SpendCoin>& coins,
    const tier::ledger::Owner& to, std::string& err) {
  if (coins.empty() || coins.size() > tier::codec::kMaxTransferInputs) {
    err = "seize 1.." + std::to_string(tier::codec::kMaxTransferInputs) + " coins at a time";
    return std::nullopt;
  }
  tier::ledger::Transfer t;
  t.body.network_id = genesis.committee.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(genesis.committee);
  const tier::codec::AssetId asset = coins.front().coin.asset_id;
  std::uint64_t sum = 0;
  for (const auto& c : coins) {
    if (c.source != tier::codec::InputSource::transaction ||
        c.coin.owner.kind != tier::codec::kOwnerKindSingleKey || c.coin.asset_id != asset ||
        c.output_index >= c.parent_body.outputs.size()) {
      err = "only key-owned coins of one asset, created by a transfer, can be seized together";
      return std::nullopt;
    }
    if (c.coin.amount > std::numeric_limits<std::uint64_t>::max() - sum) {
      err = "the coins' sum overflows";
      return std::nullopt;
    }
    sum += c.coin.amount;
    tier::codec::InputRef in;  // keyless: zero owner_pub, the seizure
    in.source = tier::codec::InputSource::transaction;
    in.parent_tx_hash = tier::codec::transfer_tx_hash(c.parent_body);
    in.output_index = c.output_index;
    in.coin_id = tier::codec::compute_coin_id(in.parent_tx_hash, c.output_index);
    for (const auto& prev : t.body.inputs) {
      if (prev.coin_id == in.coin_id) {
        err = "the same coin twice";
        return std::nullopt;
      }
    }
    t.body.inputs.push_back(in);
    t.input_proofs.push_back(tier::ledger::InputProof{c.parent_body, c.parent_cert});
  }
  t.body.outputs.push_back(tier::codec::Output{to, asset, sum});
  t.body.fee = 0;
  t.witnesses.assign(t.body.inputs.size(), tier::ledger::Signature{});
  return t;
}

void add_seize_auth(tier::ledger::Transfer& t, const tier::codec::AssetId& asset_id,
                    const assets::Authority& authority, const assets::AuthProof& proof) {
  t.module_auths.push_back(tier::ledger::ModuleAuth{
      assets::assets_id(), assets::encode_seize_auth(asset_id, authority, proof)});
}

std::vector<std::uint8_t> encode_seize_payload(const tier::codec::AssetId& asset_id,
                                               const tier::ledger::Transfer& t) {
  tier::codec::Encoder e;
  e.fixed(asset_id);
  const auto bytes = tier::ledger::encode_transfer_submit(t);
  e.fixed(tier::crypto::ByteSpan(bytes.data(), bytes.size()));
  return e.take();
}

std::optional<SeizePayload> decode_seize_payload(tier::crypto::ByteSpan b) {
  SeizePayload p;
  if (b.size() <= p.asset_id.size()) {
    return std::nullopt;
  }
  std::copy_n(b.begin(), p.asset_id.size(), p.asset_id.begin());
  auto t = tier::ledger::decode_transfer_submit(b.subspan(p.asset_id.size()));
  if (!t || !t->module_auths.empty()) {
    return std::nullopt;
  }
  p.transfer = std::move(*t);
  return p;
}

std::optional<tier::crypto::Digest256> asset_proposal_inner(
    std::uint8_t kind, const std::vector<std::uint8_t>& payload) {
  const tier::crypto::ByteSpan b(payload.data(), payload.size());
  if (kind == ms::kKindAsset) {
    if (!assets::decode_op_signed(b)) {
      return std::nullopt;
    }
    return assets::op_digest(b);
  }
  if (kind == ms::kKindSeize) {
    const auto p = decode_seize_payload(b);
    if (!p) {
      return std::nullopt;
    }
    return assets::seize_digest(p->asset_id, tier::ledger::transfer_hash(p->transfer));
  }
  return std::nullopt;
}

}  // namespace tier::client
