#include "wallet_pay.hpp"

#include <cstdint>
#include <ctime>

#include "tier/ledger/payment_client.hpp"
#include "tier/ledger/payment_wire.hpp"

namespace tier::cli {
namespace {

std::string hex_of(const tier::crypto::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(d.size() * 2);
  for (const auto b : d) {
    out.push_back(kHex[(b >> 4) & 0xF]);
    out.push_back(kHex[b & 0xF]);
  }
  return out;
}

}  // namespace

bool reserve_own_spend(WalletStore& store, const tier::crypto::Digest256& owner_id,
                       const tier::ledger::Transfer& t,
                       const std::vector<std::string>& recipients) {
  PendingSpend p;
  p.tx_hash = hex_of(tier::ledger::transfer_hash(t));
  p.owner_id = hex_of(owner_id);
  p.transfer = tier::ledger::encode_transfer_submit(t);
  p.recipients = recipients;
  p.ts = static_cast<std::int64_t>(std::time(nullptr));
  std::vector<std::string> coin_ids;
  coin_ids.reserve(t.body.inputs.size());
  for (const auto& in : t.body.inputs) {
    if (in.source != tier::codec::InputSource::marker) {
      coin_ids.push_back(hex_of(in.coin_id));
    }
  }
  return store.reserve_spend(p, coin_ids);
}

std::optional<tier::ledger::Transfer> pending_transfer(const PendingSpend& p) {
  return tier::ledger::decode_transfer_submit(
      tier::crypto::ByteSpan(p.transfer.data(), p.transfer.size()));
}

std::vector<std::uint8_t> record_own_commit(WalletStore& store,
                                            const tier::crypto::Digest256& owner_id,
                                            const tier::ledger::Transfer& t,
                                            const tier::codec::Certificate& cert) {
  const std::string tx_hex = hex_of(tier::ledger::transfer_hash(t));
  const std::string owner_hex = hex_of(owner_id);
  for (const auto& in : t.body.inputs) {
    if (in.source != tier::codec::InputSource::marker && store.coin(hex_of(in.coin_id)).has_value()) {
      store.mark_spent(hex_of(in.coin_id), tx_hex);
    }
  }
  const auto parcel = tier::ledger::encode_transfer_commit(t, cert);
  for (const auto& owned : tier::ledger::scan_owned_outputs(t.body, owner_id)) {
    if (store.coin(hex_of(owned.coin_id)).has_value()) {
      continue;  // recorded already (this commit taken in before)
    }
    WalletCoin c;
    c.coin_id = hex_of(owned.coin_id);
    c.owner_id = owner_hex;
    c.asset_id = owned.output.asset_id;
    c.amount = owned.output.amount;
    c.source = 1;
    c.output_index = owned.output_index;
    c.proof = parcel;
    c.status = 0;
    store.add_coin(c);
  }
  store.drop_pending(tx_hex);
  return parcel;
}

bool abandon_own_spend(WalletStore& store, const tier::crypto::Digest256& owner_id,
                       const std::string& tx_hash) {
  std::string tx = tx_hash;
  for (char& ch : tx) {
    if (ch >= 'A' && ch <= 'F') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  const auto p = store.pending_spend(tx);
  if (!p || p->owner_id != hex_of(owner_id)) {
    return false;
  }
  return store.abandon_pending(tx);
}

}  // namespace tier::cli
