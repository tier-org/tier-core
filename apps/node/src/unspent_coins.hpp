#ifndef TIER_NODE_UNSPENT_COINS_HPP
#define TIER_NODE_UNSPENT_COINS_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/keeper/store.hpp"
#include "tier/ledger/coin_store.hpp"

// The unspent coins a keeper holds, for GET /coins/unspent: read straight from
// the keeper store's coin index and the records behind it, checked against this
// node's coin store at read time, so a coin the validator already saw spent is
// never shown as unspent. Nothing is copied or cached.
namespace tier::node {

struct UnspentCoin {
  tier::crypto::Digest256 coin_id{};
  std::optional<tier::crypto::Digest256> tx_hash;  // the transfer that made it
  std::optional<std::uint16_t> genesis_index;      // or its genesis output
  tier::codec::Output output;                      // owner, asset, amount
  bool locked = false;  // a vote locked it to a spend that is not final yet
};

struct UnspentPage {
  std::vector<UnspentCoin> coins;
  bool more = false;  // another coin lies beyond the page in the read direction
};

namespace unspent_detail {

// The coin's output, from its utxo record (a certified transfer) or genesis
// record; nullopt when the record does not hold it.
inline std::optional<UnspentCoin> resolve(const tier::keeper::Store::HeldCoin& h,
                                          const std::vector<tier::codec::Output>& genesis) {
  namespace kp = tier::keeper;
  UnspentCoin c;
  c.coin_id = h.coin_id;
  const kp::ByteSpan data(h.record.data.data(), h.record.data.size());
  if (h.record.type == kp::RecordType::utxo) {
    const auto commit = kp::decode_bare_commit(data);
    if (!commit) {
      return std::nullopt;
    }
    const auto tx = tier::codec::transfer_tx_hash(commit->body);
    const auto& outs = commit->body.outputs;
    for (std::size_t i = 0; i < outs.size(); ++i) {
      if (tier::codec::compute_coin_id(tx, static_cast<std::uint16_t>(i)) == h.coin_id) {
        c.tx_hash = tx;
        c.output = outs[i];
        return c;
      }
    }
    return std::nullopt;
  }
  if (h.record.type == kp::RecordType::genesis) {
    const auto index = kp::decode_genesis_data(data);
    if (!index || *index >= genesis.size()) {
      return std::nullopt;
    }
    c.genesis_index = *index;
    c.output = genesis[*index];
    return c;
  }
  return std::nullopt;
}

}  // namespace unspent_detail

// Up to `limit` unspent coins in coin_id order (see Store::for_each_coin for
// after/before/owner; with `before` the page is still returned ascending).
// `coins` is this node's coin store (null: no spent check).
inline UnspentPage unspent_page(const tier::keeper::Store& store,
                                const tier::ledger::CoinStore* coins,
                                const std::vector<tier::codec::Output>& genesis,
                                const std::optional<tier::crypto::Digest256>& after,
                                const std::optional<tier::crypto::Digest256>& before,
                                const std::optional<tier::crypto::Digest256>& owner,
                                std::size_t limit) {
  UnspentPage page;
  store.for_each_coin(after, before, owner, [&](const tier::keeper::Store::HeldCoin& h) {
    auto c = unspent_detail::resolve(h, genesis);
    if (!c) {
      return true;
    }
    if (coins != nullptr) {
      const auto st = coins->lock_state(h.coin_id).kind;
      if (st == tier::ledger::CoinLock::spent) {
        return true;  // spent here; the keeper has not dropped it yet
      }
      c->locked = st == tier::ledger::CoinLock::locked;
    }
    if (page.coins.size() == limit) {
      page.more = true;
      return false;
    }
    page.coins.push_back(*c);
    return true;
  });
  if (before) {
    std::reverse(page.coins.begin(), page.coins.end());
  }
  return page;
}

}  // namespace tier::node

#endif  // TIER_NODE_UNSPENT_COINS_HPP
