#include "tier/ledger/coin_store.hpp"

#include <algorithm>

namespace tier::ledger {

LockState InMemoryCoinStore::lock_state(const Digest256& coin_id) const {
  const auto it = table_.find(coin_id);
  if (it == table_.end()) {
    return LockState{};  // free
  }
  return it->second;
}

bool InMemoryCoinStore::try_lock(const std::vector<Digest256>& coin_ids,
                                 const Digest256& tx_hash) {
  // Feasibility pass: a lock to, or spend in, a different tx is a conflict.
  for (const auto& id : coin_ids) {
    const auto it = table_.find(id);
    if (it == table_.end()) {
      continue;  // free
    }
    const LockState& st = it->second;
    if ((st.kind == CoinLock::locked || st.kind == CoinLock::spent) &&
        st.tx_hash != tx_hash) {
      return false;  // conflicting spend; change nothing
    }
  }
  // Apply pass: only free coins move to locked; already locked/spent in this tx
  // stay as they are.
  for (const auto& id : coin_ids) {
    auto it = table_.find(id);
    if (it == table_.end()) {
      table_.emplace(id, LockState{CoinLock::locked, tx_hash});
    }
  }
  return true;
}

CommitResult InMemoryCoinStore::commit(const std::vector<Digest256>& coin_ids,
                                       const Digest256& tx_hash) {
  CommitResult result;
  result.committed = true;
  for (const auto& id : coin_ids) {
    auto it = table_.find(id);
    if (it != table_.end() && it->second.kind == CoinLock::spent &&
        it->second.tx_hash != tx_hash) {
      result.double_spend = true;  // already spent elsewhere: keep the first
      continue;
    }
    table_[id] = LockState{CoinLock::spent, tx_hash};
  }
  return result;
}

SpentPage InMemoryCoinStore::spent_page(const std::optional<Digest256>& after,
                                        const std::optional<Digest256>& before,
                                        std::size_t limit) const {
  SpentPage page;
  if (before) {
    // Walk down from just below `before`, then put the page back in order.
    auto it = table_.lower_bound(*before);
    while (it != table_.begin()) {
      --it;
      if (it->second.kind != CoinLock::spent) {
        continue;
      }
      if (page.entries.size() == limit) {
        page.more = true;
        break;
      }
      page.entries.push_back(SpentEntry{it->first, it->second.tx_hash});
    }
    std::reverse(page.entries.begin(), page.entries.end());
    return page;
  }
  auto it = after ? table_.upper_bound(*after) : table_.begin();
  for (; it != table_.end(); ++it) {
    if (it->second.kind != CoinLock::spent) {
      continue;
    }
    if (page.entries.size() == limit) {
      page.more = true;
      break;
    }
    page.entries.push_back(SpentEntry{it->first, it->second.tx_hash});
  }
  return page;
}

}  // namespace tier::ledger
