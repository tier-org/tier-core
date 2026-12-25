// Shared checks of CoinStore::spent_page, run on both stores (in-memory and
// LMDB) so they keep the same paging semantics.
#ifndef TIER_TESTS_SPENT_PAGE_CHECKS_HPP
#define TIER_TESTS_SPENT_PAGE_CHECKS_HPP

#include <cstddef>
#include <optional>
#include <vector>

#include "tier/crypto/primitives.hpp"
#include "tier/ledger/coin_store.hpp"

namespace spent_page_checks {

using tier::crypto::Digest256;
using tier::ledger::CoinStore;
using tier::ledger::SpentPage;

inline Digest256 id(tier::crypto::Byte b) {
  Digest256 x{};
  x.fill(b);
  return x;
}

inline bool coins_are(const SpentPage& p, const std::vector<tier::crypto::Byte>& want) {
  if (p.entries.size() != want.size()) {
    return false;
  }
  for (std::size_t i = 0; i < want.size(); ++i) {
    if (p.entries[i].coin_id != id(want[i])) {
      return false;
    }
  }
  return true;
}

// `store` must be empty. Spent: 0x10, 0x20, 0x30, 0x40, 0x50 (0x10..0x30 in
// one tx, 0x40..0x50 in another); locked only: 0x25 and 0x60.
inline void run(CoinStore& store, void (*check)(bool, const char*)) {
  const Digest256 t1 = id(0x01);
  const Digest256 t2 = id(0x02);
  const Digest256 t3 = id(0x03);
  check(store.try_lock({id(0x25), id(0x60)}, t3), "paging: lock the unfinished ones");
  (void)store.commit({id(0x10), id(0x20), id(0x30)}, t1);
  (void)store.commit({id(0x40), id(0x50)}, t2);

  const std::nullopt_t none = std::nullopt;
  auto p = store.spent_page(none, none, 100);
  check(coins_are(p, {0x10, 0x20, 0x30, 0x40, 0x50}) && !p.more,
        "paging: every spend, locked ones left out");
  check(p.entries.size() == 5 && p.entries[0].tx_hash == t1 && p.entries[3].tx_hash == t2,
        "paging: each spend names its tx");

  p = store.spent_page(none, none, 2);
  check(coins_are(p, {0x10, 0x20}) && p.more, "paging: first page, more after");
  p = store.spent_page(id(0x20), none, 2);
  check(coins_are(p, {0x30, 0x40}) && p.more, "paging: after is exclusive");
  p = store.spent_page(id(0x40), none, 2);
  check(coins_are(p, {0x50}) && !p.more, "paging: last page, no more");
  p = store.spent_page(id(0x22), none, 1);
  check(coins_are(p, {0x30}) && p.more, "paging: after an id that is not stored");
  p = store.spent_page(id(0x50), none, 5);
  check(p.entries.empty() && !p.more, "paging: after the last -> empty");

  p = store.spent_page(none, id(0x50), 2);
  check(coins_are(p, {0x30, 0x40}) && p.more, "paging: before, closest first, in order");
  p = store.spent_page(none, id(0x30), 5);
  check(coins_are(p, {0x10, 0x20}) && !p.more, "paging: before reaches the start");
  p = store.spent_page(none, id(0xF0), 2);
  check(coins_are(p, {0x40, 0x50}) && p.more, "paging: before past the end");
  p = store.spent_page(none, id(0x10), 5);
  check(p.entries.empty() && !p.more, "paging: before the first -> empty");
  p = store.spent_page(id(0x10), id(0x40), 5);
  check(coins_are(p, {0x10, 0x20, 0x30}), "paging: before wins over after");
}

}  // namespace spent_page_checks

#endif  // TIER_TESTS_SPENT_PAGE_CHECKS_HPP
