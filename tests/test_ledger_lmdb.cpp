// Durable owned-object store on LMDB (libs/ledger slice 4): same lock/commit
// semantics as the in-memory store, plus persistence across reopen - a lock and
// a spend must survive closing and reopening the database.
#include <cstdio>
#include <exception>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "tier/crypto/primitives.hpp"
#include "tier/ledger/coin_store.hpp"
#include "tier/ledger/lmdb_coin_store.hpp"

#include "spent_page_checks.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::crypto::Digest256;

Digest256 d(tier::crypto::Byte b) {
  Digest256 x{};
  x.fill(b);
  return x;
}

std::string temp_db_path() {
  const auto p = std::filesystem::temp_directory_path() /
                 "tier_ledger_lmdb_test.mdb";
  return p.string();
}

void remove_db(const std::string& path) {
  std::error_code ec;
  std::filesystem::remove(path, ec);
  std::filesystem::remove(path + "-lock", ec);
}

void test_semantics() {
  const auto path = temp_db_path();
  remove_db(path);
  auto store = tier::ledger::LmdbCoinStore::open(path);

  const auto a = d(0xA0);
  const auto b = d(0xB0);
  const auto c = d(0xC0);
  const auto T = d(0x01);
  const auto T2 = d(0x02);

  check(store->lock_state(a).kind == tier::ledger::CoinLock::free, "fresh coin free");
  check(store->try_lock({a, b}, T), "lock a,b to T");
  check(store->lock_state(a).kind == tier::ledger::CoinLock::locked &&
            store->lock_state(a).tx_hash == T,
        "a locked to T");
  check(store->try_lock({a}, T), "idempotent re-lock");
  check(!store->try_lock({a}, T2), "conflicting lock refused");
  check(!store->try_lock({b, c}, T2), "all-or-nothing: b conflicts");
  check(store->lock_state(c).kind == tier::ledger::CoinLock::free,
        "c stays free (no partial lock)");

  auto r = store->commit({a, b}, T);
  check(r.committed && !r.double_spend, "commit a,b in T");
  check(store->lock_state(a).kind == tier::ledger::CoinLock::spent, "a spent");
  check(!store->try_lock({a}, T2), "cannot lock a spent coin to new tx");

  auto r2 = store->commit({a}, d(0x09));
  check(r2.double_spend, "double-spend detected");
  check(store->lock_state(a).tx_hash == T, "a keeps first spend tx");

  remove_db(path);
}

void test_persistence() {
  const auto path = temp_db_path();
  remove_db(path);

  const auto a = d(0xAA);
  const auto x = d(0xDD);
  const auto Tlock = d(0x10);
  const auto Tcert = d(0x11);

  {
    auto store = tier::ledger::LmdbCoinStore::open(path);
    check(store->try_lock({a}, Tlock), "lock a");
    check(store->try_lock({x}, Tlock), "lock x");
  }  // store closed here

  {
    auto store = tier::ledger::LmdbCoinStore::open(path);
    check(store->lock_state(a).kind == tier::ledger::CoinLock::locked &&
              store->lock_state(a).tx_hash == Tlock,
          "lock survives reopen");
    // Commit x in a different tx (certificate overrides the stale lock).
    auto r = store->commit({x}, Tcert);
    check(r.committed && !r.double_spend, "commit x in Tcert");
  }  // closed

  {
    auto store = tier::ledger::LmdbCoinStore::open(path);
    check(store->lock_state(x).kind == tier::ledger::CoinLock::spent &&
              store->lock_state(x).tx_hash == Tcert,
          "spend survives reopen");
    check(store->lock_state(a).kind == tier::ledger::CoinLock::locked,
          "unrelated lock still present after reopen");
  }

  remove_db(path);
}

// The same paging checks as the in-memory store, through an LMDB cursor.
void test_spent_paging() {
  const auto path = temp_db_path();
  remove_db(path);
  {
    auto store = tier::ledger::LmdbCoinStore::open(path);
    spent_page_checks::run(*store, check);
  }
  remove_db(path);
}

}  // namespace

// The coin table only grows, so a full map must grow rather than refuse every
// lock and commit (and with them every vote). Start from a map far too small
// for the coins locked and spent here.
void test_map_grows() {
  const auto path = temp_db_path();
  remove_db(path);
  constexpr std::size_t kSmallMap = std::size_t{64} * 1024;
  constexpr std::size_t kCoins = 4000;
  constexpr std::size_t kBatch = 100;
  const auto coin = [](std::size_t i) {
    Digest256 x{};
    x[0] = static_cast<tier::crypto::Byte>(i >> 8);
    x[1] = static_cast<tier::crypto::Byte>(i & 0xFF);
    x[2] = 0xC0;
    return x;
  };
  bool ok = true;
  {
    auto store = tier::ledger::LmdbCoinStore::open(path, kSmallMap);
    for (std::size_t b = 0; b < kCoins / kBatch; ++b) {
      std::vector<Digest256> ids;
      for (std::size_t i = b * kBatch; i < (b + 1) * kBatch; ++i) {
        ids.push_back(coin(i));
      }
      const Digest256 tx = d(static_cast<tier::crypto::Byte>(b + 1));
      try {
        ok = ok && store->try_lock(ids, tx);
        ok = ok && store->commit(ids, tx).committed;
      } catch (const std::exception& e) {
        std::fprintf(stderr, "batch %zu of %zu: %s\n", b + 1, kCoins / kBatch, e.what());
        ok = false;
        break;
      }
    }
  }
  check(ok, "locks and commits past the initial map size succeed");
  {
    // Reopened with the small size again: the grown file is kept whole.
    auto store = tier::ledger::LmdbCoinStore::open(path, kSmallMap);
    const auto last = store->lock_state(coin(kCoins - 1));
    check(last.kind == tier::ledger::CoinLock::spent, "the last coin is spent after a reopen");
    bool more_ok = true;
    try {
      more_ok = store->try_lock({coin(kCoins)}, d(0xEE));
    } catch (const std::exception& e) {
      std::fprintf(stderr, "lock after reopen: %s\n", e.what());
      more_ok = false;
    }
    check(more_ok, "and the store still takes writes");
  }
  remove_db(path);
}

int main() {
  test_semantics();
  test_persistence();
  test_spent_paging();
  test_map_grows();
  if (g_failures == 0) {
    std::puts("ledger_lmdb: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
