// Owned-object double-spend guard (libs/ledger slice 2): the coin lock/spent
// table semantics - atomic all-or-nothing locking, idempotency, conflict
// rejection, and commit overriding a lock.
#include <cstdio>
#include <vector>

#include "tier/crypto/primitives.hpp"
#include "tier/ledger/coin_store.hpp"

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

void test_lock_lifecycle() {
  tier::ledger::InMemoryCoinStore store;
  const auto a = d(0xA0);
  const auto b = d(0xB0);
  const auto c = d(0xC0);
  const auto T = d(0x01);
  const auto T2 = d(0x02);

  check(store.lock_state(a).kind == tier::ledger::CoinLock::free, "fresh coin is free");

  check(store.try_lock({a, b}, T), "lock a,b to T succeeds");
  check(store.lock_state(a).kind == tier::ledger::CoinLock::locked &&
            store.lock_state(a).tx_hash == T,
        "a is locked to T");
  check(store.lock_state(b).kind == tier::ledger::CoinLock::locked, "b is locked");

  // Idempotent re-lock of the same tx.
  check(store.try_lock({a}, T), "re-lock a to same T is idempotent ok");

  // Conflict: a already locked to T.
  check(!store.try_lock({a}, T2), "lock a to T2 conflicts");
  check(store.lock_state(a).tx_hash == T, "a still locked to T after conflict");

  // All-or-nothing: b conflicts (locked to T), so c must NOT get locked.
  check(!store.try_lock({b, c}, T2), "lock b,c to T2 conflicts on b");
  check(store.lock_state(c).kind == tier::ledger::CoinLock::free,
        "c stays free (no partial lock)");
}

void test_commit() {
  tier::ledger::InMemoryCoinStore store;
  const auto a = d(0xA0);
  const auto b = d(0xB0);
  const auto T = d(0x01);
  const auto T3 = d(0x03);
  const auto T4 = d(0x04);

  check(store.try_lock({a, b}, T), "lock a,b to T");

  auto r = store.commit({a, b}, T);
  check(r.committed && !r.double_spend, "commit a,b in T");
  check(store.lock_state(a).kind == tier::ledger::CoinLock::spent &&
            store.lock_state(a).tx_hash == T,
        "a is spent in T");

  // Idempotent commit.
  auto r2 = store.commit({a, b}, T);
  check(r2.committed && !r2.double_spend, "re-commit in T is idempotent");

  // A spent coin cannot be locked for a different tx.
  check(!store.try_lock({a}, T3), "cannot lock a spent coin to a new tx");
  // But re-locking to its own spend tx is still fine (idempotent).
  check(store.try_lock({a}, T), "re-lock to the spend tx is idempotent ok");

  // Committing a spent coin in a DIFFERENT tx flags a double-spend, keeps first.
  auto r3 = store.commit({a}, T4);
  check(r3.double_spend, "double-spend detected on conflicting commit");
  check(store.lock_state(a).tx_hash == T, "a keeps its first spend tx");
}

void test_commit_overrides_lock() {
  tier::ledger::InMemoryCoinStore store;
  const auto x = d(0xDD);
  const auto Tlock = d(0x10);
  const auto Tcert = d(0x11);

  // Validator voted (locked) for Tlock, but the network certified Tcert.
  check(store.try_lock({x}, Tlock), "lock x to Tlock");
  auto r = store.commit({x}, Tcert);
  check(r.committed && !r.double_spend, "commit x in Tcert overrides the lock");
  check(store.lock_state(x).kind == tier::ledger::CoinLock::spent &&
            store.lock_state(x).tx_hash == Tcert,
        "x is spent in Tcert, lock overridden");
}

void test_spent_paging() {
  tier::ledger::InMemoryCoinStore store;
  spent_page_checks::run(store, check);
}

}  // namespace

int main() {
  test_lock_lifecycle();
  test_commit();
  test_commit_overrides_lock();
  test_spent_paging();
  if (g_failures == 0) {
    std::puts("ledger_store: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
