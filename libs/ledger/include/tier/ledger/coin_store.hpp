#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "tier/crypto/primitives.hpp"

// Owned-object double-spend guard (libs/ledger slice 2). A validator does not
// store coin values - existence is proven by client-supplied input proofs
// (payments-v0-design.md section 4.4) - so the authoritative per-coin state is
// just a lock/spent table keyed by coin_id. This file is the store interface
// plus an in-memory implementation for tests; the durable LMDB implementation
// lives behind the same interface (slice 4).
namespace tier::ledger {

using tier::crypto::Digest256;

enum class CoinLock : std::uint8_t {
  free,    // never locked or spent (not present in the table)
  locked,  // a vote was cast to spend it in tx_hash; not yet committed
  spent,   // committed spent in tx_hash (final)
};

struct LockState {
  CoinLock kind = CoinLock::free;
  Digest256 tx_hash{};  // the tx it is bound to (meaningful for locked/spent)
};

struct CommitResult {
  bool committed = false;     // the spend was recorded
  bool double_spend = false;  // a coin was already spent in a DIFFERENT tx -
                              // a safety-invariant breach that cannot occur
                              // while quorum safety holds; surfaced for alerting
};

// One committed spend: the coin and the transaction that spent it.
struct SpentEntry {
  Digest256 coin_id{};
  Digest256 tx_hash{};
};

// A page of committed spends in coin_id order (locked coins are left out:
// their spend is not final). `more` says whether another spend lies beyond the
// page in the direction it was read (after the last entry, or before the first
// for a `before` page).
struct SpentPage {
  std::vector<SpentEntry> entries;
  bool more = false;
};

// Abstract store. Implementations must make try_lock and commit atomic and
// durable (the lock must survive a crash before the vote is emitted).
class CoinStore {
 public:
  CoinStore() = default;
  CoinStore(const CoinStore&) = delete;
  CoinStore& operator=(const CoinStore&) = delete;
  CoinStore(CoinStore&&) = delete;
  CoinStore& operator=(CoinStore&&) = delete;
  virtual ~CoinStore() = default;

  [[nodiscard]] virtual LockState lock_state(const Digest256& coin_id) const = 0;

  // All-or-nothing lock of every coin to tx_hash (the vote path). Returns true
  // iff every coin is free, already locked to tx_hash, or already spent in
  // tx_hash (idempotent re-request); returns false and changes NOTHING if any
  // coin is locked to, or spent in, a different tx (a conflicting spend).
  [[nodiscard]] virtual bool try_lock(const std::vector<Digest256>& coin_ids,
                                      const Digest256& tx_hash) = 0;

  // Commit a spend (the certificate path): every coin becomes spent in tx_hash,
  // overriding a prior lock, since a valid certificate is authoritative.
  // Idempotent for the same tx. A coin already spent in a different tx is left
  // untouched and reported via double_spend.
  virtual CommitResult commit(const std::vector<Digest256>& coin_ids,
                              const Digest256& tx_hash) = 0;

  // Up to `limit` committed spends, ascending by coin_id. With `before`: the
  // spends with coin_id < before closest to it; otherwise those with coin_id >
  // after (from the start when `after` is unset). Bounds are exclusive; when
  // both are given, `before` is used.
  [[nodiscard]] virtual SpentPage spent_page(const std::optional<Digest256>& after,
                                             const std::optional<Digest256>& before,
                                             std::size_t limit) const = 0;
};

// In-memory store for tests. Not durable, not thread-safe.
class InMemoryCoinStore final : public CoinStore {
 public:
  [[nodiscard]] LockState lock_state(const Digest256& coin_id) const override;
  [[nodiscard]] bool try_lock(const std::vector<Digest256>& coin_ids,
                              const Digest256& tx_hash) override;
  CommitResult commit(const std::vector<Digest256>& coin_ids,
                      const Digest256& tx_hash) override;
  [[nodiscard]] SpentPage spent_page(const std::optional<Digest256>& after,
                                     const std::optional<Digest256>& before,
                                     std::size_t limit) const override;

 private:
  std::map<Digest256, LockState> table_;  // absent key == free
};

}  // namespace tier::ledger
