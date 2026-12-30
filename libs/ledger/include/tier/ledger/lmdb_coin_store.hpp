#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include "tier/ledger/coin_store.hpp"

// Durable owned-object store backed by LMDB (libs/ledger slice 4). Persists the
// coin lock/spent table so a lock survives a crash before its vote is emitted
// (payments-v0-design.md section 5.2). Keeps lmdb.h out of this header via a
// pimpl. Not thread-safe (single validator writer).
namespace tier::ledger {

class LmdbCoinStore final : public CoinStore {
 public:
  // The initial ~1 GiB virtual map (sparse; not preallocated on disk). A write
  // that finds it full doubles it and is retried.
  static constexpr std::size_t kDefaultMapSize = std::size_t{1} << 30;

  // Open (creating if absent) a store at `path`, which names a single file (the
  // lock file is `path` + "-lock"). Throws std::runtime_error on failure.
  [[nodiscard]] static std::unique_ptr<LmdbCoinStore> open(
      const std::string& path, std::size_t map_size_bytes = kDefaultMapSize);

  ~LmdbCoinStore() override;
  LmdbCoinStore(const LmdbCoinStore&) = delete;
  LmdbCoinStore& operator=(const LmdbCoinStore&) = delete;
  LmdbCoinStore(LmdbCoinStore&&) = delete;
  LmdbCoinStore& operator=(LmdbCoinStore&&) = delete;

  [[nodiscard]] LockState lock_state(const Digest256& coin_id) const override;
  [[nodiscard]] bool try_lock(const std::vector<Digest256>& coin_ids,
                              const Digest256& tx_hash) override;
  CommitResult commit(const std::vector<Digest256>& coin_ids,
                      const Digest256& tx_hash) override;
  // A read-only cursor walk; never blocks the writer.
  [[nodiscard]] SpentPage spent_page(const std::optional<Digest256>& after,
                                     const std::optional<Digest256>& before,
                                     std::size_t limit) const override;

 private:
  // One attempt each; throws an internal map-full signal when the map is full.
  bool try_lock_once(const std::vector<Digest256>& coin_ids, const Digest256& tx_hash);
  CommitResult commit_once(const std::vector<Digest256>& coin_ids, const Digest256& tx_hash);

  struct Impl;
  explicit LmdbCoinStore(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tier::ledger
