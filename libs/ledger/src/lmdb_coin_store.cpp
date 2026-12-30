#include "tier/ledger/lmdb_coin_store.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <cstring>
#include <stdexcept>
#include <string>

#include <lmdb.h>

#include "tier/crypto/primitives.hpp"

namespace tier::ledger {
namespace {

using tier::crypto::Byte;

constexpr Byte kKindLocked = 1;
constexpr Byte kKindSpent = 2;
constexpr std::size_t kRecordSize = 33;  // [kind:1][tx_hash:32]

[[noreturn]] void fail(const char* what, int rc) {
  throw std::runtime_error(std::string("ledger lmdb: ") + what + ": " +
                           mdb_strerror(rc));
}

// The map is full: the write was aborted and may be retried once the map has
// grown (grow_map).
struct MapFull {};

// Fail on `rc`, or throw MapFull when it is MDB_MAP_FULL, which a larger map
// cures.
void fail_write(const char* what, int rc) {
  if (rc == MDB_MAP_FULL) {
    throw MapFull{};
  }
  fail(what, rc);
}

// Double the map. The coin table only grows (a spent coin stays spent), so a
// fixed map would one day refuse every lock and commit, and with them every
// vote. Called with no transaction open (the store is single-threaded and the
// full write was aborted); the larger size is kept in the file, so a restart
// opens it at least this large.
void grow_map(MDB_env* env) {
  MDB_envinfo info{};
  int rc = mdb_env_info(env, &info);
  if (rc != MDB_SUCCESS) {
    fail("env_info", rc);
  }
  const std::size_t size = info.me_mapsize;
  if (size > std::numeric_limits<std::size_t>::max() / 2) {
    fail("grow map", MDB_MAP_FULL);
  }
  rc = mdb_env_set_mapsize(env, size * 2);
  if (rc != MDB_SUCCESS) {
    fail("grow map", rc);
  }
}

MDB_val key_val(std::array<Byte, 32>& key) {
  MDB_val v;
  v.mv_size = key.size();
  v.mv_data = key.data();
  return v;
}

std::array<Byte, kRecordSize> encode_state(CoinLock kind, const Digest256& tx) {
  std::array<Byte, kRecordSize> b{};
  b[0] = (kind == CoinLock::spent) ? kKindSpent : kKindLocked;
  std::copy(tx.begin(), tx.end(), b.begin() + 1);
  return b;
}

LockState parse_state(const MDB_val& v) {
  if (v.mv_size != kRecordSize) {
    throw std::runtime_error("ledger lmdb: corrupt coin record");
  }
  std::array<Byte, kRecordSize> buf{};
  std::memcpy(buf.data(), v.mv_data, kRecordSize);
  LockState st;
  st.kind = (buf[0] == kKindSpent) ? CoinLock::spent : CoinLock::locked;
  std::copy(buf.begin() + 1, buf.end(), st.tx_hash.begin());
  return st;
}

}  // namespace

struct LmdbCoinStore::Impl {
  MDB_env* env = nullptr;
  MDB_dbi dbi = 0;
};

LmdbCoinStore::LmdbCoinStore(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

LmdbCoinStore::~LmdbCoinStore() {
  if (impl_ && impl_->env != nullptr) {
    mdb_env_close(impl_->env);
  }
}

std::unique_ptr<LmdbCoinStore> LmdbCoinStore::open(const std::string& path,
                                                   std::size_t map_size_bytes) {
  MDB_env* env = nullptr;
  int rc = mdb_env_create(&env);
  if (rc != MDB_SUCCESS) {
    fail("env_create", rc);
  }
  rc = mdb_env_set_mapsize(env, map_size_bytes);
  if (rc != MDB_SUCCESS) {
    mdb_env_close(env);
    fail("set_mapsize", rc);
  }
  // MDB_NOSUBDIR: `path` is a single file (plus `path`-lock), not a directory.
  // Default sync mode (fsync on commit) - durability is required here.
  rc = mdb_env_open(env, path.c_str(), MDB_NOSUBDIR, 0664);
  if (rc != MDB_SUCCESS) {
    mdb_env_close(env);
    fail("env_open", rc);
  }
  MDB_txn* txn = nullptr;
  rc = mdb_txn_begin(env, nullptr, 0, &txn);
  if (rc != MDB_SUCCESS) {
    mdb_env_close(env);
    fail("txn_begin(open)", rc);
  }
  MDB_dbi dbi = 0;
  rc = mdb_dbi_open(txn, nullptr, 0, &dbi);
  if (rc != MDB_SUCCESS) {
    mdb_txn_abort(txn);
    mdb_env_close(env);
    fail("dbi_open", rc);
  }
  rc = mdb_txn_commit(txn);
  if (rc != MDB_SUCCESS) {
    mdb_env_close(env);
    fail("txn_commit(open)", rc);
  }
  auto impl = std::make_unique<Impl>();
  impl->env = env;
  impl->dbi = dbi;
  return std::unique_ptr<LmdbCoinStore>(new LmdbCoinStore(std::move(impl)));
}

LockState LmdbCoinStore::lock_state(const Digest256& coin_id) const {
  std::array<Byte, 32> key = coin_id;
  MDB_val k = key_val(key);
  MDB_val v{};
  MDB_txn* txn = nullptr;
  int rc = mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn);
  if (rc != MDB_SUCCESS) {
    fail("txn_begin(read)", rc);
  }
  rc = mdb_get(txn, impl_->dbi, &k, &v);
  LockState st;  // free by default
  if (rc == MDB_SUCCESS) {
    st = parse_state(v);
  } else if (rc != MDB_NOTFOUND) {
    mdb_txn_abort(txn);
    fail("get", rc);
  }
  mdb_txn_abort(txn);  // read-only: nothing to persist
  return st;
}

bool LmdbCoinStore::try_lock(const std::vector<Digest256>& coin_ids,
                             const Digest256& tx_hash) {
  for (;;) {
    try {
      return try_lock_once(coin_ids, tx_hash);
    } catch (const MapFull&) {
      grow_map(impl_->env);
    }
  }
}

bool LmdbCoinStore::try_lock_once(const std::vector<Digest256>& coin_ids,
                                  const Digest256& tx_hash) {
  MDB_txn* txn = nullptr;
  int rc = mdb_txn_begin(impl_->env, nullptr, 0, &txn);
  if (rc != MDB_SUCCESS) {
    fail("txn_begin(lock)", rc);
  }
  for (const auto& id : coin_ids) {
    std::array<Byte, 32> key = id;
    MDB_val k = key_val(key);
    MDB_val v{};
    rc = mdb_get(txn, impl_->dbi, &k, &v);
    if (rc == MDB_SUCCESS) {
      const LockState st = parse_state(v);
      if (st.tx_hash != tx_hash) {
        mdb_txn_abort(txn);  // conflicting lock/spend: change nothing
        return false;
      }
      // already locked or spent in this same tx: leave it
    } else if (rc == MDB_NOTFOUND) {
      auto rec = encode_state(CoinLock::locked, tx_hash);
      MDB_val nv;
      nv.mv_size = rec.size();
      nv.mv_data = rec.data();
      rc = mdb_put(txn, impl_->dbi, &k, &nv, 0);
      if (rc != MDB_SUCCESS) {
        mdb_txn_abort(txn);
        fail_write("put(lock)", rc);
      }
    } else {
      mdb_txn_abort(txn);
      fail("get(lock)", rc);
    }
  }
  rc = mdb_txn_commit(txn);  // durable: fsync before the caller emits its vote
  if (rc != MDB_SUCCESS) {
    fail_write("txn_commit(lock)", rc);
  }
  return true;
}

SpentPage LmdbCoinStore::spent_page(const std::optional<Digest256>& after,
                                    const std::optional<Digest256>& before,
                                    std::size_t limit) const {
  MDB_txn* txn = nullptr;
  int rc = mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn);
  if (rc != MDB_SUCCESS) {
    fail("txn_begin(page)", rc);
  }
  MDB_cursor* cur = nullptr;
  rc = mdb_cursor_open(txn, impl_->dbi, &cur);
  if (rc != MDB_SUCCESS) {
    mdb_txn_abort(txn);
    fail("cursor_open(page)", rc);
  }
  // Read-only: closing the cursor and aborting the txn release the snapshot.
  const auto done = [&] {
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
  };

  SpentPage page;
  MDB_val k{};
  MDB_val v{};
  // Take the entry under the cursor; false once the page is full (and `more`
  // is then known).
  const auto take = [&]() -> bool {
    if (k.mv_size != 32) {
      return true;  // not a coin key; skip it
    }
    const LockState st = parse_state(v);
    if (st.kind != CoinLock::spent) {
      return true;
    }
    if (page.entries.size() == limit) {
      page.more = true;
      return false;
    }
    SpentEntry e;
    std::memcpy(e.coin_id.data(), k.mv_data, e.coin_id.size());
    e.tx_hash = st.tx_hash;
    page.entries.push_back(e);
    return true;
  };

  try {
    if (before) {
      // First key >= before, then step down; past the end, start from the last.
      std::array<Byte, 32> key = *before;
      k = key_val(key);
      rc = mdb_cursor_get(cur, &k, &v, MDB_SET_RANGE);
      if (rc == MDB_NOTFOUND) {
        rc = mdb_cursor_get(cur, &k, &v, MDB_LAST);
        if (rc == MDB_SUCCESS && !take()) {
          rc = MDB_NOTFOUND;  // page full
        } else if (rc == MDB_SUCCESS) {
          rc = mdb_cursor_get(cur, &k, &v, MDB_PREV);
        }
      } else if (rc == MDB_SUCCESS) {
        rc = mdb_cursor_get(cur, &k, &v, MDB_PREV);
      }
      while (rc == MDB_SUCCESS && take()) {
        rc = mdb_cursor_get(cur, &k, &v, MDB_PREV);
      }
      std::reverse(page.entries.begin(), page.entries.end());
    } else {
      if (after) {
        std::array<Byte, 32> key = *after;
        k = key_val(key);
        rc = mdb_cursor_get(cur, &k, &v, MDB_SET_RANGE);
        if (rc == MDB_SUCCESS && k.mv_size == key.size() &&
            std::memcmp(k.mv_data, key.data(), key.size()) == 0) {
          rc = mdb_cursor_get(cur, &k, &v, MDB_NEXT);  // `after` is exclusive
        }
      } else {
        rc = mdb_cursor_get(cur, &k, &v, MDB_FIRST);
      }
      while (rc == MDB_SUCCESS && take()) {
        rc = mdb_cursor_get(cur, &k, &v, MDB_NEXT);
      }
    }
  } catch (...) {
    done();
    throw;
  }
  if (rc != MDB_SUCCESS && rc != MDB_NOTFOUND) {
    done();
    fail("cursor_get(page)", rc);
  }
  done();
  return page;
}

CommitResult LmdbCoinStore::commit(const std::vector<Digest256>& coin_ids,
                                   const Digest256& tx_hash) {
  for (;;) {
    try {
      return commit_once(coin_ids, tx_hash);
    } catch (const MapFull&) {
      grow_map(impl_->env);
    }
  }
}

CommitResult LmdbCoinStore::commit_once(const std::vector<Digest256>& coin_ids,
                                        const Digest256& tx_hash) {
  MDB_txn* txn = nullptr;
  int rc = mdb_txn_begin(impl_->env, nullptr, 0, &txn);
  if (rc != MDB_SUCCESS) {
    fail("txn_begin(commit)", rc);
  }
  CommitResult result;
  result.committed = true;
  for (const auto& id : coin_ids) {
    std::array<Byte, 32> key = id;
    MDB_val k = key_val(key);
    MDB_val v{};
    rc = mdb_get(txn, impl_->dbi, &k, &v);
    if (rc == MDB_SUCCESS) {
      const LockState st = parse_state(v);
      if (st.kind == CoinLock::spent && st.tx_hash != tx_hash) {
        result.double_spend = true;  // already spent elsewhere: keep the first
        continue;
      }
    } else if (rc != MDB_NOTFOUND) {
      mdb_txn_abort(txn);
      fail("get(commit)", rc);
    }
    auto rec = encode_state(CoinLock::spent, tx_hash);
    MDB_val nv;
    nv.mv_size = rec.size();
    nv.mv_data = rec.data();
    rc = mdb_put(txn, impl_->dbi, &k, &nv, 0);
    if (rc != MDB_SUCCESS) {
      mdb_txn_abort(txn);
      fail_write("put(commit)", rc);
    }
  }
  rc = mdb_txn_commit(txn);
  if (rc != MDB_SUCCESS) {
    fail_write("txn_commit(commit)", rc);
  }
  return result;
}

}  // namespace tier::ledger
