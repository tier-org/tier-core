#include "wallet_store.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <utility>

#include "sqlite3.h"

namespace tier::cli {
namespace {

// SQLITE_TRANSIENT expands to a C-style cast, which the project's warning set
// rejects. Capture it once (mirrors apps/messenger/src/store.cpp).
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
// NOLINTNEXTLINE(performance-no-int-to-ptr)
const sqlite3_destructor_type kTransient = SQLITE_TRANSIENT;
#pragma GCC diagnostic pop

// Schema, applied on open (idempotent). amount is an 8-byte big-endian blob so
// the full u64 range round-trips (SQLite INTEGER is signed 64-bit); asset_id
// is the 32-byte asset id.
constexpr const char* kSchema =
    "PRAGMA journal_mode=WAL;"
    "CREATE TABLE IF NOT EXISTS meta("
    "  key   TEXT PRIMARY KEY,"
    "  value TEXT NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS coins("
    "  coin_id       TEXT PRIMARY KEY,"
    "  owner_id      TEXT NOT NULL,"
    "  asset_id      BLOB NOT NULL,"
    "  amount        BLOB NOT NULL,"
    "  source        INTEGER NOT NULL,"
    "  genesis_index INTEGER,"
    "  output_index  INTEGER,"
    "  proof         BLOB,"
    "  status        INTEGER NOT NULL DEFAULT 0,"
    "  spent_tx      TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_coins_owner ON coins(owner_id, status);"
    "CREATE TABLE IF NOT EXISTS outgoing("
    "  msg_id    TEXT PRIMARY KEY,"
    "  to_user   TEXT NOT NULL,"
    "  parcel    BLOB NOT NULL,"
    "  ts        INTEGER NOT NULL,"
    "  delivered INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS identities("
    "  label      TEXT PRIMARY KEY,"
    "  pubkey     TEXT NOT NULL,"
    "  seed_path  TEXT NOT NULL,"
    "  created_at INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS multisigs("
    "  label     TEXT PRIMARY KEY,"
    "  salt      TEXT NOT NULL,"
    "  threshold INTEGER NOT NULL,"
    "  members   TEXT NOT NULL,"  // space-separated 64-hex pubkeys
    "  mda       TEXT NOT NULL"
    ");"
    // Spends submitted but not known committed (see PendingSpend).
    "CREATE TABLE IF NOT EXISTS pending_spends("
    "  tx_hash    TEXT PRIMARY KEY,"
    "  owner_id   TEXT NOT NULL,"
    "  transfer   BLOB NOT NULL,"
    "  recipients TEXT NOT NULL,"  // space-separated 64-hex pubkeys
    "  ts         INTEGER NOT NULL"
    ");"
    // Spends given up (abandon_pending): the signed transfer is kept, as it
    // may still hold votes and is then the only way to finish it.
    "CREATE TABLE IF NOT EXISTS abandoned_spends("
    "  tx_hash    TEXT PRIMARY KEY,"
    "  owner_id   TEXT NOT NULL,"
    "  transfer   BLOB NOT NULL,"
    "  recipients TEXT NOT NULL,"
    "  ts         INTEGER NOT NULL"
    ");"
    // Multisig coordination items (see MultisigItem).
    "CREATE TABLE IF NOT EXISTS ms_items("
    "  mda     TEXT NOT NULL,"
    "  kind    TEXT NOT NULL,"
    "  subject TEXT NOT NULL,"
    "  key     TEXT NOT NULL,"
    "  data    BLOB NOT NULL,"
    "  ts      INTEGER NOT NULL,"
    "  PRIMARY KEY(mda, kind, subject, key)"
    ");"
    // Items of a kind by subject, whatever their multisig (votes, chunks and
    // withdrawals name only the subject).
    "CREATE INDEX IF NOT EXISTS ms_items_by_kind ON ms_items(kind, subject, mda);";

void bind_text(sqlite3_stmt* st, int idx, const std::string& s) {
  sqlite3_bind_text(st, idx, s.data(), static_cast<int>(s.size()), kTransient);
}

std::array<std::uint8_t, 8> u64_to_be(std::uint64_t v) {
  std::array<std::uint8_t, 8> b{};
  for (int i = 7; i >= 0; --i) {
    b[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v & 0xFF);
    v >>= 8;
  }
  return b;
}

std::uint64_t be_to_u64(const void* data, int len) {
  std::uint64_t v = 0;
  if (data == nullptr || len != 8) {
    return 0;
  }
  const auto* p = static_cast<const std::uint8_t*>(data);
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | p[static_cast<std::size_t>(i)];
  }
  return v;
}

std::string column_text(sqlite3_stmt* st, int col) {
  const auto* s = reinterpret_cast<const char*>(sqlite3_column_text(st, col));
  return s != nullptr ? std::string(s) : std::string();
}

std::vector<std::uint8_t> column_blob(sqlite3_stmt* st, int col) {
  const void* blob = sqlite3_column_blob(st, col);
  const int len = sqlite3_column_bytes(st, col);
  if (blob == nullptr || len <= 0) {
    return {};
  }
  const auto* p = static_cast<const std::uint8_t*>(blob);
  return std::vector<std::uint8_t>(p, p + len);
}

WalletCoin read_coin_row(sqlite3_stmt* st) {
  WalletCoin c;
  c.coin_id = column_text(st, 0);
  c.owner_id = column_text(st, 1);
  const auto asset = column_blob(st, 2);
  if (asset.size() == c.asset_id.size()) {
    std::copy(asset.begin(), asset.end(), c.asset_id.begin());
  }
  c.amount = be_to_u64(sqlite3_column_blob(st, 3), sqlite3_column_bytes(st, 3));
  c.source = static_cast<std::uint8_t>(sqlite3_column_int(st, 4));
  if (sqlite3_column_type(st, 5) != SQLITE_NULL) {
    c.genesis_index = static_cast<std::uint16_t>(sqlite3_column_int(st, 5));
  }
  if (sqlite3_column_type(st, 6) != SQLITE_NULL) {
    c.output_index = static_cast<std::uint16_t>(sqlite3_column_int(st, 6));
  }
  c.proof = column_blob(st, 7);
  c.status = static_cast<std::uint8_t>(sqlite3_column_int(st, 8));
  c.spent_tx = column_text(st, 9);
  return c;
}

constexpr const char* kCoinCols =
    "coin_id, owner_id, asset_id, amount, source, genesis_index, "
    "output_index, proof, status, spent_tx";

std::optional<std::string> get_meta(sqlite3* db, const std::string& key) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key=?1", -1, &st,
                         nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, key);
  std::optional<std::string> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    out = column_text(st, 0);
  }
  sqlite3_finalize(st);
  return out;
}

void set_meta(sqlite3* db, const std::string& key, const std::string& value) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db,
                         "INSERT INTO meta(key, value) VALUES(?1, ?2) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         -1, &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, key);
  bind_text(st, 2, value);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

}  // namespace

std::optional<WalletStore> WalletStore::open(const std::string& path) {
  sqlite3* db = nullptr;
  if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
    if (db != nullptr) {
      sqlite3_close(db);
    }
    return std::nullopt;
  }
  sqlite3_busy_timeout(db, 2000);
  if (sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  return WalletStore(db);
}

WalletStore::WalletStore(WalletStore&& o) noexcept : db_(o.db_) {
  o.db_ = nullptr;
}

WalletStore& WalletStore::operator=(WalletStore&& o) noexcept {
  if (this != &o) {
    if (db_ != nullptr) {
      sqlite3_close(db_);
    }
    db_ = o.db_;
    o.db_ = nullptr;
  }
  return *this;
}

WalletStore::~WalletStore() {
  if (db_ != nullptr) {
    sqlite3_close(db_);
  }
}

bool WalletStore::bind_network(const std::string& network,
                               const std::string& network_id_hex) {
  const auto existing = get_meta(db_, "network_id");
  if (existing.has_value()) {
    return *existing == network_id_hex;
  }
  set_meta(db_, "network", network);
  set_meta(db_, "network_id", network_id_hex);
  return true;
}

void WalletStore::add_coin(const WalletCoin& c) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(
          db_,
          "INSERT OR IGNORE INTO coins(coin_id, owner_id, asset_id, amount, "
          "source, genesis_index, output_index, proof, status, spent_tx) "
          "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
          -1, &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, c.coin_id);
  bind_text(st, 2, c.owner_id);
  sqlite3_bind_blob(st, 3, c.asset_id.data(), static_cast<int>(c.asset_id.size()), kTransient);
  const auto amt = u64_to_be(c.amount);
  sqlite3_bind_blob(st, 4, amt.data(), static_cast<int>(amt.size()), kTransient);
  sqlite3_bind_int(st, 5, c.source);
  if (c.genesis_index.has_value()) {
    sqlite3_bind_int(st, 6, *c.genesis_index);
  } else {
    sqlite3_bind_null(st, 6);
  }
  if (c.output_index.has_value()) {
    sqlite3_bind_int(st, 7, *c.output_index);
  } else {
    sqlite3_bind_null(st, 7);
  }
  if (c.proof.empty()) {
    sqlite3_bind_null(st, 8);
  } else {
    sqlite3_bind_blob(st, 8, c.proof.data(), static_cast<int>(c.proof.size()),
                      kTransient);
  }
  sqlite3_bind_int(st, 9, c.status);
  bind_text(st, 10, c.spent_tx);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

std::optional<WalletCoin> WalletStore::coin(const std::string& coin_id) const {
  sqlite3_stmt* st = nullptr;
  const std::string sql =
      std::string("SELECT ") + kCoinCols + " FROM coins WHERE coin_id=?1";
  if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, coin_id);
  std::optional<WalletCoin> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    out = read_coin_row(st);
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<WalletCoin> WalletStore::coins() const {
  std::vector<WalletCoin> out;
  sqlite3_stmt* st = nullptr;
  const std::string sql =
      std::string("SELECT ") + kCoinCols + " FROM coins ORDER BY coin_id";
  if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    out.push_back(read_coin_row(st));
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<WalletCoin> WalletStore::spendable(
    const std::string& owner_id) const {
  std::vector<WalletCoin> out;
  sqlite3_stmt* st = nullptr;
  const std::string sql = std::string("SELECT ") + kCoinCols +
                          " FROM coins WHERE owner_id=?1 AND status=0 "
                          "ORDER BY amount, coin_id";
  if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_text(st, 1, owner_id);
  while (sqlite3_step(st) == SQLITE_ROW) {
    out.push_back(read_coin_row(st));
  }
  sqlite3_finalize(st);
  return out;
}

void WalletStore::mark_spent(const std::string& coin_id,
                             const std::string& tx_hex) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(
          db_, "UPDATE coins SET status=2, spent_tx=?2 WHERE coin_id=?1", -1,
          &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, coin_id);
  bind_text(st, 2, tx_hex);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

namespace {

std::string join_space(const std::vector<std::string>& v) {
  std::string s;
  for (const auto& x : v) {
    if (!s.empty()) {
      s.push_back(' ');
    }
    s += x;
  }
  return s;
}

std::vector<std::string> split_space(const std::string& s) {
  std::vector<std::string> out;
  std::size_t i = 0;
  while (i < s.size()) {
    const std::size_t j = s.find(' ', i);
    const std::size_t end = j == std::string::npos ? s.size() : j;
    if (end > i) {
      out.push_back(s.substr(i, end - i));
    }
    i = end + 1;
  }
  return out;
}

bool exec_sql(sqlite3* db, const char* sql) {
  return sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

PendingSpend read_pending(sqlite3_stmt* st) {
  PendingSpend p;
  p.tx_hash = column_text(st, 0);
  p.owner_id = column_text(st, 1);
  p.transfer = column_blob(st, 2);
  p.recipients = split_space(column_text(st, 3));
  p.ts = sqlite3_column_int64(st, 4);
  return p;
}

}  // namespace

bool WalletStore::reserve_spend(const PendingSpend& p,
                                const std::vector<std::string>& coin_ids) {
  if (!exec_sql(db_, "BEGIN IMMEDIATE")) {
    return false;
  }
  bool ok = true;
  for (const auto& id : coin_ids) {
    const auto c = coin(id);
    if (!c || c->status == 2 || (c->status == 1 && c->spent_tx != p.tx_hash)) {
      ok = false;
      break;
    }
  }
  if (ok) {
    sqlite3_stmt* st = nullptr;
    ok = sqlite3_prepare_v2(db_,
                            "INSERT OR IGNORE INTO pending_spends(tx_hash, "
                            "owner_id, transfer, recipients, ts) "
                            "VALUES(?1,?2,?3,?4,?5)",
                            -1, &st, nullptr) == SQLITE_OK;
    if (ok) {
      bind_text(st, 1, p.tx_hash);
      bind_text(st, 2, p.owner_id);
      sqlite3_bind_blob(st, 3, p.transfer.data(),
                        static_cast<int>(p.transfer.size()), kTransient);
      bind_text(st, 4, join_space(p.recipients));
      sqlite3_bind_int64(st, 5, p.ts);
      ok = sqlite3_step(st) == SQLITE_DONE;
    }
    sqlite3_finalize(st);
  }
  for (std::size_t i = 0; ok && i < coin_ids.size(); ++i) {
    sqlite3_stmt* st = nullptr;
    ok = sqlite3_prepare_v2(db_,
                            "UPDATE coins SET status=1, spent_tx=?2 "
                            "WHERE coin_id=?1 AND status IN (0,1)",
                            -1, &st, nullptr) == SQLITE_OK;
    if (ok) {
      bind_text(st, 1, coin_ids[i]);
      bind_text(st, 2, p.tx_hash);
      ok = sqlite3_step(st) == SQLITE_DONE;
    }
    sqlite3_finalize(st);
  }
  if (!exec_sql(db_, ok ? "COMMIT" : "ROLLBACK")) {
    (void)exec_sql(db_, "ROLLBACK");
    return false;
  }
  return ok;
}

std::vector<PendingSpend> WalletStore::pending_spends(
    const std::string& owner_id) const {
  std::vector<PendingSpend> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT tx_hash, owner_id, transfer, recipients, ts "
                         "FROM pending_spends WHERE owner_id=?1 ORDER BY ts",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_text(st, 1, owner_id);
  while (sqlite3_step(st) == SQLITE_ROW) {
    out.push_back(read_pending(st));
  }
  sqlite3_finalize(st);
  return out;
}

std::optional<PendingSpend> WalletStore::pending_spend(
    const std::string& tx_hash) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT tx_hash, owner_id, transfer, recipients, ts "
                         "FROM pending_spends WHERE tx_hash=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, tx_hash);
  std::optional<PendingSpend> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    out = read_pending(st);
  }
  sqlite3_finalize(st);
  return out;
}

std::optional<PendingSpend> WalletStore::abandoned_spend(
    const std::string& tx_hash) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT tx_hash, owner_id, transfer, recipients, ts "
                         "FROM abandoned_spends WHERE tx_hash=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, tx_hash);
  std::optional<PendingSpend> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    out = read_pending(st);
  }
  sqlite3_finalize(st);
  return out;
}

void WalletStore::drop_pending(const std::string& tx_hash) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "DELETE FROM pending_spends WHERE tx_hash=?1", -1,
                         &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, tx_hash);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

bool WalletStore::abandon_pending(const std::string& tx_hash) {
  const bool existed = pending_spend(tx_hash).has_value();
  if (!existed) {
    return false;
  }
  // One transaction: the transfer is kept, its coins freed and the pending
  // entry dropped together, or none of it (a crash cannot leave the coins free
  // while the spend is still sent again as pending).
  if (!exec_sql(db_, "BEGIN IMMEDIATE")) {
    return false;
  }
  bool ok = true;
  for (const char* sql : {"INSERT OR REPLACE INTO abandoned_spends "
                          "SELECT tx_hash, owner_id, transfer, recipients, ts "
                          "FROM pending_spends WHERE tx_hash=?1",
                          "UPDATE coins SET status=0, spent_tx='' "
                          "WHERE status=1 AND spent_tx=?1",
                          "DELETE FROM pending_spends WHERE tx_hash=?1"}) {
    sqlite3_stmt* st = nullptr;
    ok = sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) == SQLITE_OK;
    if (ok) {
      bind_text(st, 1, tx_hash);
      ok = sqlite3_step(st) == SQLITE_DONE;
    }
    sqlite3_finalize(st);
    if (!ok) {
      break;
    }
  }
  if (!exec_sql(db_, ok ? "COMMIT" : "ROLLBACK")) {
    (void)exec_sql(db_, "ROLLBACK");
    return false;
  }
  return ok;
}

void WalletStore::add_outgoing(const OutgoingParcel& p) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(
          db_,
          "INSERT OR REPLACE INTO outgoing(msg_id, to_user, parcel, ts, "
          "delivered) VALUES(?1,?2,?3,?4,?5)",
          -1, &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, p.msg_id);
  bind_text(st, 2, p.to_user);
  sqlite3_bind_blob(st, 3, p.parcel.data(), static_cast<int>(p.parcel.size()),
                    kTransient);
  sqlite3_bind_int64(st, 4, p.ts);
  sqlite3_bind_int(st, 5, p.delivered ? 1 : 0);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

std::vector<OutgoingParcel> WalletStore::pending_outgoing() const {
  std::vector<OutgoingParcel> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT msg_id, to_user, parcel, ts, delivered FROM "
                         "outgoing WHERE delivered=0 ORDER BY ts",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    OutgoingParcel p;
    p.msg_id = column_text(st, 0);
    p.to_user = column_text(st, 1);
    p.parcel = column_blob(st, 2);
    p.ts = sqlite3_column_int64(st, 3);
    p.delivered = sqlite3_column_int(st, 4) != 0;
    out.push_back(std::move(p));
  }
  sqlite3_finalize(st);
  return out;
}

void WalletStore::mark_delivered(const std::string& msg_id) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "UPDATE outgoing SET delivered=1 WHERE msg_id=?1", -1,
                         &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, msg_id);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

bool WalletStore::add_identity(const WalletIdentity& id) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT OR IGNORE INTO identities(label, pubkey, "
                         "seed_path, created_at) VALUES(?1,?2,?3,?4)",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_text(st, 1, id.label);
  bind_text(st, 2, id.pubkey);
  bind_text(st, 3, id.seed_path);
  sqlite3_bind_int64(st, 4, id.created_at);
  sqlite3_step(st);
  sqlite3_finalize(st);
  return sqlite3_changes(db_) > 0;  // false if the label already existed
}

std::optional<WalletIdentity> WalletStore::identity(
    const std::string& label) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT label, pubkey, seed_path, created_at FROM "
                         "identities WHERE label=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, label);
  std::optional<WalletIdentity> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    WalletIdentity id;
    id.label = column_text(st, 0);
    id.pubkey = column_text(st, 1);
    id.seed_path = column_text(st, 2);
    id.created_at = sqlite3_column_int64(st, 3);
    out = std::move(id);
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<WalletIdentity> WalletStore::identities() const {
  std::vector<WalletIdentity> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT label, pubkey, seed_path, created_at FROM "
                         "identities ORDER BY label",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    WalletIdentity id;
    id.label = column_text(st, 0);
    id.pubkey = column_text(st, 1);
    id.seed_path = column_text(st, 2);
    id.created_at = sqlite3_column_int64(st, 3);
    out.push_back(std::move(id));
  }
  sqlite3_finalize(st);
  return out;
}

bool WalletStore::remove_identity(const std::string& label) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "DELETE FROM identities WHERE label=?1", -1, &st,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bind_text(st, 1, label);
  sqlite3_step(st);
  sqlite3_finalize(st);
  const bool existed = sqlite3_changes(db_) > 0;
  if (existed && active_identity() == label) {
    set_meta(db_, "active_identity", "");  // clear a dangling active selection
  }
  return existed;
}

std::optional<std::string> WalletStore::active_identity() const {
  auto v = get_meta(db_, "active_identity");
  if (!v || v->empty()) {
    return std::nullopt;
  }
  return v;
}

bool WalletStore::set_active_identity(const std::string& label) {
  if (!identity(label)) {
    return false;  // only an existing identity can be made active
  }
  set_meta(db_, "active_identity", label);
  return true;
}

namespace {

std::string join_members(const std::vector<std::string>& members) {
  std::string out;
  for (std::size_t i = 0; i < members.size(); ++i) {
    if (i != 0) {
      out += ' ';
    }
    out += members[i];
  }
  return out;
}

std::vector<std::string> split_members(const std::string& s) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start < s.size()) {
    const std::size_t sp = s.find(' ', start);
    const std::size_t end = (sp == std::string::npos) ? s.size() : sp;
    if (end > start) {
      out.push_back(s.substr(start, end - start));
    }
    start = end + 1;
  }
  return out;
}

}  // namespace

bool WalletStore::add_multisig(const WalletMultisig& m) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT OR IGNORE INTO multisigs(label, salt, "
                         "threshold, members, mda) VALUES(?1,?2,?3,?4,?5)",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_text(st, 1, m.label);
  bind_text(st, 2, m.salt);
  sqlite3_bind_int(st, 3, m.threshold);
  const std::string joined = join_members(m.members);
  bind_text(st, 4, joined);
  bind_text(st, 5, m.mda);
  sqlite3_step(st);
  sqlite3_finalize(st);
  return sqlite3_changes(db_) > 0;
}

std::optional<WalletMultisig> WalletStore::multisig(
    const std::string& label) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT label, salt, threshold, members, mda FROM "
                         "multisigs WHERE label=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, label);
  std::optional<WalletMultisig> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    WalletMultisig m;
    m.label = column_text(st, 0);
    m.salt = column_text(st, 1);
    m.threshold = static_cast<std::uint16_t>(sqlite3_column_int(st, 2));
    m.members = split_members(column_text(st, 3));
    m.mda = column_text(st, 4);
    out = std::move(m);
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<WalletMultisig> WalletStore::multisigs() const {
  std::vector<WalletMultisig> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT label, salt, threshold, members, mda FROM "
                         "multisigs ORDER BY label",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    WalletMultisig m;
    m.label = column_text(st, 0);
    m.salt = column_text(st, 1);
    m.threshold = static_cast<std::uint16_t>(sqlite3_column_int(st, 2));
    m.members = split_members(column_text(st, 3));
    m.mda = column_text(st, 4);
    out.push_back(std::move(m));
  }
  sqlite3_finalize(st);
  return out;
}

void WalletStore::set_coin_status(const std::string& coin_id, std::uint8_t status,
                                  const std::string& tx_hex) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "UPDATE coins SET status=?2, spent_tx=?3 WHERE coin_id=?1", -1,
                         &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, coin_id);
  sqlite3_bind_int(st, 2, status);
  bind_text(st, 3, tx_hex);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

bool WalletStore::put_ms_item(const MultisigItem& item, bool replace) {
  sqlite3_stmt* st = nullptr;
  const char* sql = replace ? "INSERT OR REPLACE INTO ms_items(mda, kind, subject, key, data, ts) "
                              "VALUES(?1,?2,?3,?4,?5,?6)"
                            : "INSERT OR IGNORE INTO ms_items(mda, kind, subject, key, data, ts) "
                              "VALUES(?1,?2,?3,?4,?5,?6)";
  if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_text(st, 1, item.mda);
  bind_text(st, 2, item.kind);
  bind_text(st, 3, item.subject);
  bind_text(st, 4, item.key);
  sqlite3_bind_blob(st, 5, item.data.data(), static_cast<int>(item.data.size()), kTransient);
  sqlite3_bind_int64(st, 6, item.ts);
  const bool ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_) > 0;
  sqlite3_finalize(st);
  return ok;
}

bool WalletStore::put_ms_item_bounded(const MultisigItem& item, std::size_t max) {
  if (!put_ms_item(item)) {
    return false;
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "DELETE FROM ms_items WHERE rowid IN (SELECT rowid FROM ms_items "
                         "WHERE kind=?1 ORDER BY ts DESC, rowid DESC LIMIT -1 OFFSET ?2)",
                         -1, &st, nullptr) != SQLITE_OK) {
    return true;
  }
  bind_text(st, 1, item.kind);
  sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(max));
  (void)sqlite3_step(st);
  sqlite3_finalize(st);
  return true;
}

void WalletStore::drop_ms_item(const MultisigItem& item) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "DELETE FROM ms_items WHERE mda=?1 AND kind=?2 AND subject=?3 AND key=?4",
                         -1, &st, nullptr) != SQLITE_OK) {
    return;
  }
  bind_text(st, 1, item.mda);
  bind_text(st, 2, item.kind);
  bind_text(st, 3, item.subject);
  bind_text(st, 4, item.key);
  (void)sqlite3_step(st);
  sqlite3_finalize(st);
}

std::vector<MultisigItem> WalletStore::ms_items_by_subject(const std::string& kind,
                                                           const std::string& subject) const {
  std::vector<MultisigItem> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT mda, kind, subject, key, data, ts FROM ms_items "
                         "WHERE kind=?1 AND subject=?2 ORDER BY mda, key",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_text(st, 1, kind);
  bind_text(st, 2, subject);
  while (sqlite3_step(st) == SQLITE_ROW) {
    MultisigItem it;
    it.mda = column_text(st, 0);
    it.kind = column_text(st, 1);
    it.subject = column_text(st, 2);
    it.key = column_text(st, 3);
    it.data = column_blob(st, 4);
    it.ts = sqlite3_column_int64(st, 5);
    out.push_back(std::move(it));
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<MultisigItem> WalletStore::ms_items(const std::string& mda, const std::string& kind,
                                                const std::string& subject) const {
  std::vector<MultisigItem> out;
  sqlite3_stmt* st = nullptr;
  const char* sql = subject.empty()
                        ? "SELECT mda, kind, subject, key, data, ts FROM ms_items "
                          "WHERE mda=?1 AND kind=?2 ORDER BY ts, subject, key"
                        : "SELECT mda, kind, subject, key, data, ts FROM ms_items "
                          "WHERE mda=?1 AND kind=?2 AND subject=?3 ORDER BY key";
  if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_text(st, 1, mda);
  bind_text(st, 2, kind);
  if (!subject.empty()) {
    bind_text(st, 3, subject);
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    MultisigItem it;
    it.mda = column_text(st, 0);
    it.kind = column_text(st, 1);
    it.subject = column_text(st, 2);
    it.key = column_text(st, 3);
    it.data = column_blob(st, 4);
    it.ts = sqlite3_column_int64(st, 5);
    out.push_back(std::move(it));
  }
  sqlite3_finalize(st);
  return out;
}

std::optional<WalletMultisig> WalletStore::multisig_by_mda(
    const std::string& mda) const {
  for (auto& m : multisigs()) {
    if (m.mda == mda) {
      return std::move(m);
    }
  }
  return std::nullopt;
}

}  // namespace tier::cli
