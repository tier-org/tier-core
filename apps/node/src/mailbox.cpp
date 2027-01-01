#include "mailbox.hpp"

#include <algorithm>
#include <ctime>
#include <limits>
#include <string>
#include <utility>

#include "sqlite3.h"
#include "tier/crypto/random.hpp"

namespace tier::node {
namespace {

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
// NOLINTNEXTLINE(performance-no-int-to-ptr)
const sqlite3_destructor_type kTransient = SQLITE_TRANSIENT;
#pragma GCC diagnostic pop

constexpr const char* kSchema =
    "PRAGMA journal_mode=WAL;"
    "CREATE TABLE IF NOT EXISTS mailbox("
    "  seq       INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  recipient BLOB NOT NULL,"  // 32-byte recipient pubkey
    "  msg_id    BLOB NOT NULL,"  // 16-byte random id
    "  sealed    BLOB NOT NULL,"  // E2E-sealed body (node never reads it)
    "  ts        INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_mailbox_recipient"
    "  ON mailbox(recipient, seq);"
    "CREATE INDEX IF NOT EXISTS idx_mailbox_ts ON mailbox(ts);"
    "CREATE TABLE IF NOT EXISTS client_records("
    "  pubkey BLOB PRIMARY KEY,"  // 32-byte client identity pubkey
    "  record BLOB NOT NULL,"     // opaque published record (enc_keys announce)
    "  ts     INTEGER NOT NULL,"
    "  uid    INTEGER"            // local user that put it (NULL: before uids)
    ");"
    "CREATE TABLE IF NOT EXISTS client_delegations("
    "  pubkey     BLOB PRIMARY KEY,"  // 32-byte client identity pubkey
    "  credential BLOB NOT NULL,"     // client-signed device credential for us
    "  ts         INTEGER NOT NULL,"
    "  uid        INTEGER"            // local user that put it (NULL: before uids)
    ");";

// A mailbox written before records kept their uid: add the column (NULL for
// the rows already there, which count for no user).
bool add_uid_column(sqlite3* db, const char* table) {
  const std::string info = std::string("PRAGMA table_info(") + table + ")";
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, info.c_str(), -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bool has = false;
  while (sqlite3_step(st) == SQLITE_ROW) {
    const unsigned char* name = sqlite3_column_text(st, 1);
    has = has || (name != nullptr && std::string(reinterpret_cast<const char*>(name)) == "uid");
  }
  sqlite3_finalize(st);
  if (has) {
    return true;
  }
  const std::string alter = std::string("ALTER TABLE ") + table + " ADD COLUMN uid INTEGER";
  return sqlite3_exec(db, alter.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
}

void bind_blob(sqlite3_stmt* st, int idx, std::span<const std::uint8_t> b) {
  sqlite3_bind_blob(st, idx, b.data(), static_cast<int>(b.size()), kTransient);
}

// One more row for `pubkey` in `table` (client_records or client_delegations)
// fits: it is already there (a replace), or fewer than `max` rows are.
// A COUNT(*) with an optional blob bound to ?1; `fallback` when it cannot run.
std::uint64_t count_where(sqlite3* db, const char* sql, std::span<const std::uint8_t> key,
                          std::uint64_t fallback) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
    return fallback;
  }
  if (!key.empty()) {
    bind_blob(st, 1, key);
  }
  std::uint64_t n = fallback;
  if (sqlite3_step(st) == SQLITE_ROW) {
    n = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
  }
  sqlite3_finalize(st);
  return n;
}

std::uint64_t count_rows(sqlite3* db, const std::string& sql, std::uint32_t uid,
                         bool bind_uid) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
    return std::numeric_limits<std::uint64_t>::max();  // unreadable: no room
  }
  if (bind_uid) {
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(uid));
  }
  std::uint64_t n = 0;
  if (sqlite3_step(st) == SQLITE_ROW) {
    n = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
  }
  sqlite3_finalize(st);
  return n;
}

// Room in `table` (client_records or client_delegations) for `pubkey` put by
// local user `uid`: a replace by the same user always fits; a new pubkey needs
// room in max_total and in the user's max_per_user; a pubkey another user put
// moves to this one, so it needs room in this user's share only.
bool has_room(sqlite3* db, const char* table, std::span<const std::uint8_t> pubkey,
              std::uint32_t uid, std::uint64_t max_total, std::uint64_t max_per_user) {
  const std::string t(table);
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, ("SELECT uid FROM " + t + " WHERE pubkey=?1").c_str(), -1, &st,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, pubkey);
  bool exists = false;
  bool same_user = false;
  if (sqlite3_step(st) == SQLITE_ROW) {
    exists = true;
    same_user = sqlite3_column_type(st, 0) != SQLITE_NULL &&
                sqlite3_column_int64(st, 0) == static_cast<sqlite3_int64>(uid);
  }
  sqlite3_finalize(st);
  if (same_user) {
    return true;
  }
  if (!exists && count_rows(db, "SELECT COUNT(*) FROM " + t, uid, false) >= max_total) {
    return false;
  }
  return count_rows(db, "SELECT COUNT(*) FROM " + t + " WHERE uid=?1", uid, true) <
         max_per_user;
}

}  // namespace

std::optional<MailboxStore> MailboxStore::open(const std::string& path) {
  sqlite3* db = nullptr;
  if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  if (sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK ||
      !add_uid_column(db, "client_records") || !add_uid_column(db, "client_delegations")) {
    sqlite3_close(db);
    return std::nullopt;
  }
  return MailboxStore(db);
}

MailboxStore::MailboxStore(MailboxStore&& o) noexcept
    : db_(o.db_), limits_(o.limits_), total_bytes_(o.total_bytes_),
      total_bytes_at_(o.total_bytes_at_) {
  o.db_ = nullptr;
}

MailboxStore& MailboxStore::operator=(MailboxStore&& o) noexcept {
  if (this != &o) {
    if (db_ != nullptr) {
      sqlite3_close(db_);
    }
    db_ = o.db_;
    limits_ = o.limits_;
    total_bytes_ = o.total_bytes_;
    total_bytes_at_ = o.total_bytes_at_;
    o.db_ = nullptr;
  }
  return *this;
}

MailboxStore::~MailboxStore() {
  if (db_ != nullptr) {
    sqlite3_close(db_);
  }
}

std::uint64_t MailboxStore::total_bytes() {
  const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
  if (!total_bytes_ || now < total_bytes_at_ || now - total_bytes_at_ >= 60) {
    sqlite3_stmt* st = nullptr;
    std::uint64_t sum = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COALESCE(SUM(LENGTH(sealed)), 0) FROM mailbox", -1, &st,
                           nullptr) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
      sum = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);
    total_bytes_ = sum;
    total_bytes_at_ = now;
    return sum;
  }
  return total_bytes_.value_or(0);
}

std::optional<MailId> MailboxStore::enqueue(std::span<const std::uint8_t> recipient,
                                            std::span<const std::uint8_t> sealed) {
  // What the recipient already has queued, against its quota.
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT COUNT(*), COALESCE(SUM(LENGTH(sealed)), 0) "
                         "FROM mailbox WHERE recipient=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_blob(st, 1, recipient);
  std::uint64_t queued = 0;
  std::uint64_t bytes = 0;
  if (sqlite3_step(st) == SQLITE_ROW) {
    queued = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
    bytes = static_cast<std::uint64_t>(sqlite3_column_int64(st, 1));
  }
  sqlite3_finalize(st);
  if (queued >= limits_.max_messages || sealed.size() > limits_.max_bytes ||
      bytes > limits_.max_bytes - sealed.size()) {
    return std::nullopt;
  }
  // The open half (max_total_bytes less the reserve) takes anyone's mail; past
  // it a recipient still gets its guaranteed share (MailboxLimits).
  const std::uint64_t open = limits_.max_total_bytes - limits_.max_total_bytes / 2;
  const std::uint64_t total = total_bytes();
  if (total + sealed.size() > limits_.max_total_bytes) {
    return std::nullopt;  // the whole bound, whatever the shares
  }
  if (total + sealed.size() > open) {
    // Past the open half: a registered recipient's share of the reserve. One
    // not registered (a queue kept only while attached) has none.
    const bool registered =
        count_where(db_, "SELECT COUNT(*) FROM client_records WHERE pubkey=?1", recipient, 0) +
            count_where(db_, "SELECT COUNT(*) FROM client_delegations WHERE pubkey=?1",
                        recipient, 0) >
        0;
    // Unreadable: as many as may be kept (the smallest share).
    const std::uint64_t most = limits_.max_clients;
    const std::uint64_t kept =
        count_where(db_, "SELECT COUNT(*) FROM client_records", {}, most) +
        count_where(db_, "SELECT COUNT(*) FROM client_delegations", {}, most);
    if (!registered || bytes + sealed.size() > limits_.guaranteed_bytes(kept)) {
      return std::nullopt;  // the open part is full and so is this recipient's share
    }
  }

  MailId id{};
  tier::crypto::random_bytes(id);
  if (sqlite3_prepare_v2(
          db_,
          "INSERT INTO mailbox(recipient, msg_id, sealed, ts) "
          "VALUES(?1,?2,?3,?4)",
          -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_blob(st, 1, recipient);
  bind_blob(st, 2, id);
  bind_blob(st, 3, sealed);
  sqlite3_bind_int64(st, 4, static_cast<sqlite3_int64>(std::time(nullptr)));
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  if (!ok) {
    return std::nullopt;
  }
  if (total_bytes_) {
    *total_bytes_ += sealed.size();
  }
  return id;
}

std::size_t MailboxStore::purge_expired(std::int64_t now) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "DELETE FROM mailbox WHERE ts <= ?1", -1, &st,
                         nullptr) != SQLITE_OK) {
    return 0;
  }
  // ttl_seconds comes from the config parser, which keeps it within int64.
  sqlite3_bind_int64(st, 1,
                     static_cast<sqlite3_int64>(now) -
                         static_cast<sqlite3_int64>(limits_.ttl_seconds));
  sqlite3_step(st);
  sqlite3_finalize(st);
  const auto n = static_cast<std::size_t>(sqlite3_changes(db_));
  if (n > 0) {
    total_bytes_.reset();  // counted again on the next enqueue
  }
  return n;
}

std::vector<std::array<std::uint8_t, 32>> MailboxStore::idle_clients(std::int64_t now) const {
  std::vector<std::array<std::uint8_t, 32>> out;
  sqlite3_stmt* st = nullptr;
  // Idle: no record or delegation of the client was put after the cutoff, and
  // nothing is queued for it (a queued message is kept for its own TTL).
  if (sqlite3_prepare_v2(db_,
                         "SELECT pubkey FROM ("
                         "SELECT pubkey, ts FROM client_records UNION ALL "
                         "SELECT pubkey, ts FROM client_delegations) "
                         "GROUP BY pubkey HAVING MAX(ts) <= ?1 "
                         "AND pubkey NOT IN (SELECT recipient FROM mailbox)",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  // ttl_seconds comes from the config parser, which keeps it within int64.
  sqlite3_bind_int64(st, 1,
                     static_cast<sqlite3_int64>(now) -
                         static_cast<sqlite3_int64>(limits_.ttl_seconds));
  while (sqlite3_step(st) == SQLITE_ROW) {
    const void* blob = sqlite3_column_blob(st, 0);
    if (blob == nullptr || sqlite3_column_bytes(st, 0) != 32) {
      continue;
    }
    const auto* p = static_cast<const std::uint8_t*>(blob);
    std::array<std::uint8_t, 32> pk{};
    std::copy(p, p + 32, pk.begin());
    out.push_back(pk);
  }
  sqlite3_finalize(st);
  return out;
}

void MailboxStore::forget_client(std::span<const std::uint8_t> pubkey) {
  for (const char* sql : {"DELETE FROM client_records WHERE pubkey=?1",
                          "DELETE FROM client_delegations WHERE pubkey=?1"}) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
      continue;
    }
    bind_blob(st, 1, pubkey);
    sqlite3_step(st);
    sqlite3_finalize(st);
  }
}

std::vector<MailItem> MailboxStore::pending(
    std::span<const std::uint8_t> recipient, int limit,
    std::int64_t after_seq) const {
  std::vector<MailItem> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT msg_id, sealed, ts, seq FROM mailbox "
                         "WHERE recipient=?1 AND seq>?3 ORDER BY seq LIMIT ?2",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_blob(st, 1, recipient);
  sqlite3_bind_int(st, 2, limit);
  sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(after_seq));
  while (sqlite3_step(st) == SQLITE_ROW) {
    MailItem it;
    const void* id_blob = sqlite3_column_blob(st, 0);
    const int id_len = sqlite3_column_bytes(st, 0);
    if (id_blob != nullptr && id_len == static_cast<int>(kMailIdLen)) {
      const auto* p = static_cast<const std::uint8_t*>(id_blob);
      std::copy(p, p + kMailIdLen, it.id.begin());
    }
    const void* s_blob = sqlite3_column_blob(st, 1);
    const int s_len = sqlite3_column_bytes(st, 1);
    if (s_blob != nullptr && s_len > 0) {
      const auto* p = static_cast<const std::uint8_t*>(s_blob);
      it.sealed.assign(p, p + s_len);
    }
    it.ts = sqlite3_column_int64(st, 2);
    it.seq = sqlite3_column_int64(st, 3);
    out.push_back(std::move(it));
  }
  sqlite3_finalize(st);
  return out;
}

bool MailboxStore::ack(std::span<const std::uint8_t> recipient,
                       const MailId& id) {
  // Its size first, so the node's total (total_bytes) frees it now, not at
  // the next recount.
  sqlite3_stmt* st = nullptr;
  std::uint64_t size = 0;
  if (sqlite3_prepare_v2(db_,
                         "SELECT COALESCE(SUM(LENGTH(sealed)), 0) FROM mailbox "
                         "WHERE recipient=?1 AND msg_id=?2",
                         -1, &st, nullptr) == SQLITE_OK) {
    bind_blob(st, 1, recipient);
    bind_blob(st, 2, id);
    if (sqlite3_step(st) == SQLITE_ROW) {
      size = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);
  }
  if (sqlite3_prepare_v2(
          db_, "DELETE FROM mailbox WHERE recipient=?1 AND msg_id=?2", -1, &st,
          nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, recipient);
  bind_blob(st, 2, id);
  sqlite3_step(st);
  sqlite3_finalize(st);
  const bool removed = sqlite3_changes(db_) > 0;
  if (removed && total_bytes_) {
    *total_bytes_ -= std::min(*total_bytes_, size);
  }
  return removed;
}

std::size_t MailboxStore::count(std::span<const std::uint8_t> recipient) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM mailbox WHERE recipient=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return 0;
  }
  bind_blob(st, 1, recipient);
  std::size_t n = 0;
  if (sqlite3_step(st) == SQLITE_ROW) {
    n = static_cast<std::size_t>(sqlite3_column_int64(st, 0));
  }
  sqlite3_finalize(st);
  return n;
}

bool MailboxStore::has_record_room(std::span<const std::uint8_t> pubkey,
                                   std::uint32_t uid) const {
  return has_room(db_, "client_records", pubkey, uid, limits_.max_clients,
                  limits_.max_clients_per_user());
}

bool MailboxStore::put_record(std::span<const std::uint8_t> pubkey,
                              std::span<const std::uint8_t> record, std::uint32_t uid) {
  if (!has_record_room(pubkey, uid)) {
    return false;
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT INTO client_records(pubkey, record, ts, uid) "
                         "VALUES(?1,?2,?3,?4) ON CONFLICT(pubkey) DO UPDATE SET "
                         "record=excluded.record, ts=excluded.ts, uid=excluded.uid",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, pubkey);
  bind_blob(st, 2, record);
  sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(std::time(nullptr)));
  sqlite3_bind_int64(st, 4, static_cast<sqlite3_int64>(uid));
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

std::optional<std::vector<std::uint8_t>> MailboxStore::get_record(
    std::span<const std::uint8_t> pubkey) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT record FROM client_records WHERE pubkey=?1",
                         -1, &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_blob(st, 1, pubkey);
  std::optional<std::vector<std::uint8_t>> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    const void* blob = sqlite3_column_blob(st, 0);
    const int len = sqlite3_column_bytes(st, 0);
    std::vector<std::uint8_t> rec;
    if (blob != nullptr && len > 0) {
      const auto* p = static_cast<const std::uint8_t*>(blob);
      rec.assign(p, p + len);
    }
    out = std::move(rec);
  }
  sqlite3_finalize(st);
  return out;
}

std::size_t MailboxStore::drop(std::span<const std::uint8_t> recipient) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "DELETE FROM mailbox WHERE recipient = ?1", -1, &st,
                         nullptr) != SQLITE_OK) {
    return 0;
  }
  bind_blob(st, 1, recipient);
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  const std::size_t n = ok ? static_cast<std::size_t>(sqlite3_changes(db_)) : 0;
  if (n > 0) {
    total_bytes_.reset();
  }
  return n;
}

std::size_t MailboxStore::drop_unregistered() {
  if (sqlite3_exec(db_,
                   "DELETE FROM mailbox WHERE recipient NOT IN "
                   "(SELECT pubkey FROM client_records) AND recipient NOT IN "
                   "(SELECT pubkey FROM client_delegations)",
                   nullptr, nullptr, nullptr) != SQLITE_OK) {
    return 0;
  }
  const auto n = static_cast<std::size_t>(sqlite3_changes(db_));
  if (n > 0) {
    total_bytes_.reset();
  }
  return n;
}

std::vector<std::array<std::uint8_t, 32>> MailboxStore::record_pubkeys() const {
  std::vector<std::array<std::uint8_t, 32>> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "SELECT pubkey FROM client_records", -1, &st,
                         nullptr) != SQLITE_OK) {
    return out;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const void* blob = sqlite3_column_blob(st, 0);
    if (blob == nullptr || sqlite3_column_bytes(st, 0) != 32) {
      continue;
    }
    const auto* p = static_cast<const std::uint8_t*>(blob);
    std::array<std::uint8_t, 32> pk{};
    std::copy(p, p + 32, pk.begin());
    out.push_back(pk);
  }
  sqlite3_finalize(st);
  return out;
}

bool MailboxStore::has_delegation_room(std::span<const std::uint8_t> pubkey,
                                       std::uint32_t uid) const {
  return has_room(db_, "client_delegations", pubkey, uid, limits_.max_clients,
                  limits_.max_clients_per_user());
}

bool MailboxStore::put_delegation(std::span<const std::uint8_t> pubkey,
                                  std::span<const std::uint8_t> credential, std::uint32_t uid) {
  if (!has_delegation_room(pubkey, uid)) {
    return false;
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT INTO client_delegations(pubkey, credential, ts, uid) "
                         "VALUES(?1,?2,?3,?4) ON CONFLICT(pubkey) DO UPDATE SET "
                         "credential=excluded.credential, ts=excluded.ts, uid=excluded.uid",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, pubkey);
  bind_blob(st, 2, credential);
  sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(std::time(nullptr)));
  sqlite3_bind_int64(st, 4, static_cast<sqlite3_int64>(uid));
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

std::vector<MailboxStore::Delegation> MailboxStore::delegations() const {
  std::vector<Delegation> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT pubkey, credential FROM client_delegations",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const void* pk_blob = sqlite3_column_blob(st, 0);
    if (pk_blob == nullptr || sqlite3_column_bytes(st, 0) != 32) {
      continue;
    }
    Delegation d;
    const auto* p = static_cast<const std::uint8_t*>(pk_blob);
    std::copy(p, p + 32, d.pubkey.begin());
    const void* cred = sqlite3_column_blob(st, 1);
    const int len = sqlite3_column_bytes(st, 1);
    if (cred != nullptr && len > 0) {
      const auto* c = static_cast<const std::uint8_t*>(cred);
      d.credential.assign(c, c + len);
    }
    out.push_back(std::move(d));
  }
  sqlite3_finalize(st);
  return out;
}

}  // namespace tier::node
