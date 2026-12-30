#include "mailbox.hpp"

#include <algorithm>
#include <ctime>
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
    "  ts     INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS client_delegations("
    "  pubkey     BLOB PRIMARY KEY,"  // 32-byte client identity pubkey
    "  credential BLOB NOT NULL,"     // client-signed device credential for us
    "  ts         INTEGER NOT NULL"
    ");";

void bind_blob(sqlite3_stmt* st, int idx, std::span<const std::uint8_t> b) {
  sqlite3_bind_blob(st, idx, b.data(), static_cast<int>(b.size()), kTransient);
}

// One more row for `pubkey` in `table` (client_records or client_delegations)
// fits: it is already there (a replace), or fewer than `max` rows are.
bool has_room(sqlite3* db, const char* exists_sql, const char* count_sql,
              std::span<const std::uint8_t> pubkey, std::uint64_t max) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, exists_sql, -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, pubkey);
  const bool exists = sqlite3_step(st) == SQLITE_ROW;
  sqlite3_finalize(st);
  if (exists) {
    return true;
  }
  if (sqlite3_prepare_v2(db, count_sql, -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  std::uint64_t n = 0;
  if (sqlite3_step(st) == SQLITE_ROW) {
    n = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
  }
  sqlite3_finalize(st);
  return n < max;
}

}  // namespace

std::optional<MailboxStore> MailboxStore::open(const std::string& path) {
  sqlite3* db = nullptr;
  if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  if (sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  return MailboxStore(db);
}

MailboxStore::MailboxStore(MailboxStore&& o) noexcept
    : db_(o.db_), limits_(o.limits_) {
  o.db_ = nullptr;
}

MailboxStore& MailboxStore::operator=(MailboxStore&& o) noexcept {
  if (this != &o) {
    if (db_ != nullptr) {
      sqlite3_close(db_);
    }
    db_ = o.db_;
    limits_ = o.limits_;
    o.db_ = nullptr;
  }
  return *this;
}

MailboxStore::~MailboxStore() {
  if (db_ != nullptr) {
    sqlite3_close(db_);
  }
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
  return static_cast<std::size_t>(sqlite3_changes(db_));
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
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(
          db_, "DELETE FROM mailbox WHERE recipient=?1 AND msg_id=?2", -1, &st,
          nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, recipient);
  bind_blob(st, 2, id);
  sqlite3_step(st);
  sqlite3_finalize(st);
  return sqlite3_changes(db_) > 0;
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

bool MailboxStore::has_record_room(std::span<const std::uint8_t> pubkey) const {
  return has_room(db_, "SELECT 1 FROM client_records WHERE pubkey=?1",
                  "SELECT COUNT(*) FROM client_records", pubkey,
                  limits_.max_clients);
}

bool MailboxStore::put_record(std::span<const std::uint8_t> pubkey,
                              std::span<const std::uint8_t> record) {
  if (!has_record_room(pubkey)) {
    return false;
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT INTO client_records(pubkey, record, ts) "
                         "VALUES(?1,?2,?3) ON CONFLICT(pubkey) DO UPDATE SET "
                         "record=excluded.record, ts=excluded.ts",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, pubkey);
  bind_blob(st, 2, record);
  sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(std::time(nullptr)));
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
  return ok ? static_cast<std::size_t>(sqlite3_changes(db_)) : 0;
}

std::size_t MailboxStore::drop_unregistered() {
  if (sqlite3_exec(db_,
                   "DELETE FROM mailbox WHERE recipient NOT IN "
                   "(SELECT pubkey FROM client_records) AND recipient NOT IN "
                   "(SELECT pubkey FROM client_delegations)",
                   nullptr, nullptr, nullptr) != SQLITE_OK) {
    return 0;
  }
  return static_cast<std::size_t>(sqlite3_changes(db_));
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

bool MailboxStore::has_delegation_room(std::span<const std::uint8_t> pubkey) const {
  return has_room(db_, "SELECT 1 FROM client_delegations WHERE pubkey=?1",
                  "SELECT COUNT(*) FROM client_delegations", pubkey,
                  limits_.max_clients);
}

bool MailboxStore::put_delegation(std::span<const std::uint8_t> pubkey,
                                  std::span<const std::uint8_t> credential) {
  if (!has_delegation_room(pubkey)) {
    return false;
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT INTO client_delegations(pubkey, credential, ts) "
                         "VALUES(?1,?2,?3) ON CONFLICT(pubkey) DO UPDATE SET "
                         "credential=excluded.credential, ts=excluded.ts",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_blob(st, 1, pubkey);
  bind_blob(st, 2, credential);
  sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(std::time(nullptr)));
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
