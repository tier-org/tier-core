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
    "  ON mailbox(recipient, seq);";

void bind_blob(sqlite3_stmt* st, int idx, std::span<const std::uint8_t> b) {
  sqlite3_bind_blob(st, idx, b.data(), static_cast<int>(b.size()), kTransient);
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

MailboxStore::MailboxStore(MailboxStore&& o) noexcept : db_(o.db_) {
  o.db_ = nullptr;
}

MailboxStore& MailboxStore::operator=(MailboxStore&& o) noexcept {
  if (this != &o) {
    if (db_ != nullptr) {
      sqlite3_close(db_);
    }
    db_ = o.db_;
    o.db_ = nullptr;
  }
  return *this;
}

MailboxStore::~MailboxStore() {
  if (db_ != nullptr) {
    sqlite3_close(db_);
  }
}

MailId MailboxStore::enqueue(std::span<const std::uint8_t> recipient,
                             std::span<const std::uint8_t> sealed) {
  MailId id{};
  tier::crypto::random_bytes(id);
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(
          db_,
          "INSERT INTO mailbox(recipient, msg_id, sealed, ts) "
          "VALUES(?1,?2,?3,?4)",
          -1, &st, nullptr) != SQLITE_OK) {
    return id;
  }
  bind_blob(st, 1, recipient);
  bind_blob(st, 2, id);
  bind_blob(st, 3, sealed);
  sqlite3_bind_int64(st, 4, static_cast<sqlite3_int64>(std::time(nullptr)));
  sqlite3_step(st);
  sqlite3_finalize(st);
  return id;
}

std::vector<MailItem> MailboxStore::pending(
    std::span<const std::uint8_t> recipient, int limit) const {
  std::vector<MailItem> out;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT msg_id, sealed, ts FROM mailbox "
                         "WHERE recipient=?1 ORDER BY seq LIMIT ?2",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_blob(st, 1, recipient);
  sqlite3_bind_int(st, 2, limit);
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

}  // namespace tier::node
