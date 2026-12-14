#include "tier/consensus/shard_log.hpp"

#include <algorithm>
#include <array>
#include <string>
#include <utility>

#include "sqlite3.h"
#include "tier/consensus/pbft_messages.hpp"  // kMaxRequestBytes

namespace tier::consensus {
namespace {

// SQLITE_TRANSIENT expands to a C-style cast, which the project's warning set
// rejects. Capture it once (mirrors apps/cli/src/wallet_store.cpp).
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
// NOLINTNEXTLINE(performance-no-int-to-ptr)
const sqlite3_destructor_type kTransient = SQLITE_TRANSIENT;
#pragma GCC diagnostic pop

// WAL + synchronous=FULL is the durability contract (design section 4): each
// append is on stable storage before it is acknowledged. busy_timeout guards the
// brief WAL checkpoint window. The identity/log/snapshot schema is idempotent.
constexpr const char* kSchema =
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=FULL;"
    "CREATE TABLE IF NOT EXISTS meta("
    "  key   TEXT PRIMARY KEY,"
    "  value TEXT NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS log("
    "  seq           INTEGER PRIMARY KEY,"
    "  request       BLOB NOT NULL,"
    "  result_digest BLOB NOT NULL,"
    "  certificate   BLOB NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS snapshot("
    "  id    INTEGER PRIMARY KEY CHECK(id = 0),"
    "  seq   INTEGER NOT NULL,"
    "  state BLOB NOT NULL"
    ");";

std::string to_hex(ByteSpan bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const Byte b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0F]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

void bind_text(sqlite3_stmt* st, int idx, const std::string& s) {
  sqlite3_bind_text(st, idx, s.data(), static_cast<int>(s.size()), kTransient);
}

void bind_blob(sqlite3_stmt* st, int idx, ByteSpan bytes) {
  sqlite3_bind_blob(st, idx, bytes.data(), static_cast<int>(bytes.size()),
                    kTransient);
}

std::vector<Byte> column_blob(sqlite3_stmt* st, int col) {
  const void* blob = sqlite3_column_blob(st, col);
  const int len = sqlite3_column_bytes(st, col);
  if (blob == nullptr || len <= 0) {
    return {};
  }
  const auto* p = static_cast<const Byte*>(blob);
  return std::vector<Byte>(p, p + len);
}

std::optional<std::string> get_meta(sqlite3* db, const std::string& key) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key=?1", -1, &st,
                         nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_text(st, 1, key);
  std::optional<std::string> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    const auto* s = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
    out = s != nullptr ? std::string(s) : std::string();
  }
  sqlite3_finalize(st);
  return out;
}

bool set_meta(sqlite3* db, const std::string& key, const std::string& value) {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, "INSERT INTO meta(key, value) VALUES(?1, ?2)", -1,
                         &st, nullptr) != SQLITE_OK) {
    return false;
  }
  bind_text(st, 1, key);
  bind_text(st, 2, value);
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

// Bind the shard identity on first open, or require that it matches on a later
// open. Any mismatch (a log opened for a different shard) is refused.
bool bind_or_check_identity(sqlite3* db, const Digest256& network_id,
                            const Digest256& committee_hash,
                            std::uint16_t module_type, std::string* error) {
  const auto fail = [&](const char* m) {
    if (error != nullptr) {
      *error = m;
    }
    return false;
  };
  const std::string want_net = to_hex(ByteSpan(network_id.data(), network_id.size()));
  const std::string want_cmt =
      to_hex(ByteSpan(committee_hash.data(), committee_hash.size()));
  const std::string want_mod = std::to_string(module_type);

  const auto net = get_meta(db, "network_id");
  if (net.has_value()) {
    if (*net != want_net || get_meta(db, "committee_hash") != want_cmt ||
        get_meta(db, "module_type") != want_mod) {
      return fail("shard log identity mismatch (log is for a different shard)");
    }
    return true;
  }
  // Fresh database: record the identity.
  if (!set_meta(db, "network_id", want_net) ||
      !set_meta(db, "committee_hash", want_cmt) ||
      !set_meta(db, "module_type", want_mod)) {
    return fail("cannot record shard log identity");
  }
  return true;
}

}  // namespace

std::optional<ShardLog> ShardLog::open(const std::string& path,
                                       const Digest256& network_id,
                                       const Digest256& committee_hash,
                                       std::uint16_t module_type,
                                       std::string* error) {
  const auto fail = [&](const char* m) -> std::optional<ShardLog> {
    if (error != nullptr) {
      *error = m;
    }
    return std::nullopt;
  };

  sqlite3* db = nullptr;
  // An empty path -> a private, process-local in-memory database (tests).
  const char* const name = path.empty() ? ":memory:" : path.c_str();
  if (sqlite3_open(name, &db) != SQLITE_OK) {
    if (db != nullptr) {
      sqlite3_close(db);
    }
    return fail("cannot open shard log database");
  }
  sqlite3_busy_timeout(db, 5000);
  if (sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) {
    sqlite3_close(db);
    return fail("cannot initialize shard log schema");
  }
  if (!bind_or_check_identity(db, network_id, committee_hash, module_type,
                              error)) {
    sqlite3_close(db);
    return std::nullopt;  // error already set by bind_or_check_identity
  }
  return ShardLog(db);
}

ShardLog::ShardLog(ShardLog&& o) noexcept : db_(o.db_) { o.db_ = nullptr; }

ShardLog& ShardLog::operator=(ShardLog&& o) noexcept {
  if (this != &o) {
    if (db_ != nullptr) {
      sqlite3_close(db_);
    }
    db_ = o.db_;
    o.db_ = nullptr;
  }
  return *this;
}

ShardLog::~ShardLog() {
  if (db_ != nullptr) {
    sqlite3_close(db_);
  }
}

std::uint64_t ShardLog::last_seq() const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "SELECT MAX(seq) FROM log", -1, &st, nullptr) !=
      SQLITE_OK) {
    return 0;
  }
  std::uint64_t out = 0;
  if (sqlite3_step(st) == SQLITE_ROW &&
      sqlite3_column_type(st, 0) != SQLITE_NULL) {
    out = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
  }
  sqlite3_finalize(st);
  return out;
}

bool ShardLog::append(const Entry& entry) {
  // Strictly sequential and gapless: the log is a total order with no holes.
  if (entry.seq != last_seq() + 1) {
    return false;
  }
  if (entry.request.size() > kMaxRequestBytes) {
    return false;
  }
  const std::vector<Byte> cert = tier::codec::encode_certificate(entry.certificate);

  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT INTO log(seq, request, result_digest, "
                         "certificate) VALUES(?1, ?2, ?3, ?4)",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(entry.seq));
  bind_blob(st, 2, ByteSpan(entry.request.data(), entry.request.size()));
  bind_blob(st, 3, ByteSpan(entry.result_digest.data(), entry.result_digest.size()));
  bind_blob(st, 4, ByteSpan(cert.data(), cert.size()));
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

bool ShardLog::write_snapshot(std::uint64_t seq, ByteSpan state) {
  if (seq > last_seq()) {
    return false;  // a snapshot can only reflect state the log already holds
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "INSERT INTO snapshot(id, seq, state) VALUES(0, ?1, ?2) "
                         "ON CONFLICT(id) DO UPDATE SET seq=excluded.seq, "
                         "state=excluded.state",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(seq));
  bind_blob(st, 2, state);
  const bool ok = sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

std::optional<ShardLog::Snapshot> ShardLog::snapshot() const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "SELECT seq, state FROM snapshot WHERE id=0", -1,
                         &st, nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  std::optional<Snapshot> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    Snapshot s;
    s.seq = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
    s.state = column_blob(st, 1);
    out = std::move(s);
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<ShardLog::Entry> ShardLog::entries_after(std::uint64_t after,
                                                     std::size_t max) const {
  std::vector<Entry> out;
  if (max == 0) {
    return out;
  }
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_,
                         "SELECT seq, request, result_digest, certificate FROM "
                         "log WHERE seq > ?1 ORDER BY seq LIMIT ?2",
                         -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(after));
  sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(max));
  std::uint64_t want = after + 1;  // contiguity: never hand back a seq gap
  while (sqlite3_step(st) == SQLITE_ROW) {
    const auto seq = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
    if (seq != want) {
      break;  // a gap (corruption) ends the contiguous run
    }
    Entry e;
    e.seq = seq;
    e.request = column_blob(st, 1);
    const std::vector<Byte> digest = column_blob(st, 2);
    if (digest.size() != e.result_digest.size()) {
      break;
    }
    std::copy(digest.begin(), digest.end(), e.result_digest.begin());
    const std::vector<Byte> cert = column_blob(st, 3);
    auto decoded =
        tier::codec::decode_certificate(ByteSpan(cert.data(), cert.size()));
    if (!decoded) {
      break;
    }
    e.certificate = std::move(*decoded);
    out.push_back(std::move(e));
    ++want;
  }
  sqlite3_finalize(st);
  return out;
}

}  // namespace tier::consensus
