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
// brief WAL checkpoint window. The identity/log/state schema is idempotent.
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
    "CREATE TABLE IF NOT EXISTS kv("
    "  key   BLOB PRIMARY KEY,"
    "  value BLOB NOT NULL"
    ") WITHOUT ROWID;";

constexpr const char* kFormat = "2";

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

// Lower-case hex as to_hex writes it; empty for anything else.
std::vector<Byte> from_hex(const std::string& h) {
  std::vector<Byte> out;
  if (h.size() % 2 != 0) {
    return out;
  }
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    return -1;
  };
  out.reserve(h.size() / 2);
  for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
    const int hi = nib(h[i]);
    const int lo = nib(h[i + 1]);
    if (hi < 0 || lo < 0) {
      return {};
    }
    out.push_back(static_cast<Byte>((hi << 4) | lo));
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
  if (sqlite3_prepare_v2(db,
                         "INSERT INTO meta(key, value) VALUES(?1, ?2) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         -1, &st, nullptr) != SQLITE_OK) {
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
    if (get_meta(db, "format") != std::string(kFormat)) {
      return fail(ShardLog::kOldFormat);
    }
    if (*net != want_net || get_meta(db, "committee_hash") != want_cmt ||
        get_meta(db, "module_type") != want_mod) {
      return fail(ShardLog::kOtherShard);
    }
    return true;
  }
  // Fresh database: record the identity.
  if (!set_meta(db, "network_id", want_net) ||
      !set_meta(db, "committee_hash", want_cmt) ||
      !set_meta(db, "module_type", want_mod) ||
      !set_meta(db, "format", kFormat)) {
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
  // The first seq committed by a release that keeps commit proofs: set once,
  // when such a release first opens the log. Entries before it were written
  // without proofs (see legacy_head).
  if (!get_meta(db, "proof_since")) {
    std::uint64_t last = 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT MAX(seq) FROM log", -1, &st, nullptr) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) != SQLITE_NULL) {
      last = static_cast<std::uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);
    if (!set_meta(db, "proof_since", std::to_string(last + 1))) {
      sqlite3_close(db);
      return fail("cannot write the shard log's proof marker");
    }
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

namespace {

bool exec(sqlite3* db, const char* sql) {
  return sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

bool insert_entry(sqlite3* db, const ShardLog::Entry& entry) {
  const std::vector<Byte> cert = tier::codec::encode_certificate(entry.certificate);
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db,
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

bool apply_writes(sqlite3* db, const tier::state::WriteSet& writes) {
  sqlite3_stmt* put = nullptr;
  sqlite3_stmt* del = nullptr;
  if (sqlite3_prepare_v2(db,
                         "INSERT INTO kv(key, value) VALUES(?1, ?2) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         -1, &put, nullptr) != SQLITE_OK ||
      sqlite3_prepare_v2(db, "DELETE FROM kv WHERE key=?1", -1, &del, nullptr) !=
          SQLITE_OK) {
    sqlite3_finalize(put);
    sqlite3_finalize(del);
    return false;
  }
  bool ok = true;
  for (const auto& [k, v] : writes) {
    sqlite3_stmt* st = v ? put : del;
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    bind_blob(st, 1, ByteSpan(k.data(), k.size()));
    if (v) {
      bind_blob(st, 2, ByteSpan(v->data(), v->size()));
    }
    if (sqlite3_step(st) != SQLITE_DONE) {
      ok = false;
      break;
    }
  }
  sqlite3_finalize(put);
  sqlite3_finalize(del);
  return ok;
}

// Run `body` inside one write transaction; roll back if it fails.
template <class F>
bool in_transaction(sqlite3* db, F&& body) {
  if (!exec(db, "BEGIN IMMEDIATE")) {
    return false;
  }
  if (!body()) {
    (void)exec(db, "ROLLBACK");
    return false;
  }
  if (!exec(db, "COMMIT")) {
    (void)exec(db, "ROLLBACK");
    return false;
  }
  return true;
}

}  // namespace

std::optional<tier::state::Bytes> ShardLog::get(ByteSpan key) const {
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "SELECT value FROM kv WHERE key=?1", -1, &st,
                         nullptr) != SQLITE_OK) {
    return std::nullopt;
  }
  bind_blob(st, 1, key);
  std::optional<tier::state::Bytes> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    out = column_blob(st, 0);
  }
  sqlite3_finalize(st);
  return out;
}

std::vector<tier::state::KeyValue> ShardLog::scan(ByteSpan prefix, ByteSpan from,
                                                  std::size_t limit) const {
  std::vector<tier::state::KeyValue> out;
  if (limit == 0) {
    return out;
  }
  tier::state::Bytes start(prefix.begin(), prefix.end());
  const tier::state::Bytes f(from.begin(), from.end());
  start = std::max(start, f);
  const auto end = tier::state::prefix_end(prefix);
  sqlite3_stmt* st = nullptr;
  const char* sql = end ? "SELECT key, value FROM kv WHERE key >= ?1 AND key < ?2 "
                          "ORDER BY key LIMIT ?3"
                        : "SELECT key, value FROM kv WHERE key >= ?1 "
                          "ORDER BY key LIMIT ?3";
  if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
    return out;
  }
  bind_blob(st, 1, ByteSpan(start.data(), start.size()));
  if (end) {
    bind_blob(st, 2, ByteSpan(end->data(), end->size()));
  }
  sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(limit));
  while (sqlite3_step(st) == SQLITE_ROW) {
    out.push_back(tier::state::KeyValue{column_blob(st, 0), column_blob(st, 1)});
  }
  sqlite3_finalize(st);
  return out;
}

std::optional<Digest256> ShardLog::head() const {
  const auto h = get_meta(db_, "head");
  if (!h || h->size() != 64) {
    return std::nullopt;
  }
  Digest256 out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    const auto nib = [](char c) -> int {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      return -1;
    };
    const int hi = nib((*h)[2 * i]);
    const int lo = nib((*h)[(2 * i) + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out[i] = static_cast<Byte>((hi << 4) | lo);
  }
  return out;
}

bool ShardLog::init_state(const tier::state::WriteSet& writes,
                          const Digest256& head) {
  if (last_seq() != 0 || this->head().has_value()) {
    return false;
  }
  return in_transaction(db_, [&] {
    return apply_writes(db_, writes) &&
           set_meta(db_, "head", to_hex(ByteSpan(head.data(), head.size())));
  });
}

bool ShardLog::commit(const Entry& entry, const tier::state::WriteSet& writes,
                      const Digest256& head, ByteSpan commit_proof) {
  // Strictly sequential and gapless: the log is a total order with no holes.
  if (entry.seq != last_seq() + 1 || entry.request.size() > kMaxRequestBytes) {
    return false;
  }
  return in_transaction(db_, [&] {
    return insert_entry(db_, entry) && apply_writes(db_, writes) &&
           set_meta(db_, "head", to_hex(ByteSpan(head.data(), head.size()))) &&
           set_meta(db_, "commit_proof", to_hex(commit_proof));
  });
}

std::uint64_t ShardLog::legacy_head() const {
  const auto v = get_meta(db_, "proof_since");
  if (!v || v->empty() || v->size() > 20 ||
      v->find_first_not_of("0123456789") != std::string::npos) {
    return 0;
  }
  const std::uint64_t since = std::stoull(*v);
  return since > 0 ? since - 1 : 0;
}

bool ShardLog::raise_legacy_head(std::uint64_t seq) {
  if (seq <= legacy_head()) {
    return true;
  }
  return set_meta(db_, "proof_since", std::to_string(seq + 1));
}

bool ShardLog::set_votes(ByteSpan votes) {
  return set_meta(db_, "votes", to_hex(votes));
}

std::optional<std::vector<Byte>> ShardLog::votes() const {
  const auto h = get_meta(db_, "votes");
  if (!h) {
    return std::nullopt;
  }
  return from_hex(*h);
}

bool ShardLog::set_commit_proof(ByteSpan commit_proof) {
  return set_meta(db_, "commit_proof", to_hex(commit_proof));
}

std::vector<Byte> ShardLog::commit_proof() const {
  const auto h = get_meta(db_, "commit_proof");
  return h ? from_hex(*h) : std::vector<Byte>{};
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
