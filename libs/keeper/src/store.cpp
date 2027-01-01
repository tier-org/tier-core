#include "tier/keeper/store.hpp"

#include <algorithm>
#include <utility>

#include "sqlite3.h"
#include "tier/crypto/hash.hpp"

namespace tier::keeper {
namespace {

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
// NOLINTNEXTLINE(performance-no-int-to-ptr)
const sqlite3_destructor_type kTransient = SQLITE_TRANSIENT;
#pragma GCC diagnostic pop

constexpr const char* kSchema =
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=NORMAL;"
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);"
    "INSERT OR IGNORE INTO meta(k, v) VALUES('seq', 0);"
    "CREATE TABLE IF NOT EXISTS records("
    "  id        BLOB PRIMARY KEY,"
    "  seq       INTEGER NOT NULL UNIQUE,"
    "  type      INTEGER NOT NULL,"
    "  recipient BLOB NOT NULL,"
    "  expires   INTEGER NOT NULL,"
    "  payer     BLOB NOT NULL,"
    "  data      BLOB NOT NULL,"
    "  charged   INTEGER NOT NULL DEFAULT 1,"
    "  quota     BLOB NOT NULL DEFAULT x''"
    ");"
    "CREATE INDEX IF NOT EXISTS records_by_recipient ON records(recipient, seq);"
    "CREATE INDEX IF NOT EXISTS records_by_expiry ON records(expires) WHERE expires <> 0;"
    "CREATE TABLE IF NOT EXISTS coins(coin_id BLOB PRIMARY KEY, id BLOB NOT NULL);"
    "CREATE INDEX IF NOT EXISTS coins_by_record ON coins(id);"
    "CREATE TABLE IF NOT EXISTS tombs("
    "  id        BLOB PRIMARY KEY,"
    "  seq       INTEGER NOT NULL UNIQUE,"
    "  recipient BLOB NOT NULL,"
    "  until     INTEGER NOT NULL,"
    "  proof     BLOB NOT NULL DEFAULT x''"
    ");"
    "CREATE TABLE IF NOT EXISTS proofs(hash BLOB PRIMARY KEY, blob BLOB NOT NULL);"
    "CREATE TABLE IF NOT EXISTS cursors(peer BLOB PRIMARY KEY, seq INTEGER NOT NULL);";

// Charged bytes per recipient, and in all (meta charged_bytes) with the number
// of recipients holding any (meta charged_recipients), kept by triggers on
// every insert and delete of a charged record: the global bound and the fair
// share (make_room) read them without scanning the records. Made after the
// columns a store from before them gets (Store::open).
constexpr const char* kChargedSchema =
    "CREATE TABLE IF NOT EXISTS charged(recipient BLOB PRIMARY KEY, bytes INTEGER NOT NULL);"
    "CREATE INDEX IF NOT EXISTS charged_by_bytes ON charged(bytes);"
    "CREATE TRIGGER IF NOT EXISTS charged_add AFTER INSERT ON records WHEN NEW.charged = 1 "
    "BEGIN"
    "  INSERT OR IGNORE INTO charged(recipient, bytes) VALUES(NEW.recipient, 0);"
    "  UPDATE charged SET bytes = bytes + LENGTH(NEW.data) WHERE recipient = NEW.recipient;"
    "  UPDATE meta SET v = v + LENGTH(NEW.data) WHERE k = 'charged_bytes';"
    "END;"
    "CREATE TRIGGER IF NOT EXISTS charged_sub AFTER DELETE ON records WHEN OLD.charged = 1 "
    "BEGIN"
    "  UPDATE charged SET bytes = bytes - LENGTH(OLD.data) WHERE recipient = OLD.recipient;"
    "  DELETE FROM charged WHERE recipient = OLD.recipient AND bytes <= 0;"
    "  UPDATE meta SET v = v - LENGTH(OLD.data) WHERE k = 'charged_bytes';"
    "END;"
    "CREATE TRIGGER IF NOT EXISTS charged_in AFTER INSERT ON charged "
    "BEGIN UPDATE meta SET v = v + 1 WHERE k = 'charged_recipients'; END;"
    "CREATE TRIGGER IF NOT EXISTS charged_out AFTER DELETE ON charged "
    "BEGIN UPDATE meta SET v = v - 1 WHERE k = 'charged_recipients'; END;"
    // Of those, message bytes per recipient: make_room pushes out messages
    // only (a multisig's proposals are signed by its members, never crowded
    // out by unsigned records).
    "CREATE TABLE IF NOT EXISTS charged_msgs(recipient BLOB PRIMARY KEY, bytes INTEGER NOT NULL);"
    "CREATE INDEX IF NOT EXISTS charged_msgs_by_bytes ON charged_msgs(bytes);"
    "CREATE TRIGGER IF NOT EXISTS charged_msgs_add AFTER INSERT ON records "
    "WHEN NEW.charged = 1 AND NEW.type = 1 "
    "BEGIN"
    "  INSERT OR IGNORE INTO charged_msgs(recipient, bytes) VALUES(NEW.recipient, 0);"
    "  UPDATE charged_msgs SET bytes = bytes + LENGTH(NEW.data) WHERE recipient = NEW.recipient;"
    "END;"
    "CREATE TRIGGER IF NOT EXISTS charged_msgs_sub AFTER DELETE ON records "
    "WHEN OLD.charged = 1 AND OLD.type = 1 "
    "BEGIN"
    "  UPDATE charged_msgs SET bytes = bytes - LENGTH(OLD.data) WHERE recipient = OLD.recipient;"
    "  DELETE FROM charged_msgs WHERE recipient = OLD.recipient AND bytes <= 0;"
    "END;";

// A prepared statement, finalized on scope exit.
class Stmt {
 public:
  Stmt(sqlite3* db, const char* sql) {
    if (sqlite3_prepare_v2(db, sql, -1, &st_, nullptr) != SQLITE_OK) {
      st_ = nullptr;
    }
  }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;
  Stmt(Stmt&&) = delete;
  Stmt& operator=(Stmt&&) = delete;
  ~Stmt() { sqlite3_finalize(st_); }
  [[nodiscard]] bool ok() const { return st_ != nullptr; }
  void blob(int i, ByteSpan b) {
    // An empty span may have no data pointer, which binds NULL: bind an empty
    // blob instead (the blob columns are NOT NULL).
    if (b.empty()) {
      sqlite3_bind_zeroblob(st_, i, 0);
      return;
    }
    sqlite3_bind_blob(st_, i, b.data(), static_cast<int>(b.size()), kTransient);
  }
  void text(int i, const char* t) { sqlite3_bind_text(st_, i, t, -1, kTransient); }
  void i64(int i, std::uint64_t v) {
    sqlite3_bind_int64(st_, i, static_cast<sqlite3_int64>(v));
  }
  bool row() { return st_ != nullptr && sqlite3_step(st_) == SQLITE_ROW; }
  bool done() { return st_ != nullptr && sqlite3_step(st_) == SQLITE_DONE; }
  void reset() {
    sqlite3_reset(st_);
    sqlite3_clear_bindings(st_);
  }
  [[nodiscard]] std::uint64_t col_u64(int i) const {
    return static_cast<std::uint64_t>(sqlite3_column_int64(st_, i));
  }
  [[nodiscard]] Bytes col_blob(int i) const {
    const auto* p = static_cast<const Byte*>(sqlite3_column_blob(st_, i));
    const int n = sqlite3_column_bytes(st_, i);
    return p == nullptr ? Bytes{} : Bytes(p, p + n);
  }
  [[nodiscard]] Digest256 col_digest(int i) const {
    Digest256 d{};
    const Bytes b = col_blob(i);
    if (b.size() == d.size()) {
      std::copy(b.begin(), b.end(), d.begin());
    }
    return d;
  }

 private:
  sqlite3_stmt* st_ = nullptr;
};

ByteSpan span(const Digest256& d) { return ByteSpan(d.data(), d.size()); }
ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

void exec(sqlite3* db, const char* sql) { sqlite3_exec(db, sql, nullptr, nullptr, nullptr); }

// One record's size on a page (its encoding plus slack).
std::size_t page_size(const Record& r) { return r.data.size() + 128; }

Record record_from(const Stmt& st, int type, int recipient, int expires, int payer, int data) {
  Record r;
  r.type = static_cast<RecordType>(st.col_u64(type));
  r.recipient = st.col_digest(recipient);
  r.expires = st.col_u64(expires);
  r.payer = st.col_digest(payer);
  r.data = st.col_blob(data);
  return r;
}

}  // namespace

std::optional<Store> Store::open(const std::string& path) {
  sqlite3* db = nullptr;
  const std::string where = path.empty() ? ":memory:" : path;
  if (sqlite3_open(where.c_str(), &db) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  if (sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  // A store made before tombstones kept proofs: add the column (an error here
  // means it is there already).
  exec(db, "ALTER TABLE tombs ADD COLUMN proof BLOB NOT NULL DEFAULT x'';");
  // ... and before uncharged records (all its records count, as they did).
  exec(db, "ALTER TABLE records ADD COLUMN charged INTEGER NOT NULL DEFAULT 1;");
  exec(db, "ALTER TABLE records ADD COLUMN quota BLOB NOT NULL DEFAULT x'';");
  if (sqlite3_exec(db, "CREATE INDEX IF NOT EXISTS tombs_by_proof ON tombs(proof);", nullptr,
                   nullptr, nullptr) != SQLITE_OK ||
      sqlite3_exec(db, kChargedSchema, nullptr, nullptr, nullptr) != SQLITE_OK) {
    sqlite3_close(db);
    return std::nullopt;
  }
  // A store made before the charged tallies: count what it holds, once.
  exec(db, "BEGIN IMMEDIATE;");
  exec(db, "INSERT OR IGNORE INTO meta(k, v) VALUES('charged_bytes', "
           "(SELECT COALESCE(SUM(LENGTH(data)), 0) FROM records WHERE charged = 1));");
  bool ok = true;
  if (sqlite3_changes(db) == 1) {
    ok = sqlite3_exec(db,
                      "INSERT OR REPLACE INTO meta(k, v) VALUES('charged_recipients', 0);"
                      "DELETE FROM charged;"
                      "INSERT INTO charged(recipient, bytes) SELECT recipient, SUM(LENGTH(data)) "
                      "FROM records WHERE charged = 1 GROUP BY recipient;",
                      nullptr, nullptr, nullptr) == SQLITE_OK;
  }
  exec(db, "INSERT OR IGNORE INTO meta(k, v) VALUES('charged_msgs', 1);");
  if (ok && sqlite3_changes(db) == 1) {
    ok = sqlite3_exec(db,
                      "DELETE FROM charged_msgs;"
                      "INSERT INTO charged_msgs(recipient, bytes) SELECT recipient, "
                      "SUM(LENGTH(data)) FROM records WHERE charged = 1 AND type = 1 "
                      "GROUP BY recipient;",
                      nullptr, nullptr, nullptr) == SQLITE_OK;
  }
  if (sqlite3_exec(db, ok ? "COMMIT;" : "ROLLBACK;", nullptr, nullptr, nullptr) != SQLITE_OK ||
      !ok) {
    sqlite3_close(db);
    return std::nullopt;
  }
  return Store(db);
}

Store::Store(Store&& o) noexcept
    : db_(o.db_),
      max_charged_(o.max_charged_) {
  o.db_ = nullptr;
}

Store& Store::operator=(Store&& o) noexcept {
  if (this != &o) {
    sqlite3_close(db_);
    db_ = o.db_;
    o.db_ = nullptr;
    max_charged_ = o.max_charged_;
  }
  return *this;
}

std::uint64_t Store::meta_value(const char* key) const {
  Stmt st(db_, "SELECT v FROM meta WHERE k = ?1;");
  st.text(1, key);
  return st.row() ? st.col_u64(0) : 0;
}

std::uint64_t Store::charged_total() const { return meta_value("charged_bytes"); }

std::uint64_t Store::charged_of(const Digest256& recipient) const {
  Stmt st(db_, "SELECT bytes FROM charged WHERE recipient = ?1;");
  st.blob(1, span(recipient));
  return st.row() ? st.col_u64(0) : 0;
}

bool Store::make_room(const Digest256& recipient, std::uint64_t need) {
  std::uint64_t total = charged_total();
  const std::uint64_t mine = charged_of(recipient);
  // The share is the bound over the recipients holding at least one full
  // record's worth (at most max_charged_ / kMaxRecordData of them, counted on
  // the index): ids are free, so ones holding a few bytes each would
  // otherwise shrink everyone's share for next to nothing.
  std::uint64_t recipients = 0;
  {
    Stmt st(db_, "SELECT COUNT(*) FROM charged WHERE bytes >= ?1;");
    st.i64(1, kMaxRecordData);
    recipients = st.row() ? st.col_u64(0) : 0;
  }
  if (mine < kMaxRecordData || recipients == 0) {
    ++recipients;  // this one counts too
  }
  const std::uint64_t share = max_charged_ / recipients;
  // Room comes from the recipient holding the most messages.
  Digest256 top{};
  {
    Stmt st(db_, "SELECT recipient FROM charged_msgs ORDER BY bytes DESC LIMIT 1;");
    if (!st.row()) {
      return total + need <= max_charged_;
    }
    top = st.col_digest(0);
  }
  std::uint64_t top_bytes = charged_of(top);
  if (mine + need > share || top == recipient || top_bytes <= share) {
    return total + need <= max_charged_;
  }
  // Its oldest messages, until this fits (each at most kMaxRecordData, so a
  // few). Pushed out, not deleted: no tombstone, the recipient's keepers may
  // still hold it.
  while (total + need > max_charged_ && top_bytes > share) {
    Stmt st(db_, "SELECT id, LENGTH(data) FROM records WHERE recipient = ?1 AND charged = 1 "
                 "AND type = 1 ORDER BY seq LIMIT 1;");
    st.blob(1, span(top));
    if (!st.row()) {
      break;
    }
    const Digest256 id = st.col_digest(0);
    const std::uint64_t bytes = st.col_u64(1);
    Stmt del(db_, "DELETE FROM records WHERE id = ?1;");
    del.blob(1, span(id));
    if (!del.done()) {
      break;
    }
    total -= std::min(total, bytes);
    top_bytes -= std::min(top_bytes, bytes);
  }
  return total + need <= max_charged_;
}

Store::~Store() { sqlite3_close(db_); }

std::uint64_t Store::next_seq() {
  exec(db_, "UPDATE meta SET v = v + 1 WHERE k = 'seq';");
  Stmt st(db_, "SELECT v FROM meta WHERE k = 'seq';");
  return st.row() ? st.col_u64(0) : 0;
}

Store::PutResult Store::put(const Record& r, const std::vector<Digest256>& coins,
                            std::uint64_t now, bool charged, ByteSpan quota_key) {
  const Digest256 id = record_id(r);
  {
    // Only a tombstone under the record's own recipient bars it: the id binds
    // the recipient, so one under another recipient (a synced deletion proved
    // by someone else's ack) says nothing about this record.
    Stmt t(db_, "SELECT 1 FROM tombs WHERE id = ?1 AND recipient = ?2;");
    t.blob(1, span(id));
    t.blob(2, span(r.recipient));
    if (t.row()) {
      return PutResult::deleted;
    }
  }
  if (has(id)) {
    // The id leaves out the expiry, so whoever stored a record first chose
    // how long it is kept: a copy seen in transit, put with an expiry a second
    // away, would cut the sender's own put short. A later put of the same
    // record extends it (never shortens it, never touches one kept until its
    // coins are spent or it is acked); the caller has bounded the expiry.
    if (r.expires != 0) {
      Stmt up(db_, "UPDATE records SET expires = ?2 WHERE id = ?1 AND expires <> 0 AND "
                   "expires < ?2;");
      up.blob(1, span(id));
      up.i64(2, r.expires);
      (void)up.done();
    }
    return PutResult::duplicate;
  }
  if (r.expires != 0 && r.expires <= now) {
    return PutResult::deleted;
  }
  charged = charged && (r.type == RecordType::message || r.type == RecordType::proposal);
  const std::uint64_t limit = quota_key.empty() ? kMaxRecipientBytes : kMaxSignerBytes;
  if (charged && usage(r.recipient, r.type, quota_key) + r.data.size() > limit) {
    return PutResult::full;
  }
  if (charged && charged_total() + r.data.size() > max_charged_ &&
      !make_room(r.recipient, r.data.size())) {
    return PutResult::full;  // the store as a whole (kMaxChargedBytes)
  }
  exec(db_, "BEGIN IMMEDIATE;");
  const std::uint64_t seq = next_seq();
  bool ok = seq != 0;
  if (ok) {
    Stmt ins(db_,
             "INSERT INTO records(id, seq, type, recipient, expires, payer, data, charged, "
             "quota) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);");
    ins.blob(1, span(id));
    ins.i64(2, seq);
    ins.i64(3, static_cast<std::uint64_t>(r.type));
    ins.blob(4, span(r.recipient));
    ins.i64(5, r.expires);
    ins.blob(6, span(r.payer));
    ins.blob(7, span(r.data));
    ins.i64(8, charged ? std::uint64_t{1} : std::uint64_t{0});
    ins.blob(9, quota_key);
    ok = ins.done();
  }
  if (ok) {
    Stmt c(db_, "INSERT OR IGNORE INTO coins(coin_id, id) VALUES(?1, ?2);");
    for (const auto& coin : coins) {
      c.blob(1, span(coin));
      c.blob(2, span(id));
      ok = ok && c.done();
      c.reset();
    }
  }
  exec(db_, ok ? "COMMIT;" : "ROLLBACK;");
  return ok ? PutResult::stored : PutResult::error;
}

void Store::for_each_coin(const std::optional<Digest256>& after,
                          const std::optional<Digest256>& before,
                          const std::optional<Digest256>& owner,
                          const std::function<bool(const HeldCoin&)>& visit) const {
  // Without an owner the coins table's primary key orders the walk and each
  // coin's record comes along. With one, CROSS JOIN fixes the join order so
  // the walk starts from the owner's records (records_by_recipient) and takes
  // their coins (coins_by_record); the unary + keeps the planner off the
  // coin_id primary key, which would mean reading every coin. The owner's
  // coins are then sorted.
  std::string sql = "SELECT c.coin_id, r.type, r.recipient, r.expires, r.payer, r.data ";
  const std::string col = owner ? "+c.coin_id" : "c.coin_id";
  sql += owner ? "FROM records r CROSS JOIN coins c ON c.id = r.id WHERE r.recipient = ?2"
               : "FROM coins c JOIN records r ON r.id = c.id WHERE 1";
  if (before) {
    sql += " AND " + col + " < ?1 ORDER BY " + col + " DESC;";
  } else if (after) {
    sql += " AND " + col + " > ?1 ORDER BY " + col + ";";
  } else {
    sql += " ORDER BY " + col + ";";
  }
  Stmt st(db_, sql.c_str());
  if (before) {
    st.blob(1, span(*before));
  } else if (after) {
    st.blob(1, span(*after));
  }
  if (owner) {
    st.blob(2, span(*owner));
  }
  while (st.row()) {
    HeldCoin h;
    h.coin_id = st.col_digest(0);
    h.record = record_from(st, 1, 2, 3, 4, 5);
    if (!visit(h)) {
      return;
    }
  }
}

bool Store::has(const Digest256& id) const {
  Stmt st(db_, "SELECT 1 FROM records WHERE id = ?1;");
  st.blob(1, span(id));
  return st.row();
}

Page Store::get(const Digest256& recipient, std::uint64_t from, std::uint64_t now) const {
  constexpr int kBatch = 256;
  Page p;
  p.next = from;
  Stmt st(db_,
          "SELECT seq, type, recipient, expires, payer, data FROM records "
          "WHERE recipient = ?1 AND seq > ?2 AND (expires = 0 OR expires > ?3) "
          "ORDER BY seq LIMIT ?4;");
  st.blob(1, span(recipient));
  st.i64(2, from);
  st.i64(3, now);
  st.i64(4, kBatch);
  std::size_t bytes = 0;
  int rows = 0;
  while (st.row()) {
    ++rows;
    Record r = record_from(st, 1, 2, 3, 4, 5);
    if (!p.records.empty() && bytes + page_size(r) > kMaxPageBytes) {
      p.more = true;
      return p;
    }
    bytes += page_size(r);
    p.next = st.col_u64(0);
    p.records.push_back(std::move(r));
  }
  p.more = rows == kBatch;
  return p;
}

void Store::delete_record(const Digest256& id, const Digest256& recipient, std::uint64_t now,
                          ByteSpan proof) {
  {
    Stmt d(db_, "DELETE FROM records WHERE id = ?1;");
    d.blob(1, span(id));
    (void)d.done();
  }
  {
    Stmt d(db_, "DELETE FROM coins WHERE id = ?1;");
    d.blob(1, span(id));
    (void)d.done();
  }
  record_tomb(id, recipient, now, proof);
}

void Store::record_tomb(const Digest256& id, const Digest256& recipient, std::uint64_t now,
                        ByteSpan proof) {
  Bytes proof_hash;
  if (!proof.empty()) {
    const Digest256 h = tier::crypto::sha256(proof);
    proof_hash.assign(h.begin(), h.end());
    Stmt p(db_, "INSERT OR IGNORE INTO proofs(hash, blob) VALUES(?1, ?2);");
    p.blob(1, span(proof_hash));
    p.blob(2, proof);
    (void)p.done();
  }
  const std::uint64_t seq = next_seq();
  Stmt t(db_,
         "INSERT OR REPLACE INTO tombs(id, seq, recipient, until, proof) "
         "VALUES(?1, ?2, ?3, ?4, ?5);");
  t.blob(1, span(id));
  t.i64(2, seq);
  t.blob(3, span(recipient));
  t.i64(4, now + kTombstoneTtl);
  t.blob(5, span(proof_hash));
  (void)t.done();
}

std::size_t Store::ack(const Digest256& recipient, const std::vector<Digest256>& ids,
                       std::uint64_t now, ByteSpan proof) {
  std::size_t n = 0;
  exec(db_, "BEGIN IMMEDIATE;");
  for (const auto& id : ids) {
    Stmt st(db_, "SELECT 1 FROM records WHERE id = ?1 AND recipient = ?2;");
    st.blob(1, span(id));
    st.blob(2, span(recipient));
    if (st.row()) {
      delete_record(id, recipient, now, proof);
      ++n;
    }
  }
  exec(db_, "COMMIT;");
  return n;
}

void Store::spent(const std::vector<Digest256>& coins, std::uint64_t now, ByteSpan proof) {
  exec(db_, "BEGIN IMMEDIATE;");
  for (const auto& coin : coins) {
    Digest256 id{};
    {
      Stmt st(db_, "SELECT id FROM coins WHERE coin_id = ?1;");
      st.blob(1, span(coin));
      if (!st.row()) {
        continue;
      }
      id = st.col_digest(0);
    }
    {
      Stmt d(db_, "DELETE FROM coins WHERE coin_id = ?1;");
      d.blob(1, span(coin));
      (void)d.done();
    }
    Stmt rec(db_, "SELECT recipient FROM records WHERE id = ?1;");
    rec.blob(1, span(id));
    if (!rec.row()) {
      continue;
    }
    const Digest256 recipient = rec.col_digest(0);
    Stmt left(db_, "SELECT 1 FROM coins WHERE id = ?1 LIMIT 1;");
    left.blob(1, span(id));
    if (left.row()) {
      // Coins left: the record stays, but the spend is synced too (a
      // tombstone under the coin id), so a keeper that missed it does not
      // keep the record once the rest are spent.
      if (!proof.empty()) {
        record_tomb(coin, recipient, now, proof);
      }
      continue;
    }
    delete_record(id, recipient, now, proof);
  }
  exec(db_, "COMMIT;");
}

void Store::expire(std::uint64_t now) {
  std::vector<std::pair<Digest256, Digest256>> gone;
  {
    Stmt st(db_, "SELECT id, recipient FROM records WHERE expires <> 0 AND expires <= ?1 LIMIT 4096;");
    st.i64(1, now);
    while (st.row()) {
      gone.emplace_back(st.col_digest(0), st.col_digest(1));
    }
  }
  exec(db_, "BEGIN IMMEDIATE;");
  for (const auto& [id, recipient] : gone) {
    delete_record(id, recipient, now, ByteSpan());
  }
  {
    Stmt d(db_, "DELETE FROM tombs WHERE until < ?1;");
    d.i64(1, now);
    (void)d.done();
  }
  exec(db_, "DELETE FROM proofs WHERE hash NOT IN (SELECT proof FROM tombs);");
  exec(db_, "COMMIT;");
}

Changes Store::changes_after(std::uint64_t from, std::uint64_t now,
                             const std::function<bool(const Digest256&)>& wanted) const {
  constexpr int kBatch = 512;
  Changes c;
  c.next = from;
  Stmt st(db_,
          "SELECT seq, 0, id, type, recipient, expires, payer, data FROM records WHERE seq > ?1 "
          "UNION ALL "
          "SELECT t.seq, 1, t.id, 0, t.recipient, 0, x'', COALESCE(p.blob, x'') "
          "FROM tombs t LEFT JOIN proofs p ON p.hash = t.proof WHERE t.seq > ?1 "
          "ORDER BY 1 LIMIT ?2;");
  st.i64(1, from);
  st.i64(2, kBatch);
  std::size_t bytes = 0;
  int rows = 0;
  while (st.row()) {
    ++rows;
    const std::uint64_t seq = st.col_u64(0);
    const bool deleted = st.col_u64(1) != 0;
    const Digest256 recipient = st.col_digest(4);
    Change ch;
    ch.seq = seq;
    ch.deleted = deleted;
    Bytes proof;
    if (deleted) {
      ch.id = st.col_digest(2);
      ch.recipient = recipient;
      proof = st.col_blob(7);
    } else {
      ch.record = record_from(st, 3, 4, 5, 6, 7);
    }
    const bool keep = (!wanted || wanted(recipient)) &&
                      (deleted ? !proof.empty()
                               : ch.record.type != RecordType::genesis &&
                                     (ch.record.expires == 0 || ch.record.expires > now));
    if (keep) {
      std::size_t size = deleted ? 96 : page_size(ch.record);
      const auto known = std::find(c.proofs.begin(), c.proofs.end(), proof);
      if (deleted && known == c.proofs.end()) {
        size += proof.size() + 8;
      }
      if (!c.changes.empty() && bytes + size > kMaxPageBytes) {
        c.more = true;
        return c;
      }
      bytes += size;
      if (deleted) {
        ch.proof = static_cast<std::uint32_t>(known - c.proofs.begin());
        if (known == c.proofs.end()) {
          c.proofs.push_back(std::move(proof));
        }
      }
      c.changes.push_back(std::move(ch));
    }
    c.next = seq;
  }
  c.more = rows == kBatch;
  return c;
}

void Store::apply_delete(const Digest256& id, const Digest256& recipient, std::uint64_t now,
                         ByteSpan proof) {
  // The proof is an ack signed for `recipient`; it deletes only that
  // recipient's record. A record held under another recipient stays. Not
  // holding the record, it leaves a tombstone only where none is held: one
  // under another recipient is not replaced, as which of the two is the
  // record's own cannot be told without the record.
  {
    Stmt r(db_, "SELECT recipient FROM records WHERE id = ?1;");
    r.blob(1, span(id));
    if (r.row()) {
      if (r.col_digest(0) != recipient) {
        return;
      }
    } else {
      Stmt t(db_, "SELECT 1 FROM tombs WHERE id = ?1;");
      t.blob(1, span(id));
      if (t.row()) {
        return;
      }
    }
  }
  exec(db_, "BEGIN IMMEDIATE;");
  delete_record(id, recipient, now, proof);
  exec(db_, "COMMIT;");
}

std::uint64_t Store::cursor(const Ed25519PublicKey& peer) const {
  Stmt st(db_, "SELECT seq FROM cursors WHERE peer = ?1;");
  st.blob(1, ByteSpan(peer.data(), peer.size()));
  return st.row() ? st.col_u64(0) : 0;
}

void Store::set_cursor(const Ed25519PublicKey& peer, std::uint64_t seq) {
  Stmt st(db_, "INSERT OR REPLACE INTO cursors(peer, seq) VALUES(?1, ?2);");
  st.blob(1, ByteSpan(peer.data(), peer.size()));
  st.i64(2, seq);
  (void)st.done();
}

std::uint64_t Store::usage(const Digest256& recipient, RecordType type,
                          ByteSpan quota_key) const {
  Stmt st(db_,
          "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM records "
          "WHERE recipient = ?1 AND type = ?2 AND charged = 1 AND quota = ?3;");
  st.blob(1, span(recipient));
  st.i64(2, static_cast<std::uint64_t>(type));
  st.blob(3, quota_key);
  return st.row() ? st.col_u64(0) : 0;
}

std::size_t Store::size() const {
  Stmt st(db_, "SELECT COUNT(*) FROM records;");
  return st.row() ? static_cast<std::size_t>(st.col_u64(0)) : 0;
}

void SyncRetries::refused(const Ed25519PublicKey& peer, std::uint64_t seq, std::uint64_t now) {
  if (seq == 0) {
    return;  // sequence numbers start at 1
  }
  auto& mine = by_peer_[peer];
  const auto it = mine.find(seq);
  if (it == mine.end()) {
    if (mine.size() < kMaxPerPeer) {
      mine[seq] = Entry{1, now + kDelay};
    }
    return;
  }
  if (++it->second.tries > kMaxTries) {
    mine.erase(it);
    if (mine.empty()) {
      by_peer_.erase(peer);
    }
    return;
  }
  it->second.next = now + kDelay * it->second.tries;
}

void SyncRetries::done(const Ed25519PublicKey& peer, std::uint64_t seq) {
  const auto it = by_peer_.find(peer);
  if (it == by_peer_.end()) {
    return;
  }
  it->second.erase(seq);
  if (it->second.empty()) {
    by_peer_.erase(it);
  }
}

std::optional<std::uint64_t> SyncRetries::due(const Ed25519PublicKey& peer,
                                              std::uint64_t now) const {
  const auto it = by_peer_.find(peer);
  if (it == by_peer_.end()) {
    return std::nullopt;
  }
  for (const auto& [seq, e] : it->second) {
    if (e.next <= now) {
      return seq - 1;  // the changes after it start with `seq`
    }
  }
  return std::nullopt;
}

void SyncRetries::settle(const Ed25519PublicKey& peer, std::uint64_t after, std::uint64_t upto,
                         const std::set<std::uint64_t>& seen) {
  const auto it = by_peer_.find(peer);
  if (it == by_peer_.end()) {
    return;
  }
  for (auto e = it->second.upper_bound(after); e != it->second.end() && e->first <= upto;) {
    e = seen.count(e->first) == 0 ? it->second.erase(e) : std::next(e);
  }
  if (it->second.empty()) {
    by_peer_.erase(it);
  }
}

bool SyncRetries::pending(const Ed25519PublicKey& peer, std::uint64_t seq) const {
  const auto it = by_peer_.find(peer);
  return it != by_peer_.end() && it->second.count(seq) != 0;
}

}  // namespace tier::keeper
