// Persistence of a shard's log and key-value state (multisig-v2-design.md
// section 2): a single-replica (k=1, f=0) shard driven over a durable ShardLog,
// then torn down and reopened. Covers resuming from disk (the state, seq and
// commitment head written with each commit come back exactly, and ordering
// resumes at the next seq), identity binding (a log opened for a different
// shard is refused), the old blob-format database being refused, and a commit
// at the wrong seq changing nothing.
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "sqlite3.h"
#include "tier/codec/committee.hpp"
#include "tier/consensus/shard.hpp"
#include "tier/consensus/shard_log.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/state/module.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::CommitteeMember;
using tier::codec::CommitteeVersion;
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;
namespace cns = tier::consensus;

std::vector<Byte> be64_bytes(std::uint64_t v) {
  std::vector<Byte> b(8);
  for (int i = 7; i >= 0; --i) {
    b[static_cast<std::size_t>(i)] = static_cast<Byte>(v & 0xFF);
    v >>= 8;
  }
  return b;
}

std::uint64_t be64(ByteSpan b) {
  std::uint64_t v = 0;
  for (Byte c : b) {
    v = (v << 8) | c;
  }
  return v;
}

// Toy replicated module: state is a running u64 (8-byte BE); a request is an
// 8-byte BE delta added to it. Deterministic, no outputs. type_tag 0x4242.
constexpr std::uint16_t kToyType = 0x4242;
class ToyCounter final : public tier::state::Module {
 public:
  [[nodiscard]] std::uint16_t type_tag() const noexcept override {
    return kToyType;
  }
  static tier::state::Bytes key() { return {'c'}; }
  [[nodiscard]] tier::state::WriteSet init(ByteSpan /*config*/) const override {
    tier::state::WriteSet w;
    w[key()] = be64_bytes(0);
    return w;
  }
  [[nodiscard]] tier::state::ApplyResult apply(const tier::state::StateView& state,
                                               ByteSpan request) const override {
    tier::state::ApplyResult r;
    const auto cur = state.get(ByteSpan(key().data(), key().size()));
    if (!cur || cur->size() != 8 || request.size() != 8) {
      return r;
    }
    r.ok = true;
    r.writes[key()] =
        be64_bytes(be64(ByteSpan(cur->data(), cur->size())) + be64(request));
    return r;
  }
};

std::uint64_t counter(const tier::state::StateView& state) {
  const auto k = ToyCounter::key();
  const auto v = state.get(ByteSpan(k.data(), k.size()));
  return v && v->size() == 8 ? be64(ByteSpan(v->data(), v->size())) : UINT64_MAX;
}

// A one-member committee with its signer, deterministic for the whole test.
struct Solo {
  CommitteeVersion committee;
  NodeIdentity id = NodeIdentity::generate();
  Solo() {
    committee.network_id = tier::crypto::sha256(
        ByteSpan(reinterpret_cast<const Byte*>("persist-test"), 12));
    committee.number = 0;
    CommitteeMember m;
    m.node_key = id.public_key();
    m.weight = 1;
    committee.members.push_back(m);
  }
};

std::optional<cns::ShardLog> open_log(const Solo& s, const std::string& path,
                                      std::uint16_t module_type,
                                      std::string* err) {
  return cns::ShardLog::open(
      path, s.committee.network_id,
      tier::codec::committee_version_hash(s.committee), module_type, err);
}

// Build a k=1 shard over the toy module bound to `log`, commit `deltas`, and
// return the final counter value. The shard is destroyed on return (scope).
std::uint64_t run_commits(const ToyCounter& mod, const Solo& s,
                          cns::ShardLog& log,
                          const std::vector<std::uint64_t>& deltas) {
  cns::PbftConfig cfg;
  auto now = cns::Shard::Clock::now();
  cns::Shard shard(
      mod, ByteSpan{}, s.committee, /*self_index=*/0, s.id.signer(), cfg,
      [](std::uint16_t, const std::vector<Byte>&) {}, &log);
  for (std::uint64_t d : deltas) {
    const auto req = be64_bytes(d);
    shard.submit(now, ByteSpan(req.data(), req.size()));
  }
  check(shard.persist_ok(), "persist_ok after commits");
  return counter(shard.state());
}

std::string temp_db(const char* tag) {
  const auto p = std::filesystem::temp_directory_path() /
                 (std::string("tier-shardlog-") + tag + "-" +
                  std::to_string(::getpid()) + ".db");
  std::error_code ec;
  std::filesystem::remove(p, ec);
  std::filesystem::remove(std::filesystem::path(p.string() + "-wal"), ec);
  std::filesystem::remove(std::filesystem::path(p.string() + "-shm"), ec);
  return p.string();
}

void cleanup(const std::string& path) {
  std::error_code ec;
  std::filesystem::remove(path, ec);
  std::filesystem::remove(path + "-wal", ec);
  std::filesystem::remove(path + "-shm", ec);
}

void test_persist_and_recover() {
  const ToyCounter mod;
  const Solo s;
  const std::string path = temp_db("recover");

  // First run: three commits (5 + 7 + 3 = 15).
  tier::crypto::Digest256 head1{};
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "open fresh log");
    const std::uint64_t v = run_commits(mod, s, *log, {5, 7, 3});
    check(v == 15, "first run final state");
    check(log->last_seq() == 3, "log has 3 entries");
    check(counter(*log) == 15, "the state on disk is the fold of the log");
    check(log->head().has_value(), "the commitment head is stored");
    head1 = log->head().value_or(tier::crypto::Digest256{});
  }

  // Restart: reopen and build a shard with NO new commits. It must already be
  // at the state, seq and head on disk.
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "reopen log");
    cns::PbftConfig cfg;
    cns::Shard shard(
        mod, ByteSpan{}, s.committee, 0, s.id.signer(), cfg,
        [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
    check(counter(shard.state()) == 15, "recovered state == 15");
    check(shard.last_committed_seq() == 3, "recovered seq == 3");
    check(shard.head() == head1, "recovered head");
    check(shard.committed().empty(), "no in-process commits after pure recovery");
    // The commit proof of seq 3 survived the restart: the replica can prove
    // its committed seq in a view change without committing again.
    const auto& proof = shard.replica().last_commit_proof();
    check(proof.has_value() && proof->seq == 3, "recovered the commit proof of the head");

    // Ordering resumes at seq 4.
    auto now = cns::Shard::Clock::now();
    const auto req = be64_bytes(10);
    shard.submit(now, ByteSpan(req.data(), req.size()));
    check(counter(shard.state()) == 25, "post-recovery commit advances state");
    check(shard.last_committed_seq() == 4, "post-recovery seq == 4");
    check(log->last_seq() == 4, "log grew to 4");
  }

  // Second recovery: the delta-10 commit survived too.
  {
    auto log = open_log(s, path, kToyType, nullptr);
    cns::PbftConfig cfg;
    cns::Shard shard(
        mod, ByteSpan{}, s.committee, 0, s.id.signer(), cfg,
        [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
    check(counter(shard.state()) == 25, "second recovery state == 25");
    check(shard.last_committed_seq() == 4, "second recovery seq == 4");
  }

  cleanup(path);
}

void test_identity_mismatch() {
  const Solo s;
  const std::string path = temp_db("identity");
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "open binds identity");
  }
  {
    std::string err;
    auto log = open_log(s, path, /*module_type=*/0x0009, &err);
    check(!log.has_value(), "mismatched module_type refused");
    check(!err.empty(), "mismatch sets an error string");
  }
  cleanup(path);
}

// A database of the old blob format (no format=2 marker) is refused with
// kOldFormat, so the node can move it aside instead of misreading it.
void test_old_format_refused() {
  const Solo s;
  const std::string path = temp_db("oldformat");
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "open fresh log");
  }
  {
    sqlite3* db = nullptr;
    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK, "raw open");
    check(sqlite3_exec(db, "DELETE FROM meta WHERE key='format'", nullptr, nullptr,
                       nullptr) == SQLITE_OK,
          "drop the format marker");
    sqlite3_close(db);
  }
  std::string err;
  auto log = open_log(s, path, kToyType, &err);
  check(!log.has_value() && err == cns::ShardLog::kOldFormat,
        "an old-format log is refused with kOldFormat");
  cleanup(path);
}

// A commit is all-or-nothing: at a wrong seq nothing is written, neither the
// log entry nor the writes nor the head.
void test_commit_atomic() {
  const Solo s;
  const std::string path = temp_db("atomic");
  auto log = open_log(s, path, kToyType, nullptr);
  check(log.has_value(), "open log");
  tier::state::WriteSet init;
  init[ToyCounter::key()] = be64_bytes(0);
  const tier::crypto::Digest256 h0{};
  check(log->init_state(init, h0), "init state");
  cns::ShardLog::Entry e;
  e.seq = 2;  // not last_seq() + 1
  e.request = be64_bytes(1);
  tier::state::WriteSet w;
  w[ToyCounter::key()] = be64_bytes(99);
  tier::crypto::Digest256 h1{};
  h1.fill(1);
  check(!log->commit(e, w, h1), "a commit at the wrong seq is refused");
  check(counter(*log) == 0 && log->last_seq() == 0 && log->head() == h0,
        "nothing was written");
  e.seq = 1;
  check(log->commit(e, w, h1), "the right seq commits");
  check(counter(*log) == 99 && log->last_seq() == 1 && log->head() == h1,
        "entry, writes and head land together");
  cleanup(path);
}

// A commit the log cannot write (C8): the shard stops (persist_ok false, with
// the reason), its state stays at what the log holds, and nothing is
// reported as committed for it.
void test_failed_write_stops() {
  const Solo s;
  const ToyCounter mod;
  const std::string path = temp_db("failwrite");
  auto log = open_log(s, path, kToyType, nullptr);
  check(log.has_value(), "open log");
  cns::PbftConfig cfg;
  const auto now = cns::Shard::Clock::now();
  cns::Shard shard(
      mod, ByteSpan{}, s.committee, /*self_index=*/0, s.id.signer(), cfg,
      [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
  std::size_t reported = 0;
  shard.on_commit([&](const cns::CommittedResult&) { ++reported; });
  const auto one = be64_bytes(5);
  shard.submit(now, ByteSpan(one.data(), one.size()));
  check(shard.persist_ok() && counter(shard.state()) == 5 && reported == 1, "first commit kept");
  // Another connection makes every further log insert fail.
  sqlite3* db = nullptr;
  check(sqlite3_open(path.c_str(), &db) == SQLITE_OK &&
            sqlite3_exec(db,
                         "CREATE TRIGGER no_insert BEFORE INSERT ON log "
                         "BEGIN SELECT RAISE(ABORT, 'disk'); END;",
                         nullptr, nullptr, nullptr) == SQLITE_OK,
        "a trigger makes log writes fail");
  sqlite3_close(db);
  const auto two = be64_bytes(7);
  shard.submit(now, ByteSpan(two.data(), two.size()));
  check(!shard.persist_ok() && std::string(shard.halt_reason()) == "durable log write failed",
        "a failed write stops the shard, with the reason");
  check(counter(shard.state()) == 5 && log->last_seq() == 1,
        "the state stays at what the log holds");
  check(reported == 1, "nothing is reported committed for the failed write");
  cleanup(path);
}

// A vote record that does not read back stops the shard at start: going on
// could contradict what this replica said before the restart.
void test_damaged_votes_stop() {
  const Solo s;
  const ToyCounter mod;
  const std::string path = temp_db("badvotes");
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "open log");
    const std::vector<Byte> junk{0xFF, 0x01};
    check(log && log->set_votes(ByteSpan(junk.data(), junk.size())), "a damaged vote record written");
  }
  auto log = open_log(s, path, kToyType, nullptr);
  check(log.has_value(), "reopen log");
  cns::PbftConfig cfg;
  cns::Shard shard(
      mod, ByteSpan{}, s.committee, /*self_index=*/0, s.id.signer(), cfg,
      [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
  check(!shard.persist_ok() &&
            std::string(shard.halt_reason()) == "the durable vote record does not read back",
        "a damaged vote record stops the shard, with the reason");
  cleanup(path);
}

}  // namespace

int main() {
  test_persist_and_recover();
  test_identity_mismatch();
  test_old_format_refused();
  test_commit_atomic();
  test_failed_write_stops();
  test_damaged_votes_stop();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d shard persist test(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all shard persist/recovery tests passed");
  return 0;
}
