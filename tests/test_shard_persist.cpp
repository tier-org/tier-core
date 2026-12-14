// Persistence and recovery of a shard's committed log (design section 4): a
// single-replica (k=1, f=0) shard driven over a durable ShardLog, then torn down
// and reopened. Covers round-trip recovery (snapshot + log-tail replay rebuilds
// the exact committed state and seq, and ordering resumes at the next seq),
// identity binding (a log opened for a different shard is refused), and tamper
// detection (a corrupted result commitment makes recovery refuse rather than run
// on a wrong state).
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
  [[nodiscard]] std::vector<Byte> init(ByteSpan /*config*/) const override {
    return be64_bytes(0);
  }
  [[nodiscard]] tier::state::ApplyResult apply(ByteSpan state,
                                               ByteSpan request) const override {
    tier::state::ApplyResult r;
    if (state.size() != 8 || request.size() != 8) {
      r.ok = false;
      r.state.assign(state.begin(), state.end());
      return r;
    }
    r.ok = true;
    r.state = be64_bytes(be64(state) + be64(request));
    return r;
  }
};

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
                          const std::vector<std::uint64_t>& deltas,
                          std::uint32_t snapshot_interval,
                          bool do_checkpoint = true) {
  cns::PbftConfig cfg;
  auto now = cns::Shard::Clock::now();
  cns::Shard shard(
      mod, ByteSpan{}, s.committee, /*self_index=*/0, s.id.signer(), cfg,
      [](std::uint16_t, const std::vector<Byte>&) {}, &log, snapshot_interval);
  for (std::uint64_t d : deltas) {
    const auto req = be64_bytes(d);
    shard.submit(now, ByteSpan(req.data(), req.size()));
  }
  check(shard.persist_ok(), "persist_ok after commits");
  if (do_checkpoint) {
    check(shard.checkpoint(), "checkpoint at shutdown");
  }
  return be64(shard.state());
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

  // First run: three commits (5 + 7 + 3 = 15), snapshot every 2 commits.
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "open fresh log");
    const std::uint64_t v = run_commits(mod, s, *log, {5, 7, 3}, 2);
    check(v == 15, "first run final state");
    check(log->last_seq() == 3, "log has 3 entries");
    check(log->snapshot().has_value(), "a snapshot was written");
  }

  // Recovery: reopen and build a shard with NO new commits. It must already be
  // at the recovered state and seq from snapshot + tail replay.
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "reopen log");
    cns::PbftConfig cfg;
    cns::Shard shard(
        mod, ByteSpan{}, s.committee, 0, s.id.signer(), cfg,
        [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
    check(be64(shard.state()) == 15, "recovered state == 15");
    check(shard.last_committed_seq() == 3, "recovered seq == 3");
    check(shard.committed().empty(), "no in-process commits after pure recovery");

    // Ordering resumes at seq 4.
    auto now = cns::Shard::Clock::now();
    const auto req = be64_bytes(10);
    shard.submit(now, ByteSpan(req.data(), req.size()));
    check(be64(shard.state()) == 25, "post-recovery commit advances state");
    check(shard.last_committed_seq() == 4, "post-recovery seq == 4");
    check(log->last_seq() == 4, "log grew to 4");
    check(shard.checkpoint(), "checkpoint 2");
  }

  // Second recovery: the delta-10 commit survived too.
  {
    auto log = open_log(s, path, kToyType, nullptr);
    cns::PbftConfig cfg;
    cns::Shard shard(
        mod, ByteSpan{}, s.committee, 0, s.id.signer(), cfg,
        [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
    check(be64(shard.state()) == 25, "second recovery state == 25");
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

void test_tamper_detection() {
  const ToyCounter mod;
  const Solo s;
  const std::string path = temp_db("tamper");
  {
    auto log = open_log(s, path, kToyType, nullptr);
    // No snapshot (interval high, no checkpoint): recovery replays seq 1,2 from
    // init, so the corrupted tail entry is re-folded and checked.
    (void)run_commits(mod, s, *log, {5, 7}, 100, /*do_checkpoint=*/false);
  }
  // Corrupt the certified result commitment of seq 1 directly in the database.
  {
    sqlite3* db = nullptr;
    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK, "raw open for tamper");
    const std::array<Byte, 32> zero{};
    // SQLITE_TRANSIENT/STATIC expand to C-style casts the warning set rejects;
    // capture one under a local guard (mirrors the repo's sqlite call sites).
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
    // NOLINTNEXTLINE(performance-no-int-to-ptr)
    const sqlite3_destructor_type transient = SQLITE_TRANSIENT;
#pragma GCC diagnostic pop
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db, "UPDATE log SET result_digest=?1 WHERE seq=1", -1, &st,
                       nullptr);
    sqlite3_bind_blob(st, 1, zero.data(), static_cast<int>(zero.size()),
                      transient);
    check(sqlite3_step(st) == SQLITE_DONE, "tampered seq 1");
    sqlite3_finalize(st);
    sqlite3_close(db);
  }
  // Recovery must refuse (throw) rather than fold a log it cannot verify.
  {
    auto log = open_log(s, path, kToyType, nullptr);
    check(log.has_value(), "reopen tampered log");
    cns::PbftConfig cfg;
    bool threw = false;
    try {
      cns::Shard shard(
          mod, ByteSpan{}, s.committee, 0, s.id.signer(), cfg,
          [](std::uint16_t, const std::vector<Byte>&) {}, &*log);
    } catch (const std::exception&) {
      threw = true;
    }
    check(threw, "recovery refuses a tampered log");
  }
  cleanup(path);
}

}  // namespace

int main() {
  test_persist_and_recover();
  test_identity_mismatch();
  test_tamper_detection();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d shard persist test(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all shard persist/recovery tests passed");
  return 0;
}
