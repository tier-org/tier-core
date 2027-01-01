// Catch-up of a lagging shard replica (design section 6): a k=4 (f=1) shard
// commits several requests while one replica is partitioned off, so it stays at
// seq 0. It then fetches the committed tail from a healthy peer and re-verifies
// every entry (shard certificate + a re-fold against its own state) rather than
// trusting the sender, reaching the exact committed state. Also covers the
// adversarial case: a response whose request bytes were swapped is refused,
// because the re-fold no longer reproduces the certified commitment.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <string>
#include <memory>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/consensus/shard.hpp"
#include "tier/consensus/shard_log.hpp"
#include "tier/consensus/shard_sync.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/state/module.hpp"
#include "sqlite3.h"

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
using tier::codec::CommitteeVersion;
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

constexpr std::uint16_t kToyType = 0x4242;
class ToyCounter final : public tier::state::Module {
 public:
  [[nodiscard]] std::uint16_t type_tag() const noexcept override { return kToyType; }
  static tier::state::Bytes key() { return {'c'}; }
  [[nodiscard]] tier::state::WriteSet init(ByteSpan) const override {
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
    r.writes[key()] = be64_bytes(be64(ByteSpan(cur->data(), cur->size())) + be64(request));
    return r;
  }
};

std::uint64_t counter(const cns::Shard& shard) {
  const auto k = ToyCounter::key();
  const auto v = shard.state().get(ByteSpan(k.data(), k.size()));
  return v && v->size() == 8 ? be64(ByteSpan(v->data(), v->size())) : UINT64_MAX;
}

struct Net {
  std::size_t n;
  const ToyCounter module;
  CommitteeVersion committee;
  std::vector<NodeIdentity> ids;
  std::deque<cns::ShardLog> logs;  // stable addresses (deque never moves nodes)
  std::vector<std::unique_ptr<cns::Shard>> shards;
  struct Msg {
    std::uint16_t from;
    std::uint16_t to;
    std::vector<Byte> bytes;
  };
  std::deque<Msg> bus;
  int down = -1;  // replica index that drops all peer traffic (partitioned)
  cns::Shard::Clock::time_point now;
  std::vector<std::string> paths;  // empty: in-memory logs
  cns::PbftConfig cfg;

  explicit Net(std::size_t members, std::vector<std::string> log_paths = {})
      : n(members), now(cns::Shard::Clock::now()), paths(std::move(log_paths)) {
    for (std::size_t i = 0; i < n; ++i) {
      ids.push_back(NodeIdentity::generate());
    }
    std::sort(ids.begin(), ids.end(), [](const NodeIdentity& a, const NodeIdentity& b) {
      return a.public_key() < b.public_key();
    });
    committee.network_id =
        tier::crypto::sha256(ByteSpan(reinterpret_cast<const Byte*>("catchup"), 7));
    committee.number = 0;
    for (std::size_t i = 0; i < n; ++i) {
      committee.members.push_back({ids[i].public_key(), 1});
    }
    cfg.view_change_timeout = std::chrono::milliseconds(1000);
    open_all();
  }

  // Open the logs (again, from their files) and start a replica on each.
  void open_all() {
    const auto chash = tier::codec::committee_version_hash(committee);
    for (std::size_t i = 0; i < n; ++i) {
      logs.push_back(std::move(*cns::ShardLog::open(paths.empty() ? "" : paths[i],
                                                    committee.network_id, chash, kToyType,
                                                    nullptr)));
    }
    for (std::size_t i = 0; i < n; ++i) {
      const auto idx = static_cast<std::uint16_t>(i);
      auto send = [this, idx](std::uint16_t to, const std::vector<Byte>& msg) {
        bus.push_back(Msg{idx, to, msg});
      };
      shards.push_back(std::make_unique<cns::Shard>(
          module, ByteSpan{}, committee, idx, ids[i].signer(), cfg, send,
          &logs[i]));
    }
  }

  // Stop every replica and close its log (a restart follows open_all).
  void close_all() {
    shards.clear();
    logs.clear();
    bus.clear();
  }

  void tick_all() {
    for (std::size_t i = 0; i < n; ++i) {
      if (down < 0 || static_cast<int>(i) != down) {
        shards[i]->tick(now);
      }
    }
    pump();
  }

  void pump() {
    while (!bus.empty()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      if (down >= 0 && (m.to == down || m.from == down)) {
        continue;  // partitioned: this replica neither sends nor receives
      }
      shards[m.to]->handle(now, m.from, m.bytes);
    }
  }

  void client_broadcast(const std::vector<Byte>& req) {
    for (std::size_t i = 0; i < n; ++i) {
      if (down >= 0 && static_cast<int>(i) == down) {
        continue;  // the down replica is unreachable by clients too
      }
      shards[i]->submit(now, req);
    }
    pump();
  }
};

void test_catchup() {
  Net net(4);
  net.down = 3;  // replica 3 is partitioned for the whole commit phase

  const std::vector<std::uint64_t> deltas = {5, 7, 3, 11};
  std::uint64_t expect = 0;
  for (std::uint64_t d : deltas) {
    net.client_broadcast(be64_bytes(d));
    expect += d;
  }

  // Replicas 0..2 committed everything; replica 3 saw nothing.
  check(net.shards[0]->last_committed_seq() == deltas.size(), "healthy committed all");
  check(counter(*net.shards[0]) == expect, "healthy state correct");
  check(net.shards[3]->last_committed_seq() == 0, "down replica is behind");

  // Catch-up: replica 3 asks a peer and applies the verified reply.
  const std::vector<Byte> req = net.shards[3]->sync_request(100);
  const std::vector<Byte> resp = net.shards[0]->serve_sync(
      ByteSpan(req.data(), req.size()));
  check(!resp.empty(), "peer serves a non-empty response");
  const std::size_t applied =
      net.shards[3]->apply_sync(net.now, ByteSpan(resp.data(), resp.size()));
  check(applied == deltas.size(), "all tail entries applied");
  check(net.shards[3]->last_committed_seq() == deltas.size(), "caught up to tip");
  check(counter(*net.shards[3]) == expect, "caught-up state matches");

  // Durable too: the caught-up entries are in replica 3's own log, and its
  // commitment chain matches a replica that ordered them itself.
  check(net.logs[3].last_seq() == deltas.size(), "caught-up log is durable");
  check(net.shards[3]->head() == net.shards[0]->head(), "commitment chains agree");
  // The response ends at the server's head and brings its commit proof: the
  // caught-up replica can prove its committed seq in a view change.
  const auto& proof = net.shards[3]->replica().last_commit_proof();
  check(proof.has_value() && proof->seq == deltas.size(),
        "caught up to the head: its commit proof came along");
  check(net.logs[3].commit_proof() ==
            cns::encode_commit_proof(proof.value_or(cns::CommitProof{})),
        "the commit proof is kept beside the head in the log");

  // Idempotent: applying the same response again changes nothing.
  const std::size_t again =
      net.shards[3]->apply_sync(net.now, ByteSpan(resp.data(), resp.size()));
  check(again == 0, "re-applying a stale response is a no-op");
}

void test_catchup_rejects_tampered_request() {
  Net net(4);
  net.down = 3;
  const std::vector<std::uint64_t> deltas = {5, 7, 3};
  for (std::uint64_t d : deltas) {
    net.client_broadcast(be64_bytes(d));
  }

  const std::vector<Byte> req = net.shards[3]->sync_request(100);
  const std::vector<Byte> good = net.shards[0]->serve_sync(
      ByteSpan(req.data(), req.size()));
  auto decoded = cns::decode_sync_response(ByteSpan(good.data(), good.size()));
  check(decoded.has_value(), "valid response decodes");

  // Swap the first entry's request for a different delta. Its certificate still
  // verifies (it is over the result commitment), but re-folding the swapped
  // request no longer reproduces that commitment, so catch-up must refuse it.
  decoded->entries[0].request = be64_bytes(999);
  const std::vector<Byte> bad = cns::encode_sync_response(*decoded);
  const std::size_t applied =
      net.shards[3]->apply_sync(net.now, ByteSpan(bad.data(), bad.size()));
  check(applied == 0, "tampered request rejected (re-fold mismatch)");
  check(net.shards[3]->last_committed_seq() == 0, "no entry applied after tamper");

  // A commit proof that does not verify is not kept: the entries apply (they
  // verify on their own), and the replica holds no proof of its committed seq.
  auto forged = cns::decode_sync_response(ByteSpan(good.data(), good.size()));
  check(forged && forged->head_proof.has_value(), "the response carries the head proof");
  if (forged && forged->head_proof) {
    forged->head_proof->commits[0].commit_sig[0] ^= 1;
    const std::vector<Byte> fb = cns::encode_sync_response(*forged);
    check(net.shards[3]->apply_sync(net.now, ByteSpan(fb.data(), fb.size())) == deltas.size(),
          "entries with a forged head proof still apply");
    check(!net.shards[3]->replica().last_commit_proof().has_value(),
          "a forged head proof is not kept");
    check(net.logs[3].commit_proof().empty(), "nor written beside the head");
    // Caught up without a proof, the replica asks for it alone and keeps it.
    const std::vector<Byte> ask = net.shards[3]->sync_request(100);
    const auto ask_req = cns::decode_sync_request(ByteSpan(ask.data(), ask.size()));
    check(ask_req && ask_req->want_proof, "a replica without its head's proof asks for it");
    const std::vector<Byte> alone = net.shards[0]->serve_sync(ByteSpan(ask.data(), ask.size()));
    const auto alone_resp = cns::decode_sync_response(ByteSpan(alone.data(), alone.size()));
    check(alone_resp && alone_resp->entries.empty() && alone_resp->head_proof.has_value(),
          "the server answers with the proof alone");
    if (alone_resp && alone_resp->head_proof) {
      auto bad_alone = *alone_resp;
      bad_alone.head_proof->commits[0].commit_sig[0] ^= 1;
      const std::vector<Byte> bb = cns::encode_sync_response(bad_alone);
      (void)net.shards[3]->apply_sync(net.now, ByteSpan(bb.data(), bb.size()));
      check(!net.shards[3]->replica().last_commit_proof().has_value(),
            "a forged proof alone is not kept");
      (void)net.shards[3]->apply_sync(net.now, ByteSpan(alone.data(), alone.size()));
      check(net.shards[3]->replica().last_commit_proof().has_value() &&
                !net.logs[3].commit_proof().empty(),
            "the proof alone is kept and written beside the head");
      const std::vector<Byte> then = net.shards[3]->sync_request(100);
      const auto then_req = cns::decode_sync_request(ByteSpan(then.data(), then.size()));
      check(then_req && !then_req->want_proof &&
                net.shards[0]->serve_sync(ByteSpan(then.data(), then.size())).empty(),
            "with the proof held, nothing more is asked or served");
    }
    // A proof of another seq than the last entry's does not decode.
    auto other = cns::decode_sync_response(ByteSpan(good.data(), good.size()));
    other->head_proof->seq -= 1;
    const std::vector<Byte> ob = cns::encode_sync_response(*other);
    check(!cns::decode_sync_response(ByteSpan(ob.data(), ob.size())).has_value(),
          "a head proof of another seq than the last entry's is refused");
  }
}

// A gap far longer than fits one peer frame: the server trims each response
// to kSyncMaxResponseBytes (an oversize frame would drop the connection, so
// the replica could never catch up), and the lagging replica converges over
// several rounds.
void test_catchup_large_gap() {
  Net net(4);
  net.down = 3;
  constexpr std::uint64_t kRounds = 600;  // ~600 x ~0.4 KiB entries > 64 KiB
  std::uint64_t expect = 0;
  for (std::uint64_t i = 1; i <= kRounds; ++i) {
    net.client_broadcast(be64_bytes(i));
    expect += i;
  }
  check(net.shards[0]->last_committed_seq() == kRounds, "healthy committed all");

  std::size_t rounds = 0;
  bool fits = true;
  bool trimmed = false;
  while (net.shards[3]->last_committed_seq() < kRounds && rounds < 100) {
    ++rounds;
    const std::vector<Byte> req = net.shards[3]->sync_request(cns::kSyncMaxEntries);
    const std::vector<Byte> resp = net.shards[0]->serve_sync(
        ByteSpan(req.data(), req.size()));
    if (resp.empty()) {
      break;
    }
    fits = fits && resp.size() <= cns::kSyncMaxResponseBytes;
    const auto decoded = cns::decode_sync_response(ByteSpan(resp.data(), resp.size()));
    trimmed = trimmed ||
              (decoded && decoded->entries.size() < cns::kSyncMaxEntries &&
               net.shards[3]->last_committed_seq() + decoded->entries.size() <
                   kRounds);
    if (net.shards[3]->apply_sync(net.now, ByteSpan(resp.data(), resp.size())) == 0) {
      break;
    }
  }
  check(fits, "every sync response fits the byte budget");
  check(trimmed, "a long gap is served in trimmed responses");
  check(rounds > 1, "catch-up took several rounds");
  check(net.shards[3]->last_committed_seq() == kRounds, "large gap caught up");
  check(counter(*net.shards[3]) == expect, "large-gap state matches");
}

}  // namespace

// Mainnet at the upgrade: every log was written by a release that kept no
// commit proofs. With the leader of view 0 down, the others must still change
// view (each claims its own legacy head, which the others check against their
// own logs) and commit; a claim above a replica's legacy head is not taken.
void test_legacy_logs_change_view() {
  const auto dir = std::filesystem::temp_directory_path() / "tier_shard_legacy";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  std::vector<std::string> paths;
  for (int i = 0; i < 4; ++i) {
    paths.push_back((dir / ("log" + std::to_string(i) + ".db")).string());
  }
  Net net(4, paths);
  const std::vector<std::uint64_t> deltas = {5, 7, 3};
  for (std::uint64_t d : deltas) {
    net.client_broadcast(be64_bytes(d));
  }
  check(net.shards[1]->last_committed_seq() == deltas.size(), "legacy: all committed");
  net.close_all();
  // What an older release left: no proof beside the head, no proof marker.
  for (const auto& path : paths) {
    sqlite3* db = nullptr;
    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK &&
              sqlite3_exec(db, "DELETE FROM meta WHERE key IN ('commit_proof','proof_since')",
                           nullptr, nullptr, nullptr) == SQLITE_OK,
          "legacy: the proofs are removed as by an older release");
    sqlite3_close(db);
  }
  net.open_all();
  check(net.logs[1].legacy_head() == deltas.size() &&
            !net.shards[1]->replica().last_commit_proof().has_value() &&
            !net.shards[1]->replica().needs_commit_proof(),
        "legacy: reopened with a legacy head and no proof, yet able to claim it");
  net.down = 0;  // the leader of view 0
  net.client_broadcast(be64_bytes(2));
  for (int round = 0; round < 20 && net.shards[1]->last_committed_seq() == deltas.size();
       ++round) {
    net.now += std::chrono::milliseconds(1500);
    net.tick_all();
  }
  check(net.shards[1]->last_committed_seq() == deltas.size() + 1 &&
            net.shards[2]->last_committed_seq() == deltas.size() + 1 &&
            net.shards[3]->last_committed_seq() == deltas.size() + 1,
        "legacy: the view changed without the leader of view 0 and the request committed");
  check(net.shards[1]->replica().view() > 0, "legacy: in a later view");
  check(net.shards[1]->replica().last_commit_proof().has_value(),
        "legacy: the new commit has its proof");
  // A claim above our legacy head, or naming another result, is not taken.
  cns::CommitProof high;
  high.seq = deltas.size() + 5;
  const auto own = net.logs[2].entries_after(deltas.size() - 1, 1);
  cns::CommitProof wrong;
  wrong.seq = deltas.size();
  if (own.size() == 1) {
    wrong.req_digest = tier::crypto::sha256(ByteSpan(own[0].request.data(), own[0].request.size()));
    wrong.result_digest = own[0].result_digest;
  }
  cns::CommitProof right = wrong;
  wrong.result_digest[0] ^= 1;
  check(net.shards[2]->replica().claim_ok(right), "legacy: the claim of its own legacy entry is taken");
  check(!net.shards[2]->replica().claim_ok(high) && !net.shards[2]->replica().claim_ok(wrong),
        "legacy: an unproven claim above the legacy head or of another result is refused");
  net.close_all();
  std::filesystem::remove_all(dir);
}

// A replica new after the upgrade (its log empty) catches up on entries an
// older release wrote: no commit proof exists for them anywhere. It must still
// take part in a view change (claim its head, check the others'), or with the
// leader of view 0 down the other two cannot change view without it.
void test_new_replica_after_upgrade() {
  const auto dir = std::filesystem::temp_directory_path() / "tier_shard_legacy_new";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  std::vector<std::string> paths;
  for (int i = 0; i < 4; ++i) {
    paths.push_back((dir / ("log" + std::to_string(i) + ".db")).string());
  }
  Net net(4, paths);
  const std::vector<std::uint64_t> deltas = {5, 7, 3};
  for (std::uint64_t d : deltas) {
    net.client_broadcast(be64_bytes(d));
  }
  net.close_all();
  for (const auto& path : paths) {
    sqlite3* db = nullptr;
    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK &&
              sqlite3_exec(db, "DELETE FROM meta WHERE key IN ('commit_proof','proof_since')",
                           nullptr, nullptr, nullptr) == SQLITE_OK,
          "new replica: the proofs are removed as by an older release");
    sqlite3_close(db);
  }
  // Replica 3 joins with an empty log.
  for (const char* suffix : {"", "-wal", "-shm"}) {
    std::filesystem::remove(paths[3] + suffix);
  }
  net.open_all();
  // Catch-up as ShardService runs it: the entries, then (no proof came) the
  // proof alone is asked for; the server has none, its entry being legacy.
  const auto sync_once = [&] {
    const std::vector<Byte> req = net.shards[3]->sync_request(100);
    const std::vector<Byte> resp = net.shards[1]->serve_sync(ByteSpan(req.data(), req.size()));
    if (!resp.empty()) {
      (void)net.shards[3]->apply_sync(net.now, ByteSpan(resp.data(), resp.size()));
    }
  };
  {
    // The legacy mark only stands in for a proof with no entries: after
    // entries it is refused.
    const std::vector<Byte> req = net.shards[3]->sync_request(100);
    std::vector<Byte> resp = net.shards[1]->serve_sync(ByteSpan(req.data(), req.size()));
    const bool had = cns::decode_sync_response(ByteSpan(resp.data(), resp.size())).has_value();
    resp.push_back(2);
    resp.insert(resp.end(), 8, 0);
    resp.back() = static_cast<Byte>(deltas.size());
    check(had && !cns::decode_sync_response(ByteSpan(resp.data(), resp.size())).has_value(),
          "new replica: a legacy mark after entries is refused");
  }
  sync_once();
  check(net.shards[3]->last_committed_seq() == deltas.size() &&
            net.shards[3]->replica().needs_commit_proof(),
        "new replica: caught up, with no proof of its head");
  sync_once();
  check(!net.shards[3]->replica().needs_commit_proof() && net.logs[3].legacy_head() == deltas.size(),
        "new replica: what it caught up on counts as legacy, so it can claim its head");
  net.down = 0;  // the leader of view 0
  net.client_broadcast(be64_bytes(2));
  for (int round = 0; round < 20 && net.shards[1]->last_committed_seq() == deltas.size();
       ++round) {
    net.now += std::chrono::milliseconds(1500);
    net.tick_all();
  }
  check(net.shards[1]->last_committed_seq() == deltas.size() + 1 &&
            net.shards[3]->last_committed_seq() == deltas.size() + 1,
        "new replica: the view changed with it and the request committed");
  net.close_all();
  std::filesystem::remove_all(dir);
}

// C2: what a replica said survives its restart. Leader 0 proposes X at
// (view 0, seq 1) and replica 1 prepares it; both restart. A second proposal
// for that slot in view 0 (a faulty leader's Y) gets no Prepare from replica 1,
// leader 0 does not propose there again, and the committee still commits
// seq 1 (through a view change).
void test_votes_survive_restart() {
  const auto dir = std::filesystem::temp_directory_path() / "tier_shard_votes";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  std::vector<std::string> paths;
  for (int i = 0; i < 4; ++i) {
    paths.push_back((dir / ("log" + std::to_string(i) + ".db")).string());
  }
  Net net(4, paths);
  const auto x = be64_bytes(5);
  net.shards[0]->submit(net.now, ByteSpan(x.data(), x.size()));
  // Only the PrePrepare to replica 1 is delivered; replica 1 answers with its
  // Prepare, which nobody receives.
  std::deque<Net::Msg> held;
  held.swap(net.bus);
  for (const auto& m : held) {
    if (m.from == 0 && m.to == 1) {
      net.shards[1]->handle(net.now, m.from, m.bytes);
    }
  }
  bool prepared_x = false;
  for (const auto& m : net.bus) {
    const auto p = m.from == 1 ? cns::decode_prepare(ByteSpan(m.bytes.data(), m.bytes.size()))
                               : std::nullopt;
    prepared_x = prepared_x || (p && p->view == 0 && p->seq == 1);
  }
  check(prepared_x, "votes: replica 1 prepared X before the restart");
  net.close_all();
  net.open_all();
  // A faulty leader's second proposal for (view 0, seq 1): Y.
  const auto y = be64_bytes(9);
  cns::PrePrepare pp;
  pp.committee_number = net.committee.number;
  pp.committee_hash = tier::codec::committee_version_hash(net.committee);
  pp.view = 0;
  pp.seq = 1;
  pp.sender_index = 0;
  pp.request = y;
  pp.req_digest = tier::crypto::sha256(ByteSpan(y.data(), y.size()));
  // Deliver `m` to replica `r` alone; its Prepare in answer, if any.
  const auto probe = [&](std::uint16_t r, const cns::PrePrepare& m) {
    net.bus.clear();
    net.shards[r]->handle(net.now, 0, cns::encode_preprepare(m));
    for (const auto& b : net.bus) {
      if (b.from == r) {
        if (const auto p = cns::decode_prepare(ByteSpan(b.bytes.data(), b.bytes.size()))) {
          return std::optional<cns::Prepare>(p);
        }
      }
    }
    return std::optional<cns::Prepare>();
  };
  // Leader 0's signature over a PrePrepare.
  const auto sign = [&](cns::PrePrepare m) {
    const auto in = cns::pbft_signing_input(m.committee_hash, m.view, m.seq,
                                            cns::MsgType::kPrePrepare, m.req_digest,
                                            m.result_digest);
    const auto sg = net.ids[0].signer().sign(in);
    std::copy(sg.begin(), sg.end(), m.sig.begin());
    return m;
  };
  // The result digest of Y against the committed state, as every replica computes it.
  const tier::state::ApplyResult applied =
      net.module.apply(net.shards[1]->state(), ByteSpan(y.data(), y.size()));
  pp.result_digest = tier::state::next_commitment(net.shards[1]->head(), ByteSpan(y.data(), y.size()),
                                                  applied.writes, applied.outputs);
  const auto y_pp = sign(pp);
  check(probe(2, y_pp).has_value(), "votes: a replica that never voted prepares Y (control)");
  check(!probe(1, y_pp).has_value(),
        "votes: replica 1 casts no second Prepare at (view 0, seq 1) after its restart");
  // Leader 0 voted (PrePrepare) at (view 0, seq 1) too: it does not propose there again.
  net.bus.clear();
  net.shards[0]->submit(net.now, ByteSpan(y.data(), y.size()));
  bool proposed = false;
  for (const auto& b : net.bus) {
    proposed = proposed || (b.from == 0 && cns::decode_preprepare(ByteSpan(b.bytes.data(), b.bytes.size())));
  }
  check(!proposed, "votes: leader 0 does not propose again at (view 0, seq 1)");
  // Liveness: the committee moves on to a later view and commits seq 1.
  net.bus.clear();
  net.client_broadcast(y);
  for (int round = 0; round < 20 && net.shards[1]->last_committed_seq() == 0; ++round) {
    net.now += std::chrono::milliseconds(1500);
    net.tick_all();
  }
  bool all = true;
  for (std::size_t i = 0; i < 4; ++i) {
    all = all && net.shards[i]->last_committed_seq() == 1;
  }
  check(all, "votes: seq 1 still commits after the restart (in a later view)");
  // A replica restarted inside a later view rejoins it (or the next) and keeps
  // committing.
  const std::uint64_t v_before = net.shards[2]->replica().view();
  net.close_all();
  net.open_all();
  check(v_before > 0 && net.shards[2]->replica().view() == v_before, "votes: a restart resumes in the view it reached");
  const auto z = be64_bytes(3);
  net.client_broadcast(z);
  for (int round = 0; round < 20 && net.shards[2]->last_committed_seq() < 2; ++round) {
    net.now += std::chrono::milliseconds(1500);
    net.tick_all();
  }
  check(net.shards[2]->last_committed_seq() == 2, "votes: after restarting in a later view, seq 2 commits");
  net.close_all();
  std::filesystem::remove_all(dir);
}

// Without a proof wanted or sent, requests and responses are the pre-proof
// encoding, so nodes of the previous release still sync with this one while a
// committee upgrades; the flags are written only when set.
// A catch-up response holding one entry at the request bound, with a
// certificate of every possible signer, fits one transport frame beside the
// shard framing and decodes: a lagging replica can always take the next entry.
void test_sync_largest_entry_fits() {
  cns::SyncResponse r;
  r.committee_number = 1;
  cns::ShardLog::Entry e;
  e.seq = 9;
  e.request.assign(cns::kMaxRequestBytes, 0xAB);
  e.certificate.committee_number = 1;
  e.certificate.signer_bitmap = ~std::uint64_t{0};
  e.certificate.signatures.resize(tier::codec::kMaxCertificateSigners);
  e.result_digest.fill(1);
  e.certificate.tx_hash = e.result_digest;
  r.entries.push_back(e);
  const std::vector<Byte> enc = cns::encode_sync_response(r);
  check(enc.size() + cns::kShardFraming <= cns::kTransportFrameBytes,
        "sync: one largest entry fits one frame");
  const auto dec = cns::decode_sync_response(ByteSpan(enc.data(), enc.size()));
  check(dec && dec->entries.size() == 1 && dec->entries[0].request.size() == cns::kMaxRequestBytes,
        "sync: and decodes");
}

void test_sync_format_compat() {
  cns::SyncRequest r;
  r.committee_number = 1;
  r.after_seq = 7;
  r.max = 10;
  const std::vector<Byte> plain = cns::encode_sync_request(r);
  check(plain.size() == 1 + 1 + 8 + 32 + 8 + 2, "a request without want_proof keeps the old size");
  const auto back = cns::decode_sync_request(ByteSpan(plain.data(), plain.size()));
  check(back && !back->want_proof && back->after_seq == 7, "and decodes");
  r.want_proof = true;
  const std::vector<Byte> asking = cns::encode_sync_request(r);
  const auto asked = cns::decode_sync_request(ByteSpan(asking.data(), asking.size()));
  check(asking.size() == plain.size() + 1 && asked && asked->want_proof,
        "want_proof adds one byte and decodes");
  std::vector<Byte> zero = plain;
  zero.push_back(0);
  check(!cns::decode_sync_request(ByteSpan(zero.data(), zero.size())).has_value(),
        "a written want_proof of 0 is refused (written only when set)");
  cns::SyncResponse resp;
  resp.committee_number = 1;
  const std::vector<Byte> empty = cns::encode_sync_response(resp);
  check(empty.size() == 1 + 1 + 8 + 32 + 2 && cns::decode_sync_response(ByteSpan(empty.data(), empty.size())),
        "a response without a proof keeps the old encoding");
  std::vector<Byte> flag0 = empty;
  flag0.push_back(0);
  check(!cns::decode_sync_response(ByteSpan(flag0.data(), flag0.size())).has_value(),
        "a written proof flag of 0 is refused");
  cns::SyncResponse legacy = resp;
  legacy.head_legacy = 9;
  const std::vector<Byte> lb = cns::encode_sync_response(legacy);
  const auto ld = cns::decode_sync_response(ByteSpan(lb.data(), lb.size()));
  check(lb.size() == empty.size() + 1 + 8 && ld && ld->head_legacy == std::optional<std::uint64_t>(9) &&
            !ld->head_proof,
        "a legacy head answer round-trips");
  check(!cns::decode_sync_response(ByteSpan(lb.data(), lb.size() - 1)).has_value(),
        "a truncated legacy head answer is refused");
}

int main() {
  test_sync_format_compat();
  test_legacy_logs_change_view();
  test_new_replica_after_upgrade();
  test_votes_survive_restart();
  test_sync_largest_entry_fits();
  test_catchup();
  test_catchup_large_gap();
  test_catchup_rejects_tampered_request();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d shard catch-up test(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all shard catch-up tests passed");
  return 0;
}
