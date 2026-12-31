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
#include <functional>
#include <memory>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/consensus/shard.hpp"
#include "tier/consensus/shard_log.hpp"
#include "tier/consensus/shard_sync.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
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

  explicit Net(std::size_t members)
      : n(members), now(cns::Shard::Clock::now()) {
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
    const auto chash = tier::codec::committee_version_hash(committee);
    cns::PbftConfig cfg;
    cfg.view_change_timeout = std::chrono::milliseconds(1000);
    for (std::size_t i = 0; i < n; ++i) {
      logs.push_back(std::move(
          *cns::ShardLog::open("", committee.network_id, chash, kToyType, nullptr)));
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

// Without a proof wanted or sent, requests and responses are the pre-proof
// encoding, so nodes of the previous release still sync with this one while a
// committee upgrades; the flags are written only when set.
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
}

int main() {
  test_sync_format_compat();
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
