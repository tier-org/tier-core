// M2: the minimal PBFT shard-ordering engine (libs/consensus) driven over a
// deterministic in-memory network of k replicas. Covers message codec
// round-trips and strict rejects, the normal case (sequential commits with a
// verifiable shard certificate), leader-crash recovery via view-change,
// carry-forward safety (a value prepared before a view change is the one that
// commits after it), and Byzantine-leader equivocation safety (no two
// conflicting values commit).
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <numeric>
#include <optional>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/consensus/pbft.hpp"
#include "tier/consensus/pbft_messages.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/quorum.hpp"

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
using tier::crypto::Ed25519Signer;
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

// Toy replicated module: state is a running u64; a request is an 8-byte BE
// delta; the certified result commitment is sha256(BE(new_value)).
Digest256 result_of(std::uint64_t committed, std::uint64_t delta) {
  const std::vector<Byte> b = be64_bytes(committed + delta);
  return tier::crypto::sha256(b);
}

Digest256 sha_req(ByteSpan req) { return tier::crypto::sha256(req); }

struct Harness {
  std::size_t n;
  CommitteeVersion committee;
  std::vector<NodeIdentity> ids;  // index-aligned to committee member order
  std::vector<std::unique_ptr<cns::PbftReplica>> reps;
  std::vector<std::uint64_t> value;
  std::vector<std::vector<cns::Decision>> decisions;
  std::vector<bool> crashed;
  struct Msg {
    std::uint16_t from;
    std::uint16_t to;
    std::vector<Byte> bytes;
  };
  std::deque<Msg> bus;
  std::function<bool(std::uint16_t, std::uint16_t, ByteSpan)> drop;
  bool duplicate = false;  // deliver every message twice (idempotence check)
  cns::PbftReplica::Clock::time_point now;

  explicit Harness(std::size_t members)
      : n(members),
        value(members, 0),
        decisions(members),
        crashed(members, false),
        now(cns::PbftReplica::Clock::now()) {
    std::vector<NodeIdentity> raw;
    raw.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      raw.push_back(NodeIdentity::generate());
    }
    std::vector<std::size_t> order(n);
    std::iota(order.begin(), order.end(), 0);
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
      return raw[a].public_key() < raw[b].public_key();
    });
    committee.network_id = tier::crypto::sha256(
        ByteSpan(reinterpret_cast<const Byte*>("pbft-test"), 9));
    committee.number = 0;
    for (std::size_t k = 0; k < n; ++k) {
      ids.push_back(raw[order[k]]);
      CommitteeMember m;
      m.node_key = ids.back().public_key();
      m.weight = 1;
      committee.members.push_back(m);
    }

    cns::PbftConfig cfg;
    cfg.view_change_timeout = std::chrono::milliseconds(100);
    for (std::size_t i = 0; i < n; ++i) {
      const auto idx = static_cast<std::uint16_t>(i);
      auto execute = [this, i](ByteSpan req) -> std::optional<Digest256> {
        if (req.size() != 8) {
          return std::nullopt;
        }
        return result_of(value[i], be64(req));
      };
      auto send = [this, idx](std::uint16_t to, const std::vector<Byte>& msg) {
        if (crashed[idx] || crashed[to]) {
          return;
        }
        if (drop && drop(idx, to, msg)) {
          return;
        }
        bus.push_back(Msg{idx, to, msg});
      };
      auto decide = [this, i](const cns::Decision& d) {
        value[i] += be64(d.request);
        decisions[i].push_back(d);
      };
      reps.push_back(std::make_unique<cns::PbftReplica>(
          committee, idx, ids[i].signer(), cfg, execute, send, decide));
    }
  }

  void pump() {
    while (!bus.empty()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      if (crashed[m.to]) {
        continue;
      }
      reps[m.to]->handle(now, m.from, m.bytes);
      if (duplicate) {
        reps[m.to]->handle(now, m.from, m.bytes);
      }
    }
  }

  // Deliver queued messages until `until` holds (or the bus is empty).
  void pump_until(const std::function<bool()>& until) {
    while (!bus.empty() && !until()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      if (!crashed[m.to]) {
        reps[m.to]->handle(now, m.from, m.bytes);
      }
    }
  }

  void submit_all(const std::vector<Byte>& req) {
    for (std::size_t i = 0; i < n; ++i) {
      if (!crashed[i]) {
        reps[i]->submit(now, req);
      }
    }
    pump();
  }

  void advance_and_tick(std::chrono::milliseconds dt) {
    now += dt;
    for (std::size_t i = 0; i < n; ++i) {
      if (!crashed[i]) {
        reps[i]->tick(now);
      }
    }
    pump();
  }
};

// Craft a signed message from a chosen member (used to drive a Byzantine leader).
std::vector<Byte> sign_preprepare(const Harness& h, std::uint16_t sender,
                                  std::uint64_t view, std::uint64_t seq,
                                  const std::vector<Byte>& request,
                                  const Digest256& result_digest) {
  cns::PrePrepare pp;
  pp.committee_number = h.committee.number;
  pp.committee_hash = tier::codec::committee_version_hash(h.committee);
  pp.view = view;
  pp.seq = seq;
  pp.sender_index = sender;
  pp.request = request;
  pp.req_digest = sha_req(request);
  pp.result_digest = result_digest;
  const std::vector<Byte> in = cns::pbft_signing_input(
      pp.committee_hash, view, seq, cns::MsgType::kPrePrepare, pp.req_digest,
      result_digest);
  const std::vector<Byte> s = h.ids[sender].signer().sign(in);
  std::copy(s.begin(), s.end(), pp.sig.begin());
  return cns::encode_preprepare(pp);
}

// Prepare for `sender`, signed by committee member `signer_idx` (equal to
// `sender` for a genuine message; differ to forge a bad signature).
std::vector<Byte> sign_prepare_as(const Harness& h, std::uint16_t sender,
                                  std::uint16_t signer_idx, std::uint64_t view,
                                  std::uint64_t seq, const Digest256& req_digest,
                                  const Digest256& result_digest) {
  cns::Prepare p;
  p.committee_number = h.committee.number;
  p.committee_hash = tier::codec::committee_version_hash(h.committee);
  p.view = view;
  p.seq = seq;
  p.sender_index = sender;
  p.req_digest = req_digest;
  p.result_digest = result_digest;
  const std::vector<Byte> in = cns::pbft_signing_input(
      p.committee_hash, view, seq, cns::MsgType::kPrepare, req_digest,
      result_digest);
  const std::vector<Byte> s = h.ids[signer_idx].signer().sign(in);
  std::copy(s.begin(), s.end(), p.sig.begin());
  return cns::encode_prepare(p);
}

std::vector<Byte> sign_prepare(const Harness& h, std::uint16_t sender,
                               std::uint64_t view, std::uint64_t seq,
                               const Digest256& req_digest,
                               const Digest256& result_digest) {
  return sign_prepare_as(h, sender, sender, view, seq, req_digest, result_digest);
}

// A genuine Commit from `sender` (both the PBFT commit signature and the result
// vote signed by that member's key).
std::vector<Byte> sign_commit(const Harness& h, std::uint16_t sender,
                              std::uint64_t view, std::uint64_t seq,
                              const Digest256& req_digest,
                              const Digest256& result_digest) {
  cns::Commit c;
  c.committee_number = h.committee.number;
  c.committee_hash = tier::codec::committee_version_hash(h.committee);
  c.view = view;
  c.seq = seq;
  c.sender_index = sender;
  c.req_digest = req_digest;
  c.result_digest = result_digest;
  const std::vector<Byte> in = cns::pbft_signing_input(
      c.committee_hash, view, seq, cns::MsgType::kCommit, req_digest,
      result_digest);
  const std::vector<Byte> s = h.ids[sender].signer().sign(in);
  std::copy(s.begin(), s.end(), c.sig.begin());
  c.result_vote_sig =
      tier::ledger::make_vote(h.ids[sender].signer(), h.committee, result_digest)
          .signature;
  return cns::encode_commit(c);
}

// --- tests -----------------------------------------------------------------

void test_codec_roundtrip() {
  Harness h(4);
  const std::vector<Byte> req = be64_bytes(7);
  const std::vector<Byte> enc = sign_preprepare(h, 0, 0, 1, req, result_of(0, 7));
  const std::optional<cns::PrePrepare> dec = cns::decode_preprepare(enc);
  check(dec.has_value(), "preprepare decodes");
  check(dec && dec->seq == 1 && dec->request == req, "preprepare fields");

  // Strict: trailing byte rejected.
  std::vector<Byte> bad = enc;
  bad.push_back(0);
  check(!cns::decode_preprepare(bad), "preprepare trailing byte rejected");

  // Wrong type peeked.
  const std::vector<Byte> pre =
      sign_prepare(h, 1, 0, 1, sha_req(req), result_of(0, 7));
  check(cns::peek_msg_type(pre) == cns::MsgType::kPrepare, "peek prepare type");
  check(!cns::decode_commit(pre), "prepare does not decode as commit");

  // Empty / junk.
  check(!cns::peek_msg_type(ByteSpan{}), "empty peek nullopt");
  const std::array<Byte, 2> junk{0xFF, 0xFF};
  check(!cns::peek_msg_type(ByteSpan(junk)), "junk peek nullopt");
}

void test_normal_case() {
  Harness h(4);
  h.submit_all(be64_bytes(5));
  bool all = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    all = all && h.reps[i]->last_committed_seq() == 1 &&
          h.decisions[i].size() == 1 && h.value[i] == 5;
  }
  check(all, "normal: all commit seq 1, value 5");

  // The shard certificate verifies under the committee, over the result digest.
  const cns::Decision& d0 = h.decisions[0].front();
  check(tier::ledger::verify_certificate(d0.certificate, h.committee),
        "normal: shard certificate verifies");
  check(d0.result_digest == result_of(0, 5), "normal: result digest");

  // A second request advances to seq 2.
  h.submit_all(be64_bytes(3));
  bool all2 = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    all2 = all2 && h.reps[i]->last_committed_seq() == 2 && h.value[i] == 8;
  }
  check(all2, "normal: all commit seq 2, value 8");
}

// A request that does not apply is never queued (it would keep the
// view-change timer running for nothing), and a duplicate is queued once.
void test_queue_admission() {
  Harness h(4);
  const std::vector<Byte> junk{1, 2, 3};
  for (std::size_t i = 0; i < h.n; ++i) {
    h.reps[i]->submit(h.now, junk);
  }
  bool empty = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    empty = empty && h.reps[i]->queued() == 0;
  }
  check(empty, "queue: an inapplicable request is not queued");
  h.advance_and_tick(std::chrono::milliseconds(500));
  check(h.reps[1]->view() == 0, "queue: no view change for an inapplicable request");

  h.crashed[0] = true;  // keep requests pending
  const std::vector<Byte> req = be64_bytes(1);
  h.reps[1]->submit(h.now, req);
  h.reps[1]->submit(h.now, req);
  check(h.reps[1]->queued() == 1, "queue: a duplicate is queued once");
}

// Under sustained load (the queue never empties) commits keep restarting the
// view-change deadline: an honest leader that makes progress is not replaced.
void test_progress_restarts_timer() {
  Harness h(4);
  for (std::uint64_t k = 1; k <= 3; ++k) {
    for (std::size_t i = 0; i < h.n; ++i) {
      h.reps[i]->submit(h.now, be64_bytes(k));
    }
  }
  // The first commit lands late in the first timeout window (100 ms)...
  h.now += std::chrono::milliseconds(90);
  h.pump_until([&] {
    for (std::size_t i = 0; i < h.n; ++i) {
      if (h.reps[i]->last_committed_seq() < 1) {
        return false;
      }
    }
    return true;
  });
  // ...so 60 ms later, past the original deadline, nobody times out.
  h.now += std::chrono::milliseconds(60);
  for (std::size_t i = 0; i < h.n; ++i) {
    h.reps[i]->tick(h.now);
  }
  bool same_view = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    same_view = same_view && h.reps[i]->view() == 0 && !h.reps[i]->awaiting_new_view();
  }
  check(same_view, "load: progress restarts the view-change timer");
  h.pump();
  bool all = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    all = all && h.reps[i]->last_committed_seq() == 3 && h.value[i] == 6;
  }
  check(all, "load: all three requests commit");
}

void test_leader_crash_recovery() {
  Harness h(4);
  // View 0 leader is member 0; crash it before it can propose.
  h.crashed[0] = true;
  h.submit_all(be64_bytes(9));
  bool none = true;
  for (std::size_t i = 1; i < h.n; ++i) {
    none = none && h.reps[i]->last_committed_seq() == 0;
  }
  check(none, "crash: nothing commits while leader is down");

  // Timer fires -> view change to view 1 (leader = member 1) -> commit.
  h.advance_and_tick(std::chrono::milliseconds(150));
  // One more tick cycle in case the new leader needed the collected views.
  h.pump();
  bool ok = true;
  for (std::size_t i = 1; i < h.n; ++i) {
    ok = ok && h.reps[i]->last_committed_seq() == 1 && h.value[i] == 9 &&
         h.reps[i]->view() >= 1;
  }
  check(ok, "crash: honest replicas recover and commit via view change");
  check(tier::ledger::verify_certificate(h.decisions[1].front().certificate,
                                         h.committee),
        "crash: recovered certificate verifies");
}

void test_carry_forward_safety() {
  Harness h(4);
  // Drop all COMMIT messages so replicas reach "prepared" but never commit.
  h.drop = [](std::uint16_t, std::uint16_t, ByteSpan msg) {
    return cns::peek_msg_type(msg) == cns::MsgType::kCommit;
  };
  h.submit_all(be64_bytes(11));
  bool prepared_none_committed = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    prepared_none_committed =
        prepared_none_committed && h.reps[i]->last_committed_seq() == 0;
  }
  check(prepared_none_committed, "carry: prepared but not committed");

  // Crash the view-0 leader and let commits flow again; a view change must
  // carry the prepared value (delta 11) forward and commit exactly it.
  h.crashed[0] = true;
  h.drop = nullptr;
  h.advance_and_tick(std::chrono::milliseconds(150));
  h.pump();
  bool ok = true;
  for (std::size_t i = 1; i < h.n; ++i) {
    ok = ok && h.reps[i]->last_committed_seq() == 1 && h.value[i] == 11 &&
         h.decisions[i].front().request == be64_bytes(11);
  }
  check(ok, "carry: the prepared value is the one that commits after view change");
}

void test_equivocation_safety() {
  Harness h(4);
  // Byzantine leader 0 proposes delta A=10 to members 1,2 and delta B=20 to
  // member 3, and prepares A toward members 1,2 to push A (and only A) to a
  // quorum. No two conflicting values may commit.
  const std::vector<Byte> reqA = be64_bytes(10);
  const std::vector<Byte> reqB = be64_bytes(20);
  const Digest256 resA = result_of(0, 10);
  const Digest256 resB = result_of(0, 20);

  h.reps[1]->handle(h.now, 0, sign_preprepare(h, 0, 0, 1, reqA, resA));
  h.reps[2]->handle(h.now, 0, sign_preprepare(h, 0, 0, 1, reqA, resA));
  h.reps[3]->handle(h.now, 0, sign_preprepare(h, 0, 0, 1, reqB, resB));
  h.pump();  // honest prepares cross-broadcast (B's prepare ignored by A holders)

  // Byzantine leader adds its own Prepare for A so {0,1,2} reaches quorum.
  const std::vector<Byte> prepA =
      sign_prepare(h, 0, 0, 1, sha_req(reqA), resA);
  h.reps[1]->handle(h.now, 0, prepA);
  h.reps[2]->handle(h.now, 0, prepA);
  h.pump();

  // A commits on 1 and 2; B commits nowhere.
  std::optional<Digest256> committed;
  bool consistent = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    for (const cns::Decision& d : h.decisions[i]) {
      if (!committed) {
        committed = d.result_digest;
      }
      consistent = consistent && d.result_digest == *committed;
    }
  }
  check(consistent, "equivocation: no two replicas commit different values");
  check(!committed || *committed == resA, "equivocation: only value A commits");
  check(h.reps[3]->last_committed_seq() == 0, "equivocation: B never commits");
}

// One Byzantine view-change claiming last_committed_seq = 2^64-1 must not decide
// the carried slot: the base is the highest seq more than a third of the weight
// vouches for. Member 0 (the view-0 leader) is the faulty one: silent, except a
// signed view-change to view 1 with the absurd claim, delivered first to the
// view-1 leader so that it is in the new view's set.
void test_carry_ignores_lone_high_claim() {
  Harness h(4);
  h.crashed[0] = true;
  h.submit_all(be64_bytes(9));

  cns::ViewChange vc;
  vc.committee_number = h.committee.number;
  vc.committee_hash = tier::codec::committee_version_hash(h.committee);
  vc.new_view = 1;
  vc.sender_index = 0;
  vc.last_committed_seq = std::numeric_limits<std::uint64_t>::max();
  vc.has_prepared = false;
  const std::vector<Byte> s = h.ids[0].signer().sign(cns::viewchange_signing_input(vc));
  std::copy(s.begin(), s.end(), vc.sig.begin());
  h.reps[1]->handle(h.now, 0, cns::encode_view_change(vc));

  // One timeout: view 1 must be installed and commit, not stall on the claim.
  h.advance_and_tick(std::chrono::milliseconds(150));
  bool ok = true;
  for (std::size_t i = 1; i < h.n; ++i) {
    ok = ok && h.reps[i]->last_committed_seq() == 1 && h.value[i] == 9 &&
         h.reps[i]->view() == 1;
  }
  check(ok, "carry: a lone 2^64-1 claim does not stall the new view");
}

// Canonical round-trip (encode(decode(x)) == x) and trailing-byte reject for the
// commit, view-change and new-view messages (preprepare/prepare are covered in
// test_codec_roundtrip).
void test_codec_all_messages() {
  Harness h(4);
  const Digest256 rd = sha_req(be64_bytes(1));
  const Digest256 res = result_of(0, 1);

  const std::vector<Byte> commit = sign_commit(h, 1, 0, 1, rd, res);
  const std::optional<cns::Commit> cdec = cns::decode_commit(commit);
  check(cdec && cns::encode_commit(*cdec) == commit, "commit round-trips");

  // Hand-built view-change carrying a prepared proof.
  cns::ViewChange vc;
  vc.committee_number = h.committee.number;
  vc.committee_hash = tier::codec::committee_version_hash(h.committee);
  vc.new_view = 1;
  vc.sender_index = 1;
  vc.last_committed_seq = 0;
  vc.has_prepared = true;
  vc.prepared.prepared_view = 0;
  vc.prepared.seq = 1;
  vc.prepared.request = be64_bytes(1);
  vc.prepared.req_digest = rd;
  vc.prepared.result_digest = res;
  cns::Signature sg{};
  sg.fill(0xAB);
  vc.prepared.prepares = {{0, sg}, {2, sg}};
  vc.sig = sg;
  const std::vector<Byte> vcb = cns::encode_view_change(vc);
  const std::optional<cns::ViewChange> vdec = cns::decode_view_change(vcb);
  check(vdec && cns::encode_view_change(*vdec) == vcb, "view-change round-trips");

  cns::NewView nv;
  nv.committee_number = h.committee.number;
  nv.committee_hash = vc.committee_hash;
  nv.new_view = 1;
  nv.sender_index = 1;
  nv.view_changes = {vc};
  nv.has_proposal = false;
  nv.sig = sg;
  const std::vector<Byte> nvb = cns::encode_new_view(nv);
  const std::optional<cns::NewView> ndec = cns::decode_new_view(nvb);
  check(ndec && cns::encode_new_view(*ndec) == nvb, "new-view round-trips");

  for (const std::vector<Byte>* enc : {&commit, &vcb, &nvb}) {
    std::vector<Byte> bad = *enc;
    bad.push_back(0);
    const bool rejected = !cns::decode_commit(bad) &&
                          !cns::decode_view_change(bad) &&
                          !cns::decode_new_view(bad);
    check(rejected, "trailing byte rejected across message decoders");
  }
}

// A forged signature (right structure, wrong signer) is ignored: it cannot push
// a value to quorum; only genuinely signed prepares/commits do.
void test_forged_signature() {
  Harness h(4);  // leader of view 0 is member 0; quorum is 3 of 4
  const std::vector<Byte> req = be64_bytes(5);
  const Digest256 rd = sha_req(req);
  const Digest256 res = result_of(0, 5);

  // Drive replica 1 directly (no pump) so we control exactly what it sees.
  h.reps[1]->handle(h.now, 0, sign_preprepare(h, 0, 0, 1, req, res));  // self-prepares (1)

  // Forged prepares claiming members 0 and 2, each signed by member 3's key.
  h.reps[1]->handle(h.now, 0, sign_prepare_as(h, 0, 3, 0, 1, rd, res));
  h.reps[1]->handle(h.now, 2, sign_prepare_as(h, 2, 3, 0, 1, rd, res));
  check(h.reps[1]->last_committed_seq() == 0, "forged prepares do not reach quorum");

  // Genuine prepares from 0 and 2 -> prepared; genuine commits -> committed.
  h.reps[1]->handle(h.now, 0, sign_prepare(h, 0, 0, 1, rd, res));
  h.reps[1]->handle(h.now, 2, sign_prepare(h, 2, 0, 1, rd, res));
  h.reps[1]->handle(h.now, 0, sign_commit(h, 0, 0, 1, rd, res));
  h.reps[1]->handle(h.now, 2, sign_commit(h, 2, 0, 1, rd, res));
  check(h.reps[1]->last_committed_seq() == 1 && h.value[1] == 5,
        "genuine quorum commits after forged ones ignored");
}

// Delivering every message twice must not double-apply or break the protocol.
void test_duplicate_delivery() {
  Harness h(4);
  h.duplicate = true;
  h.submit_all(be64_bytes(5));
  bool ok = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    ok = ok && h.reps[i]->last_committed_seq() == 1 &&
         h.decisions[i].size() == 1 && h.value[i] == 5;
  }
  check(ok, "duplicate delivery: exactly one commit, no double-apply");
}

// Normal-case commit at other committee sizes: k=1 (trivial) and k=7 (f=2).
void test_committee_sizes() {
  {
    Harness h(1);
    h.submit_all(be64_bytes(4));
    check(h.reps[0]->last_committed_seq() == 1 && h.value[0] == 4, "k=1 commits");
  }
  {
    Harness h(7);
    h.submit_all(be64_bytes(6));
    bool ok = true;
    for (std::size_t i = 0; i < h.n; ++i) {
      ok = ok && h.reps[i]->last_committed_seq() == 1 && h.value[i] == 6;
    }
    check(ok, "k=7 (f=2) commits on all replicas");
  }
}

}  // namespace

int main() {
  test_codec_roundtrip();
  test_codec_all_messages();
  test_normal_case();
  test_queue_admission();
  test_progress_restarts_timer();
  test_leader_crash_recovery();
  test_carry_forward_safety();
  test_carry_ignores_lone_high_claim();
  test_equivocation_safety();
  test_forged_signature();
  test_duplicate_delivery();
  test_committee_sizes();
  if (g_failures == 0) {
    std::puts("all pbft (M2) tests passed");
  }
  return g_failures == 0 ? 0 : 1;
}
