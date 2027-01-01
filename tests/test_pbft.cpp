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
#include "tier/net/framing.hpp"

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
// delta (any bytes after it are padding, for a large request); the certified
// result commitment is sha256(BE(new_value)).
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
        if (req.size() < 8) {
          return std::nullopt;
        }
        return result_of(value[i], be64(req.first(8)));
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
        value[i] += be64(ByteSpan(d.request.data(), 8));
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
// the carried slot: a committed seq counts only with its commit proof, and this
// one has none. Member 0 (the view-0 leader) is the faulty one: silent, except a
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
  nv.view_changes[0].prepared.prepares.clear();
  nv.has_carry = true;
  nv.carry = vc.prepared;
  nv.sig = sg;
  const std::vector<Byte> nvb = cns::encode_new_view(nv);
  const std::optional<cns::NewView> ndec = cns::decode_new_view(nvb);
  check(ndec && cns::encode_new_view(*ndec) == nvb && ndec->has_carry &&
            ndec->carry.prepares.size() == 2,
        "new-view round-trips");

  cns::CarriedRequest cr;
  cr.committee_number = h.committee.number;
  cr.committee_hash = vc.committee_hash;
  cr.new_view = 1;
  cr.request = be64_bytes(1);
  const std::vector<Byte> crb = cns::encode_carried_request(cr);
  const std::optional<cns::CarriedRequest> crdec = cns::decode_carried_request(crb);
  check(cns::peek_msg_type(crb) == cns::MsgType::kCarriedRequest && crdec &&
            cns::encode_carried_request(*crdec) == crb,
        "carried request round-trips");

  for (const std::vector<Byte>* enc : {&commit, &vcb, &nvb, &crb}) {
    std::vector<Byte> bad = *enc;
    bad.push_back(0);
    const bool rejected = !cns::decode_commit(bad) &&
                          !cns::decode_view_change(bad) &&
                          !cns::decode_new_view(bad) &&
                          !cns::decode_carried_request(bad);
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

// Over the real transport a PBFT message travels as [shard_message][kind]
// [pbft message] in one frame of at most net::framing::kMaxFrameLen bytes; the
// sender drops a larger one. A harness filter doing the same, which counts the
// drops and the largest message.
struct FrameBound {
  std::size_t dropped = 0;
  std::size_t largest = 0;
  std::size_t largest_new_view = 0;
  bool over(ByteSpan msg) {
    const std::size_t framed = msg.size() + cns::kShardFraming;
    largest = std::max(largest, framed);
    if (cns::peek_msg_type(msg) == cns::MsgType::kNewView) {
      largest_new_view = std::max(largest_new_view, framed);
    }
    if (framed > tier::net::framing::kMaxFrameLen) {
      ++dropped;
      return true;
    }
    return false;
  }
};

// A large request (up to kMaxRequestBytes) prepared when the leader fails:
// the view change must install a new leader and commit it, whatever the
// committee's size.
// With `leader_unaware`, the request reaches only the failing leader, and its
// PrePrepare never reaches the next one: that leader learns the bytes from a
// CarriedRequest alone. With `after_commit`, a small request commits first, so
// every view-change carries a commit proof and the NewView the base proof.
void test_view_change_large_request(std::size_t members, std::size_t request_bytes,
                                    bool leader_unaware = false, bool after_commit = false) {
  Harness h(members);
  FrameBound frame;
  const std::uint64_t first = after_commit ? 1 : 0;
  if (after_commit) {
    h.drop = [&](std::uint16_t, std::uint16_t, ByteSpan msg) { return frame.over(msg); };
    h.submit_all(be64_bytes(1));
  }
  std::vector<Byte> req = be64_bytes(7);
  req.resize(request_bytes, 0xAB);
  // Commits dropped: the replicas prepare the request, none commits it.
  h.drop = [&](std::uint16_t, std::uint16_t to, ByteSpan msg) {
    const auto type = cns::peek_msg_type(msg);
    return type == cns::MsgType::kCommit ||
           (leader_unaware && to == 1 && type == cns::MsgType::kPrePrepare) || frame.over(msg);
  };
  if (leader_unaware) {
    h.reps[0]->submit(h.now, req);
    h.pump();
  } else {
    h.submit_all(req);
  }
  // Prepared: nothing was lost to the frame bound before the leader failed.
  bool prepared = frame.dropped == 0 && (!leader_unaware || h.reps[1]->queued() == 0);
  for (std::size_t i = 0; i < h.n; ++i) {
    prepared = prepared && h.reps[i]->last_committed_seq() == first;
  }
  // The leader fails; the transport's frame bound stays. Several timeouts,
  // should a view change fail and move on to the next leader.
  h.crashed[0] = true;
  h.drop = [&](std::uint16_t, std::uint16_t, ByteSpan msg) { return frame.over(msg); };
  for (int t = 0; t < 10; ++t) {
    h.advance_and_tick(std::chrono::milliseconds(1000));
  }
  bool ok = true;
  std::uint64_t view = 0;
  for (std::size_t i = 1; i < h.n; ++i) {
    ok = ok && h.reps[i]->last_committed_seq() == first + 1 && h.value[i] == 7 + first &&
         h.decisions[i].back().request == req;
    view = std::max(view, h.reps[i]->view());
  }
  std::printf("view change, %zu members, request %zu bytes%s%s: %s (view %llu, largest message "
              "%zu bytes, NewView %zu bytes, %zu over the frame)\n",
              members, request_bytes, leader_unaware ? ", next leader never saw it" : "",
              after_commit ? ", after a commit" : "",
              ok ? "committed" : "STUCK", static_cast<unsigned long long>(view), frame.largest,
              frame.largest_new_view, frame.dropped);
  check(prepared, "large request: prepared before the leader fails");
  check(ok, "large request: committed after the leader fails");
}

// No failure: a request of `request_bytes`, then a small one. One within
// kMaxRequestBytes commits; a larger one is not queued (its PrePrepare would
// not fit a frame, and a queued request no leader can propose would stall the
// shard) - the small one commits either way.
void test_large_request_no_failure(std::size_t members, std::size_t request_bytes) {
  Harness h(members);
  FrameBound frame;
  h.drop = [&](std::uint16_t, std::uint16_t, ByteSpan msg) { return frame.over(msg); };
  std::vector<Byte> req = be64_bytes(7);
  req.resize(request_bytes, 0xAB);
  h.submit_all(req);
  const bool fits = request_bytes <= cns::kMaxRequestBytes;
  bool queued = true;
  for (std::size_t i = 0; i < h.n; ++i) {
    queued = queued && (h.reps[i]->queued() > 0 || h.reps[i]->last_committed_seq() > 0);
  }
  for (int t = 0; t < 5; ++t) {
    h.advance_and_tick(std::chrono::milliseconds(1000));
  }
  h.submit_all(be64_bytes(1));
  for (int t = 0; t < 5; ++t) {
    h.advance_and_tick(std::chrono::milliseconds(1000));
  }
  const std::uint64_t want_seq = fits ? 2 : 1;
  const std::uint64_t want_value = fits ? 8 : 1;
  bool ok = frame.dropped == 0 && queued == fits;
  for (std::size_t i = 0; i < h.n; ++i) {
    ok = ok && h.reps[i]->last_committed_seq() == want_seq && h.value[i] == want_value &&
         h.reps[i]->view() == 0;
  }
  std::printf("no failure, %zu members, request %zu bytes (bound %zu): %s (seq %llu, view %llu, "
              "largest message %zu bytes, %zu over the frame)\n",
              members, request_bytes, cns::kMaxRequestBytes,
              ok ? (fits ? "committed" : "refused, the next one committed") : "WRONG",
              static_cast<unsigned long long>(h.reps[1]->last_committed_seq()),
              static_cast<unsigned long long>(h.reps[1]->view()), frame.largest, frame.dropped);
  check(ok, fits ? "a request within the bound and the next one commit"
                 : "a request past the bound is refused; the next one commits");
}

// A signed view-change from `sender` to view 1, claiming `claim` (if any).
cns::ViewChange signed_view_change(const Harness& h, std::uint16_t sender,
                                   const std::optional<cns::PreparedProof>& claim) {
  cns::ViewChange vc;
  vc.committee_number = h.committee.number;
  vc.committee_hash = tier::codec::committee_version_hash(h.committee);
  vc.new_view = 1;
  vc.sender_index = sender;
  vc.last_committed_seq = 0;
  vc.has_prepared = claim.has_value();
  if (claim) {
    vc.prepared = *claim;
    vc.prepared.prepares.clear();  // the claim, as a NewView carries it
  }
  const std::vector<Byte> s = h.ids[sender].signer().sign(cns::viewchange_signing_input(vc));
  std::copy(s.begin(), s.end(), vc.sig.begin());
  return vc;
}

// A NewView for view 1 by its leader (member 1), signed.
std::vector<Byte> signed_new_view(const Harness& h, std::vector<cns::ViewChange> vcs,
                                  const std::optional<cns::PreparedProof>& carry) {
  cns::NewView nv;
  nv.committee_number = h.committee.number;
  nv.committee_hash = tier::codec::committee_version_hash(h.committee);
  nv.new_view = 1;
  nv.sender_index = 1;
  nv.view_changes = std::move(vcs);
  nv.has_carry = carry.has_value();
  if (carry) {
    nv.carry = *carry;
  }
  const std::vector<Byte> s = h.ids[1].signer().sign(cns::newview_signing_input(nv));
  std::copy(s.begin(), s.end(), nv.sig.begin());
  return cns::encode_new_view(nv);
}

// A NewView names the value it carries by the proof of its highest claim, and
// the new leader then proposes it in an ordinary PrePrepare. A faulty new
// leader must not drop the carried value (no proof, or a proof of another
// value), nor propose another value once the view carries one.
void test_new_view_carry_enforced() {
  Harness h(4);
  const std::vector<Byte> req_a = be64_bytes(11);
  const std::vector<Byte> req_b = be64_bytes(22);
  const Digest256 res_a = result_of(0, 11);
  const Digest256 res_b = result_of(0, 22);
  // Value A prepared in view 0 by members 0, 1, 2 (a quorum).
  cns::PreparedProof proof;
  proof.prepared_view = 0;
  proof.seq = 1;
  proof.req_digest = sha_req(req_a);
  proof.result_digest = res_a;
  for (std::uint16_t m = 0; m < 3; ++m) {
    const auto enc = sign_prepare(h, m, 0, 1, proof.req_digest, res_a);
    proof.prepares.emplace_back(m, cns::decode_prepare(enc)->sig);
  }
  // Another value's "proof": B, with signatures over A (not valid for B).
  cns::PreparedProof fake = proof;
  fake.req_digest = sha_req(req_b);
  fake.result_digest = res_b;
  const std::vector<cns::ViewChange> vcs = {signed_view_change(h, 1, proof),
                                            signed_view_change(h, 2, proof),
                                            signed_view_change(h, 3, std::nullopt)};
  auto& r3 = *h.reps[3];
  const auto sent_by_3 = [&] {
    std::size_t k = 0;
    for (const auto& m : h.bus) {
      k += m.from == 3 ? 1U : 0U;
    }
    h.bus.clear();
    return k;
  };

  r3.handle(h.now, 1, signed_new_view(h, vcs, std::nullopt));
  check(r3.view() == 0, "new view: a claimed value without its proof is refused");
  std::vector<cns::ViewChange> lied = vcs;
  lied[0] = signed_view_change(h, 1, fake);
  r3.handle(h.now, 1, signed_new_view(h, lied, fake));
  check(r3.view() == 0, "new view: a proof that does not verify is refused");
  r3.handle(h.now, 1, signed_new_view(h, vcs, fake));
  check(r3.view() == 0, "new view: a proof of another value than the highest claim is refused");
  cns::PreparedProof short_proof = proof;
  short_proof.prepares.pop_back();
  r3.handle(h.now, 1, signed_new_view(h, vcs, short_proof));
  check(r3.view() == 0, "new view: a proof short of a quorum is refused");

  r3.handle(h.now, 1, signed_new_view(h, vcs, proof));
  check(r3.view() == 1 && !r3.awaiting_new_view(), "new view: the proven carry installs view 1");
  (void)sent_by_3();
  r3.handle(h.now, 1, sign_preprepare(h, 1, 1, 1, req_b, res_b));
  check(sent_by_3() == 0, "new view: a proposal of another value is not prepared");
  r3.handle(h.now, 1, sign_preprepare(h, 1, 1, 1, req_a, res_a));
  check(sent_by_3() > 0, "new view: the carried value is prepared");
}

// The audit's fork, n = 4: A (member 0, the view-0 leader) commits V at seq 1;
// B (member 2) only prepared V; C (member 3) saw nothing; D (member 1) is
// faulty and leads view 1. D's NewView takes the view-changes of A, C and its
// own, which lies "committed 0". Were the committed seq taken from claims
// alone (more than a third vouching), the carried slot would be 1 again, free,
// and D's other value V' would commit at seq 1 on B and C. A committed seq now
// rests on a commit proof: that NewView is refused, the one with A's proof
// carries slot 2, and B, holding V, decides V at seq 1 from that proof. C,
// behind the carried slot, stays out of view 1 (it takes no proposal for
// seq 1). And a NewView replayed in the installed view starts nothing: one
// Prepare per view and slot (audit N2).
void test_committed_claim_needs_proof() {
  Harness h(4);
  const std::uint16_t a = 0;
  const std::uint16_t d = 1;
  const std::uint16_t b = 2;
  const std::uint16_t c = 3;
  bool view0 = true;
  std::vector<Harness::Msg> to_d;  // what the honest send D (who is silent)
  h.drop = [&](std::uint16_t from, std::uint16_t to, ByteSpan msg) {
    if (from == d) {
      return true;
    }
    if (to == d) {
      to_d.push_back(Harness::Msg{from, to, std::vector<Byte>(msg.begin(), msg.end())});
      return true;
    }
    return view0 && (to == c || (to == b && cns::peek_msg_type(msg) == cns::MsgType::kCommit));
  };
  const std::vector<Byte> v = be64_bytes(5);
  const Digest256 res_v = result_of(0, 5);
  h.reps[a]->submit(h.now, v);
  h.pump();
  for (const std::uint16_t r : {a, b}) {
    h.reps[r]->handle(h.now, d, sign_prepare(h, d, 0, 1, sha_req(v), res_v));
  }
  h.pump();
  h.reps[a]->handle(h.now, d, sign_commit(h, d, 0, 1, sha_req(v), res_v));
  h.pump();
  check(h.reps[a]->last_committed_seq() == 1 && h.reps[b]->last_committed_seq() == 0 &&
            h.reps[c]->last_committed_seq() == 0,
        "fork setup: A committed V at seq 1, B and C did not");

  // View change to view 1: B times out; D's lying view-change joins A and C.
  view0 = false;
  h.advance_and_tick(std::chrono::milliseconds(150));
  cns::ViewChange lie;
  lie.committee_number = h.committee.number;
  lie.committee_hash = tier::codec::committee_version_hash(h.committee);
  lie.new_view = 1;
  lie.sender_index = d;
  const std::vector<Byte> ls = h.ids[d].signer().sign(cns::viewchange_signing_input(lie));
  std::copy(ls.begin(), ls.end(), lie.sig.begin());
  for (const std::uint16_t r : {a, b, c}) {
    h.reps[r]->handle(h.now, d, cns::encode_view_change(lie));
  }
  h.pump();
  std::optional<cns::ViewChange> vc_a;
  std::optional<cns::ViewChange> vc_c;
  for (const auto& m : to_d) {
    if (cns::peek_msg_type(ByteSpan(m.bytes.data(), m.bytes.size())) != cns::MsgType::kViewChange) {
      continue;
    }
    auto vc = cns::decode_view_change(ByteSpan(m.bytes.data(), m.bytes.size()));
    if (vc && vc->sender_index == a) {
      vc_a = vc;
    } else if (vc && vc->sender_index == c) {
      vc_c = vc;
    }
  }
  check(vc_a.has_value() && vc_c.has_value() && vc_a->last_committed_seq == 1 &&
            !vc_a->committed.commits.empty(),
        "fork setup: A (with its commit proof) and C voted for view 1");
  if (!vc_a || !vc_c) {
    return;
  }
  const cns::CommitProof a_proof = vc_a->committed;
  const auto new_view = [&](bool with_base) {
    cns::NewView nv;
    nv.committee_number = h.committee.number;
    nv.committee_hash = tier::codec::committee_version_hash(h.committee);
    nv.new_view = 1;
    nv.sender_index = d;
    nv.view_changes = {*vc_a, *vc_c, lie};
    for (auto& x : nv.view_changes) {
      x.committed.commits.clear();
    }
    nv.has_base = with_base;
    if (with_base) {
      nv.base = a_proof;
    }
    const std::vector<Byte> sig = h.ids[d].signer().sign(cns::newview_signing_input(nv));
    std::copy(sig.begin(), sig.end(), nv.sig.begin());
    return cns::encode_new_view(nv);
  };
  // D drives V' at seq 1 in view 1: its PrePrepare, Prepare and Commit.
  const std::vector<Byte> v2 = be64_bytes(6);
  const Digest256 res_v2 = result_of(0, 6);
  const auto push_v2 = [&] {
    for (const std::uint16_t r : {b, c}) {
      h.reps[r]->handle(h.now, d, sign_preprepare(h, d, 1, 1, v2, res_v2));
    }
    h.pump();
    for (const std::uint16_t r : {b, c}) {
      h.reps[r]->handle(h.now, d, sign_prepare(h, d, 1, 1, sha_req(v2), res_v2));
    }
    h.pump();
    for (const std::uint16_t r : {b, c}) {
      h.reps[r]->handle(h.now, d, sign_commit(h, d, 1, 1, sha_req(v2), res_v2));
    }
    h.pump();
  };
  const auto agreed = [&] {
    for (std::size_t i = 0; i < h.n; ++i) {
      for (const cns::Decision& x : h.decisions[i]) {
        if (x.seq == 1 && x.request != v) {
          return false;
        }
      }
    }
    return true;
  };

  for (const std::uint16_t r : {a, b, c}) {
    h.reps[r]->handle(h.now, d, new_view(false));
  }
  h.pump();
  check(h.reps[b]->awaiting_new_view() && h.reps[c]->awaiting_new_view(),
        "fork: a NewView without the proof of the highest committed seq is refused");
  push_v2();
  check(agreed(), "fork: V' does not commit at seq 1 beside A's V");

  for (const std::uint16_t r : {a, b, c}) {
    h.reps[r]->handle(h.now, d, new_view(true));
  }
  h.pump();
  check(h.reps[b]->last_committed_seq() == 1 && h.decisions[b].back().request == v &&
            !h.reps[b]->awaiting_new_view() && h.reps[b]->view() == 1,
        "fork: B decides V from A's proof and takes part in view 1 at seq 2");
  check(h.reps[c]->last_committed_seq() == 0 && h.reps[c]->awaiting_new_view(),
        "fork: C, behind the carried slot, stays out of view 1");
  push_v2();
  check(agreed(), "fork: V' does not commit at seq 1 after the view installs");

  // Audit N2: B prepares D's X at seq 2; a replayed NewView must not let D get
  // a second Prepare from B in view 1 for another value Y.
  const auto prepares_by_b = [&] {
    std::size_t k = 0;
    for (const auto& m : to_d) {
      if (m.from != b ||
          cns::peek_msg_type(ByteSpan(m.bytes.data(), m.bytes.size())) != cns::MsgType::kPrepare) {
        continue;
      }
      const auto p = cns::decode_prepare(ByteSpan(m.bytes.data(), m.bytes.size()));
      k += (p && p->view == 1 && p->seq == 2) ? 1U : 0U;
    }
    return k;
  };
  h.reps[b]->handle(h.now, d, sign_preprepare(h, d, 1, 2, be64_bytes(7), result_of(5, 7)));
  h.pump();
  check(prepares_by_b() == 1, "replay: B prepares the first proposal at seq 2");
  h.reps[b]->handle(h.now, d, new_view(true));
  h.reps[b]->handle(h.now, d, sign_preprepare(h, d, 1, 2, be64_bytes(8), result_of(5, 8)));
  h.pump();
  check(prepares_by_b() == 1, "replay: a replayed NewView gets no second Prepare in the view");
}

}  // namespace

// C2: the prepared value is on record before the Commit goes out, and the
// record round-trips its encoding.
void test_prepared_persisted() {
  Harness h(4);
  std::vector<cns::PersistedVotes> kept;
  h.reps[1]->set_persistence(
      [&](const cns::PersistedVotes& v) {
        kept.push_back(v);
        return true;
      },
      std::nullopt);
  const std::vector<Byte> req = be64_bytes(5);
  const Digest256 rd = sha_req(req);
  const Digest256 res = result_of(0, 5);
  h.reps[1]->handle(h.now, 0, sign_preprepare(h, 0, 0, 1, req, res));
  check(!kept.empty() && kept.back().vote_view == 0 && kept.back().vote_seq == 1 &&
            !kept.back().prepared,
        "the Prepare's (view, seq) is kept before it is sent");
  h.reps[1]->handle(h.now, 0, sign_prepare(h, 0, 0, 1, rd, res));
  h.reps[1]->handle(h.now, 2, sign_prepare(h, 2, 0, 1, rd, res));
  check(!kept.empty() && kept.back().prepared && kept.back().prepared->seq == 1 &&
            kept.back().prepared_request == req,
        "the prepared certificate and request are kept before the Commit");
  if (!kept.empty()) {
    const auto enc = cns::encode_persisted_votes(kept.back());
    const auto dec = cns::decode_persisted_votes(ByteSpan(enc.data(), enc.size()));
    check(dec && cns::encode_persisted_votes(*dec) == enc && dec->prepared_request == req,
          "the record round-trips");
  }
  // A replica restarted into a later view than the one it came up in waits for
  // that view's NewView. With nothing arriving (an idle shard, or a leader that
  // is gone), its own timer must still move it on: tick arms it, no message
  // needed.
  {
    Harness r(4);
    cns::PersistedVotes before_restart;
    before_restart.view = 3;
    r.reps[1]->set_persistence([](const cns::PersistedVotes&) { return true; }, before_restart);
    r.bus.clear();
    r.reps[1]->tick(r.now);
    r.now += std::chrono::seconds(10);  // well past the (backed-off) view-change timeout
    r.reps[1]->tick(r.now);
    bool moved_on = false;
    for (const auto& m : r.bus) {
      if (m.from == 1) {
        if (const auto vc = cns::decode_view_change(ByteSpan(m.bytes.data(), m.bytes.size()))) {
          moved_on = moved_on || vc->new_view == 4;
        }
      }
    }
    check(moved_on, "a replica restarted into a later view and left alone asks for the next one");
  }
  // A write that fails withholds the message.
  Harness g(4);
  g.reps[1]->set_persistence([](const cns::PersistedVotes&) { return false; }, std::nullopt);
  g.reps[1]->handle(g.now, 0, sign_preprepare(g, 0, 0, 1, req, res));
  bool sent = false;
  for (const auto& m : g.bus) {
    sent = sent || m.from == 1;
  }
  check(!sent, "nothing is sent when the record cannot be written");
}

// C5: a faulty member naming many future views (view-changes, Prepares and
// Commits, all validly signed) cannot grow what a replica holds: one
// view-change per sender, and Prepares/Commits for its view and the next only.
void test_future_views_bounded() {
  Harness h(4);
  const Digest256 rd = sha_req(be64_bytes(1));
  const Digest256 res = result_of(0, 1);
  for (std::uint64_t v = 1; v <= 500; ++v) {
    cns::ViewChange vc;
    vc.committee_number = h.committee.number;
    vc.committee_hash = tier::codec::committee_version_hash(h.committee);
    vc.new_view = v;
    vc.sender_index = 3;
    const std::vector<Byte> s = h.ids[3].signer().sign(cns::viewchange_signing_input(vc));
    std::copy(s.begin(), s.end(), vc.sig.begin());
    h.reps[1]->handle(h.now, 3, cns::encode_view_change(vc));
    h.reps[1]->handle(h.now, 3, sign_prepare(h, 3, v, 1, rd, res));
    h.reps[1]->handle(h.now, 3, sign_commit(h, 3, v, 1, rd, res));
  }
  check(h.reps[1]->held_messages() <= 3,
        "future views from one member: one view-change, Prepares/Commits only near our view");
  // An older view-change from the same member after a later one is not taken.
  cns::ViewChange old;
  old.committee_number = h.committee.number;
  old.committee_hash = tier::codec::committee_version_hash(h.committee);
  old.new_view = 2;
  old.sender_index = 3;
  const std::vector<Byte> os = h.ids[3].signer().sign(cns::viewchange_signing_input(old));
  std::copy(os.begin(), os.end(), old.sig.begin());
  const std::size_t before = h.reps[1]->held_messages();
  h.reps[1]->handle(h.now, 3, cns::encode_view_change(old));
  check(h.reps[1]->held_messages() == before, "an older view-change after a later one is dropped");
  // The committee still works.
  h.submit_all(be64_bytes(1));
  check(h.reps[0]->last_committed_seq() == 1, "the committee still commits");
}

int main() {
  (void)std::setvbuf(stdout, nullptr, _IOLBF, 0);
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
  test_new_view_carry_enforced();
  test_committed_claim_needs_proof();
  test_future_views_bounded();
  test_prepared_persisted();
  // A view change with large requests, the committee small to its largest:
  // the bound on a request must not depend on the number of validators.
  struct LargeRun {
    std::size_t members;
    std::size_t request_bytes;
    bool leader_unaware;
    bool after_commit;
  };
  const std::vector<LargeRun> large = {
      {4, 17000, false, false},
      {4, cns::kMaxRequestBytes, false, false},
      {7, cns::kMaxRequestBytes, false, false},
      {16, cns::kMaxRequestBytes, false, false},
      {cns::kMaxShardMembers, cns::kMaxRequestBytes, false, false},
      {4, cns::kMaxRequestBytes, true, false},
      {7, cns::kMaxRequestBytes, true, false},
      {4, cns::kMaxRequestBytes, false, true},
      {cns::kMaxShardMembers, cns::kMaxRequestBytes, false, true}};
  for (std::size_t i = 0; i < large.size(); ++i) {
    std::printf("[%zu/%zu] ", i + 1, large.size());
    test_view_change_large_request(large[i].members, large[i].request_bytes,
                                   large[i].leader_unaware, large[i].after_commit);
  }
  const std::vector<std::size_t> near_max = {cns::kMaxRequestBytes, cns::kMaxRequestBytes + 1,
                                             std::size_t{64} * 1024};
  for (std::size_t i = 0; i < near_max.size(); ++i) {
    std::printf("[%zu/%zu] ", i + 1, near_max.size());
    test_large_request_no_failure(4, near_max[i]);
  }
  if (g_failures == 0) {
    std::puts("all pbft (M2) tests passed");
  }
  return g_failures == 0 ? 0 : 1;
}
