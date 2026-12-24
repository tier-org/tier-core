// The node's shard wiring (apps/node/src/shard_service), driven over an in-memory
// bus of ShardService instances - no libs/net. Verifies the control-message
// envelope and index<->PeerId mapping, that a committee reaches consensus on
// multisig requests submitted through the service, that the MultisigAuthority
// then authorizes the exact transfer the shard authorized (and refuses others),
// that execution runs with no client (a validator submits the transfer, every
// validator reports the commit, the proposal executes on every replica), that
// queries are answered, and that a partitioned replica catches up through the
// service's own tick-driven sync.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <map>
#include <memory>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/core/control.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/multisig/multisig.hpp"

#include "../apps/node/src/shard_service.hpp"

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
using tier::codec::Owner;
using tier::core::PeerId;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using tier::crypto::NodeIdentity;
namespace ms = tier::modules::multisig;
using tier::node::ShardService;

PeerId peer_of(const Ed25519PublicKey& key) {
  const Digest256 h = tier::crypto::sha256(ByteSpan(key.data(), key.size()));
  PeerId p{};
  std::copy(h.begin(), h.end(), p.begin());
  return p;
}

struct Net {
  std::size_t n;
  std::vector<NodeIdentity> validators;  // sorted; index-aligned to committee
  tier::codec::CommitteeVersion committee;
  std::vector<std::unique_ptr<ShardService>> svcs;
  std::map<PeerId, std::size_t> svc_of_peer;
  struct Msg {
    PeerId to;
    PeerId from;
    std::vector<Byte> bytes;
  };
  std::deque<Msg> bus;
  int down = -1;
  ShardService::Clock::time_point now;

  Net(std::size_t members_n, std::uint16_t threshold,
      const std::vector<Ed25519PublicKey>& member_pubs, std::uint64_t genesis = 1000)
      : n(members_n), now(ShardService::Clock::now()) {
    for (std::size_t i = 0; i < n; ++i) {
      validators.push_back(NodeIdentity::generate());
    }
    std::sort(validators.begin(), validators.end(),
              [](const NodeIdentity& a, const NodeIdentity& b) {
                return a.public_key() < b.public_key();
              });
    committee.network_id =
        tier::crypto::sha256(ByteSpan(reinterpret_cast<const Byte*>("svc"), 3));
    committee.number = 0;
    for (const auto& v : validators) {
      committee.members.push_back({v.public_key(), 1});
    }
    for (std::size_t i = 0; i < n; ++i) {
      const PeerId self = peer_of(validators[i].public_key());
      auto send = [this, self](const PeerId& to, const std::vector<Byte>& bytes) {
        bus.push_back(Msg{to, self, bytes});
      };
      std::string err;
      Digest256 salt{};
      salt.fill(0x5A);  // any fixed creation salt (no genesis MDA to match here)
      ms::SignerConfig signers;
      signers.threshold = threshold;
      signers.members = member_pubs;
      auto svc = ShardService::create(committee, validators[i], signers, salt,
                                      {ms::GenesisCoin{0, 0, genesis}}, "", send, &err);
      if (!svc) {
        std::fprintf(stderr, "create failed: %s\n", err.c_str());
      }
      svc_of_peer[self] = i;
      svcs.push_back(std::move(svc));
    }
  }

  void pump() {
    while (!bus.empty()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      const std::size_t to = svc_of_peer[m.to];
      if (down >= 0 &&
          (static_cast<int>(to) == down ||
           static_cast<int>(svc_of_peer[m.from]) == down)) {
        continue;
      }
      svcs[to]->handle(now, m.from, ByteSpan(m.bytes.data(), m.bytes.size()));
    }
  }

  void submit_all(const std::vector<Byte>& req) {
    for (std::size_t i = 0; i < n; ++i) {
      if (down >= 0 && static_cast<int>(i) == down) {
        continue;
      }
      svcs[i]->submit(now, ByteSpan(req.data(), req.size()));
    }
    pump();
  }

  // The payment committee (the same validators) certifies a transfer.
  std::pair<tier::codec::TransferBody, tier::codec::Certificate> commit(
      const tier::ledger::Transfer& t) const {
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    std::vector<tier::codec::Vote> votes;
    for (const auto& v : validators) {
      votes.push_back(tier::ledger::make_vote(v.signer(), committee, tx));
    }
    return {t.body, *tier::ledger::assemble_certificate(votes, committee, tx)};
  }

  void tick_all() {
    for (std::size_t i = 0; i < n; ++i) {
      if (down >= 0 && static_cast<int>(i) == down) {
        continue;
      }
      svcs[i]->tick(now);
    }
    pump();
  }
};

// The 3 multisig members (threshold 2) shared by the tests, and their signed
// requests (nonces counted per member).
struct Members {
  std::vector<NodeIdentity> ids;
  std::vector<Ed25519PublicKey> pubs;
  std::map<std::uint16_t, std::uint64_t> nonce;
  Members() {
    for (int i = 0; i < 3; ++i) {
      ids.push_back(NodeIdentity::generate());
      pubs.push_back(ids.back().public_key());
    }
  }
  std::vector<Byte> req(const Digest256& mda, std::uint16_t member, std::uint8_t op,
                        const std::vector<Byte>& body) {
    const std::uint64_t n = nonce[member]++;
    const Digest256 d =
        ms::request_digest(mda, op, 0, member, n, ByteSpan(body.data(), body.size()));
    const auto sig = ids[member].signer().sign(ByteSpan(d.data(), d.size()));
    return ms::encode_signed(op, 0, member, n, ByteSpan(body.data(), body.size()),
                             ByteSpan(sig.data(), sig.size()));
  }
};

ms::PayOutput pay(Byte tag, std::uint64_t amount) {
  Ed25519PublicKey hint{};
  hint.fill(tag);
  ms::PayOutput o;
  o.owner.kind = tier::codec::kOwnerKindSingleKey;
  o.owner.id = tier::crypto::sha256(ByteSpan(hint.data(), hint.size()));
  o.amount = amount;
  o.hint = hint;
  return o;
}

std::vector<Byte> create_body(const std::vector<ms::PayOutput>& outs) {
  ms::CreateSpend cs;
  cs.outputs = outs;
  cs.open = true;
  return ms::encode_create_spend(cs);
}

// Proposal 1 (create + second vote) through the services: it is approved and
// its transfer authorized on every replica.
void approve_one(Net& net, Members& m, const std::vector<ms::PayOutput>& outs) {
  const Digest256 mda = net.svcs[0]->mda();
  net.submit_all(m.req(mda, 0, ms::kOpCreate, create_body(outs)));
  const auto p = ms::read_proposal(net.svcs[0]->state(), 1);
  net.submit_all(m.req(mda, 1, ms::kOpVote, ms::encode_vote(1, true, p ? p->digest : Digest256{})));
}

Digest256 some_tx(Byte tag) {
  Digest256 h{};
  h.fill(tag);
  return h;
}

void test_consensus_and_authority() {
  Members m;
  Net net(4, 2, m.pubs);
  const Digest256 mda = net.svcs[0]->mda();
  approve_one(net, m, {pay(0x01, 10)});

  bool all_ok = true;
  for (std::size_t i = 0; i < net.n; ++i) {
    all_ok = all_ok && net.svcs[i]->last_committed_seq() == 2;
    const auto p = ms::read_proposal(net.svcs[i]->state(), 1);
    all_ok = all_ok && p && p->status == ms::Status::executing;
    const auto txs = ms::read_txs(net.svcs[i]->state(), Digest256{}, 10);
    all_ok = all_ok && txs.size() == 1;
    if (txs.size() != 1) {
      continue;
    }
    const Owner mod_owner{tier::codec::kOwnerKindModule, mda};
    all_ok = all_ok && net.svcs[i]->authority().authorizes(mod_owner, txs[0].tx_hash);
    all_ok = all_ok && !net.svcs[i]->authority().authorizes(mod_owner, some_tx(0x22));
    const Owner other{tier::codec::kOwnerKindModule, some_tx(0x33)};
    all_ok = all_ok && !net.svcs[i]->authority().authorizes(other, txs[0].tx_hash);
  }
  check(all_ok, "all replicas approved and authorize exactly the shard's transfer");
}

// No client after the votes: a validator submits the authorized transfer, the
// payment committee commits it, every validator reports the commit, and the
// proposal ends executed on every replica with its transfer kept for delivery.
void test_client_free_execution() {
  Members m;
  Net net(4, 2, m.pubs);
  std::vector<std::vector<tier::ledger::Transfer>> submitted(net.n);
  for (std::size_t i = 0; i < net.n; ++i) {
    net.svcs[i]->set_transfer_submitter(
        [&submitted, i](const tier::ledger::Transfer& t) { submitted[i].push_back(t); });
  }
  approve_one(net, m, {pay(0x01, 10), pay(0x02, 20)});
  net.tick_all();
  std::size_t total = 0;
  std::size_t submitters = 0;
  for (const auto& s : submitted) {
    total += s.size();
    submitters += s.empty() ? 0 : 1;
  }
  check(total == 1 && submitters == 1, "one validator submits the new transfer");

  // Nothing committed yet: after the resubmit interval every validator retries.
  net.now += ShardService::kResubmitInterval + std::chrono::seconds(1);
  net.tick_all();
  bool all_retry = true;
  for (const auto& s : submitted) {
    all_retry = all_retry && !s.empty();
  }
  check(all_retry, "every validator resubmits a transfer still in flight");

  tier::ledger::Transfer t;
  for (const auto& s : submitted) {
    if (!s.empty()) {
      t = s.front();
    }
  }
  const auto [body, cert] = net.commit(t);
  for (std::size_t i = 0; i < net.n; ++i) {
    net.svcs[i]->on_transfer_committed(net.now, body, cert);
  }
  net.pump();
  bool done = true;
  for (std::size_t i = 0; i < net.n; ++i) {
    const auto p = ms::read_proposal(net.svcs[i]->state(), 1);
    done = done && p && p->status == ms::Status::executed && p->paid == 1 &&
           net.svcs[i]->last_committed_seq() == 3;
    done = done && ms::read_txs(net.svcs[i]->state(), Digest256{}, 10).empty();
    const auto assets = ms::read_assets(net.svcs[i]->state());
    done = done && assets.size() == 1 && assets[0].free == 1000 - 30 &&
           assets[0].change == 0 && assets[0].reserved == 0;
  }
  check(done, "the reported commit settles it once on every replica");

  // A commit that has nothing to do with the multisig is not reported.
  tier::codec::TransferBody other = body;
  other.outputs.resize(1);
  other.outputs[0].owner = pay(0x09, 1).owner;
  other.memo_hash = some_tx(0x01);
  tier::ledger::Transfer ot;
  ot.body = other;
  const auto [ob, oc] = net.commit(ot);
  net.svcs[0]->on_transfer_committed(net.now, ob, oc);
  net.pump();
  check(net.svcs[0]->last_committed_seq() == 3, "an unrelated commit is not reported");

  // A payment into the multisig is taken in.
  tier::codec::TransferBody dep = other;
  dep.outputs[0].owner = Owner{tier::codec::kOwnerKindModule, net.svcs[0]->mda()};
  dep.outputs[0].amount = 5;
  dep.memo_hash = some_tx(0x02);
  tier::ledger::Transfer dt;
  dt.body = dep;
  const auto [db, dc] = net.commit(dt);
  for (std::size_t i = 0; i < net.n; ++i) {
    net.svcs[i]->on_transfer_committed(net.now, db, dc);
  }
  net.pump();
  const auto assets = ms::read_assets(net.svcs[2]->state());
  check(assets.size() == 1 && assets[0].free == 1000 - 30 + 5, "a deposit is taken in once");
}

void test_submit_envelope_path() {
  Members m;
  Net net(4, 2, m.pubs);
  const Digest256 mda = net.svcs[0]->mda();
  const PeerId client = peer_of(net.validators[0].public_key());
  auto deliver = [&](const std::vector<Byte>& request) {
    std::vector<Byte> frame;
    frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
    frame.push_back(static_cast<Byte>(ShardService::Kind::kSubmit));
    frame.insert(frame.end(), request.begin(), request.end());
    for (std::size_t i = 0; i < net.n; ++i) {
      net.svcs[i]->handle(net.now, client, ByteSpan(frame.data(), frame.size()));
    }
    net.pump();
  };
  deliver(m.req(mda, 0, ms::kOpCreate, create_body({pay(0x03, 7)})));
  const auto p = ms::read_proposal(net.svcs[0]->state(), 1);
  deliver(m.req(mda, 2, ms::kOpVote, ms::encode_vote(1, true, p ? p->digest : Digest256{})));
  bool ok = true;
  for (std::size_t i = 0; i < net.n; ++i) {
    const auto q = ms::read_proposal(net.svcs[i]->state(), 1);
    ok = ok && q && q->status == ms::Status::executing;
  }
  check(ok, "requests delivered via the kSubmit envelope reach consensus");
}

void test_catchup_via_tick() {
  Members m;
  Net net(4, 2, m.pubs);
  net.down = 3;  // replica 3 partitioned during the requests
  approve_one(net, m, {pay(0x04, 9)});
  check(net.svcs[0]->last_committed_seq() == 2, "healthy replicas committed");
  check(net.svcs[3]->last_committed_seq() == 0, "partitioned replica is behind");

  net.down = -1;
  for (int round = 0; round < 4 && net.svcs[3]->last_committed_seq() < 2; ++round) {
    net.now += std::chrono::seconds(4);
    net.tick_all();
  }
  check(net.svcs[3]->last_committed_seq() == 2, "partitioned replica caught up");
  const auto txs = ms::read_txs(net.svcs[3]->state(), Digest256{}, 10);
  const Owner mod_owner{tier::codec::kOwnerKindModule, net.svcs[3]->mda()};
  check(txs.size() == 1 && net.svcs[3]->authority().authorizes(mod_owner, txs[0].tx_hash),
        "caught-up replica authorizes the transfer");
}

// kQuery [nonce][query] -> kState [nonce][mda][seq][result], the result being
// the module's answer over the committed state; a malformed query gets none.
void test_query() {
  Members m;
  Net net(4, 2, m.pubs);
  approve_one(net, m, {pay(0x05, 11)});
  const PeerId client{};  // not a replica
  const std::vector<Byte> nonce = {1, 2, 3, 4, 5, 6, 7, 8};
  const auto ask = [&](const std::vector<Byte>& query) {
    std::vector<Byte> frame;
    frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
    frame.push_back(static_cast<Byte>(ShardService::Kind::kQuery));
    frame.insert(frame.end(), nonce.begin(), nonce.end());
    frame.insert(frame.end(), query.begin(), query.end());
    net.svcs[1]->handle(net.now, client, ByteSpan(frame.data(), frame.size()));
    std::vector<std::vector<Byte>> replies;
    for (auto it = net.bus.begin(); it != net.bus.end();) {
      if (it->to == client) {
        replies.push_back(std::move(it->bytes));
        it = net.bus.erase(it);
      } else {
        ++it;
      }
    }
    return replies;
  };
  const auto q = ms::query_proposal(1);
  const auto replies = ask(q);
  const auto expect = ms::answer_query(net.svcs[1]->state(), ByteSpan(q.data(), q.size()));
  bool ok = replies.size() == 1 && expect.has_value();
  if (ok) {
    const auto& r = replies[0];
    const Digest256 mda = net.svcs[1]->mda();
    std::uint64_t seq = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      seq = (seq << 8) | r[2 + 40 + i];
    }
    ok = r.size() == 2 + 48 + expect->size() &&
         r[1] == static_cast<Byte>(ShardService::Kind::kState) &&
         std::equal(nonce.begin(), nonce.end(), r.begin() + 2) &&
         std::equal(mda.begin(), mda.end(), r.begin() + 10) && seq == 2 &&
         std::equal(expect->begin(), expect->end(), r.begin() + 50);
  }
  check(ok, "a query is answered with the module's result at the committed seq");
  check(ask(std::vector<Byte>{0xEE}).empty(), "a malformed query gets no answer");
}

}  // namespace

int main() {
  test_consensus_and_authority();
  test_client_free_execution();
  test_submit_envelope_path();
  test_catchup_via_tick();
  test_query();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d shard service test(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all shard service tests passed");
  return 0;
}
