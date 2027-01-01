// The node's shard wiring (apps/node/src/shard_service), driven over an in-memory
// bus of ShardService instances - no libs/net. Verifies that the committee
// reaches consensus on registry requests submitted through the service and
// through the client kSubmit envelope, that the MultisigAuthority checks a
// multisig spend against the committed registry (and the validator's lock
// table), that queries are answered under the registry id, and that a
// partitioned replica catches up through the service's own tick-driven sync.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <map>
#include <memory>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/core/control.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/codec/hash.hpp"
#include "tier/crypto/identity.hpp"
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
using tier::codec::Output;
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

Digest256 filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

// The test network (Net::committee.network_id): module signatures bind it.
Digest256 net_id() { return tier::crypto::sha256(ByteSpan(reinterpret_cast<const Byte*>("svc"), 3)); }

ms::Signature sign(const NodeIdentity& id, const Digest256& digest) {
  const auto d = tier::codec::network_bound(net_id(), digest);
  const auto s = id.signer().sign(ByteSpan(d.data(), d.size()));
  ms::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

// The 3 multisig members (threshold 2) of the genesis multisig.
struct Members {
  std::vector<NodeIdentity> ids;
  ms::SignerConfig cfg;
  Digest256 mda = filled(0x6D);
  Members() {
    for (int i = 0; i < 3; ++i) {
      ids.push_back(NodeIdentity::generate());
      cfg.members.push_back(ids.back().public_key());
    }
    cfg.threshold = 2;
  }
  [[nodiscard]] std::vector<Byte> claim(std::uint16_t m, std::uint64_t lease) const {
    return ms::encode_claim(mda, 0, lease, m, sign(ids[m], ms::claim_digest(mda, 0, lease, m)));
  }
};

struct Net {
  std::size_t n;
  std::vector<NodeIdentity> validators;  // sorted; index-aligned to committee
  tier::codec::CommitteeVersion committee;
  std::vector<std::unique_ptr<ShardService>> svcs;
  std::map<PeerId, std::size_t> svc_of_peer;
  std::map<Digest256, Digest256> locks;  // the validators' lock table (shared here)
  struct Msg {
    PeerId to;
    PeerId from;
    std::vector<Byte> bytes;
  };
  std::deque<Msg> bus;
  int down = -1;
  ShardService::Clock::time_point now;

  Net(std::size_t members_n, const Members& m) : n(members_n), now(ShardService::Clock::now()) {
    for (std::size_t i = 0; i < n; ++i) {
      validators.push_back(NodeIdentity::generate());
    }
    std::sort(validators.begin(), validators.end(),
              [](const NodeIdentity& a, const NodeIdentity& b) {
                return a.public_key() < b.public_key();
              });
    committee.network_id = net_id();
    committee.number = 0;
    for (const auto& v : validators) {
      committee.members.push_back({v.public_key(), 1});
    }
    for (std::size_t i = 0; i < n; ++i) {
      const PeerId self = peer_of(validators[i].public_key());
      auto send = [this, self](const PeerId& to, const std::vector<Byte>& bytes) {
        bus.push_back(Msg{to, self, bytes});
      };
      ms::LockLookup lookup = [this](const Digest256& c) -> std::optional<Digest256> {
        const auto it = locks.find(c);
        return it == locks.end() ? std::nullopt : std::optional<Digest256>(it->second);
      };
      std::string err;
      auto svc = ShardService::create(committee, validators[i], {ms::GenesisInstance{m.mda, m.cfg}},
                                      lookup, "", send, &err);
      if (!svc) {
        std::fprintf(stderr, "create failed: %s\n", err.c_str());
      }
      svc_of_peer[self] = i;
      svcs.push_back(std::move(svc));
    }
  }
  Net(const Net&) = delete;
  Net& operator=(const Net&) = delete;
  Net(Net&&) = delete;
  Net& operator=(Net&&) = delete;
  ~Net() = default;

  void pump() {
    while (!bus.empty()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      const std::size_t to = svc_of_peer[m.to];
      if (down >= 0 &&
          (static_cast<int>(to) == down || static_cast<int>(svc_of_peer[m.from]) == down)) {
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

void test_consensus_and_authority() {
  Members m;
  Net net(4, m);
  check(net.svcs.size() == 4 && net.svcs[0] && net.svcs[0]->mda() == ms::registry_id(),
        "services built under the registry id");
  net.submit_all(m.claim(1, 0));
  bool all = true;
  for (const auto& s : net.svcs) {
    const auto c = ms::read_config(s->state(), m.mda);
    all = all && c && c->executor == std::optional<std::uint16_t>(1) && s->last_committed_seq() == 1;
  }
  check(all, "a claim commits on every replica");

  // A consolidation by the executor of two genesis coins of the multisig.
  const Owner self{tier::codec::kOwnerKindModule, m.mda};
  tier::codec::TransferBody body;
  body.network_id = net.committee.network_id;
  body.committee_hash = tier::codec::committee_version_hash(net.committee);
  for (std::uint16_t i = 0; i < 2; ++i) {
    tier::codec::InputRef in;
    in.source = tier::codec::InputSource::genesis;
    in.genesis_index = i;
    in.coin_id = tier::codec::compute_coin_id(body.network_id, i);
    body.inputs.push_back(in);
  }
  body.outputs = {Output{self, tier::codec::kByteAsset, 30}};
  const Digest256 tx = tier::codec::transfer_tx_hash(body);
  ms::SpendAuth a;
  a.kind = ms::kAuthConsolidate;
  a.executor_sig = sign(m.ids[1], ms::executor_digest(tx));
  const auto auth = ms::encode_spend_auth(a);
  bool ok = true;
  for (const auto& s : net.svcs) {
    ok = ok && s->authority().authorizes(m.mda, body, tx, ByteSpan(auth.data(), auth.size()));
  }
  check(ok, "every replica's authority accepts the executor's consolidation");
  a.executor_sig = sign(m.ids[0], ms::executor_digest(tx));
  const auto bad = ms::encode_spend_auth(a);
  check(!net.svcs[0]->authority().authorizes(m.mda, body, tx, ByteSpan(bad.data(), bad.size())),
        "a non-executor's signature is refused");
  check(!net.svcs[0]->authority().authorizes(filled(0x01), body, tx,
                                             ByteSpan(auth.data(), auth.size())),
        "an unknown multisig is refused");
}

void test_submit_envelope_path() {
  Members m;
  Net net(4, m);
  const PeerId client = peer_of(net.validators[0].public_key());
  ms::SignerConfig other = m.cfg;
  const Digest256 salt = filled(0x31);
  const auto request = ms::encode_register(salt, other);
  std::vector<Byte> frame;
  frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
  frame.push_back(static_cast<Byte>(ShardService::Kind::kSubmit));
  frame.insert(frame.end(), request.begin(), request.end());
  for (std::size_t i = 0; i < net.n; ++i) {
    net.svcs[i]->handle(net.now, client, ByteSpan(frame.data(), frame.size()));
  }
  net.pump();
  bool ok = true;
  for (const auto& s : net.svcs) {
    ok = ok && ms::read_config(s->state(), ms::address_of(salt, other)).has_value();
  }
  check(ok, "a registration delivered via the kSubmit envelope reaches consensus");
}

void test_catchup_via_tick() {
  Members m;
  Net net(4, m);
  net.down = 3;  // replica 3 partitioned during the requests
  net.submit_all(m.claim(0, 0));
  net.submit_all(ms::encode_release(m.mda, 0, 1, sign(m.ids[0], ms::release_digest(m.mda, 0, 1))));
  check(net.svcs[0]->last_committed_seq() == 2, "healthy replicas committed");
  check(net.svcs[3]->last_committed_seq() == 0, "partitioned replica is behind");

  net.down = -1;
  for (int round = 0; round < 4 && net.svcs[3]->last_committed_seq() < 2; ++round) {
    net.now += std::chrono::seconds(4);
    net.tick_all();
  }
  check(net.svcs[3]->last_committed_seq() == 2, "partitioned replica caught up");
  const auto c = ms::read_config(net.svcs[3]->state(), m.mda);
  check(c && !c->executor && c->lease == 2, "caught-up replica has the same record");
}

// kQuery [nonce][query] -> kState [nonce][id][seq][result], the result being
// the registry's answer over the committed state; a malformed query gets none.
void test_query() {
  Members m;
  Net net(4, m);
  net.submit_all(m.claim(2, 0));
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
  const auto q = ms::query_config(m.mda);
  const auto replies = ask(q);
  const auto expect = ms::answer_query(net.svcs[1]->state(), ByteSpan(q.data(), q.size()));
  bool ok = replies.size() == 1 && expect.has_value();
  if (ok) {
    const auto& r = replies[0];
    const Digest256& id = ms::registry_id();
    std::uint64_t seq = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      seq = (seq << 8) | r[2 + 40 + i];
    }
    ok = r.size() == 2 + 48 + expect->size() &&
         r[1] == static_cast<Byte>(ShardService::Kind::kState) &&
         std::equal(nonce.begin(), nonce.end(), r.begin() + 2) &&
         std::equal(id.begin(), id.end(), r.begin() + 10) && seq == 1 &&
         std::equal(expect->begin(), expect->end(), r.begin() + 50);
  }
  check(ok, "a query is answered with the registry's result at the committed seq");
  check(ask(std::vector<Byte>{0xEE}).empty(), "a malformed query gets no answer");
}

}  // namespace

// M2: free state-creating requests (registrations) are taken in at most
// kFreeOpsPerMinute (30) a minute per replica; the rest wait for the client to
// resubmit, and get in once the minute has passed. Invalid ones do not count.
void test_free_ops_bounded() {
  const Members m;
  Net net(4, m);
  std::vector<std::vector<Byte>> regs;
  std::vector<Digest256> mdas;
  for (int i = 0; i < 40; ++i) {
    const Digest256 salt = filled(static_cast<Byte>(0x80 + i));
    regs.push_back(ms::encode_register(salt, m.cfg));
    mdas.push_back(ms::address_of(salt, m.cfg));
  }
  const auto registered = [&] {
    std::size_t k = 0;
    for (const auto& d : mdas) {
      k += ms::read_config(net.svcs[0]->state(), d).has_value() ? 1U : 0U;
    }
    return k;
  };
  // Junk first: malformed registrations must not use up the bound.
  for (int i = 0; i < 50; ++i) {
    net.submit_all(std::vector<Byte>{ms::kOpRegister, static_cast<Byte>(i)});
  }
  for (const auto& r : regs) {
    net.submit_all(r);
  }
  std::printf("free ops: %zu of 40 registered in the first minute\n", registered());
  check(registered() == 30, "free ops: 30 registrations a minute, invalid ones not counted");
  net.now += std::chrono::seconds(61);
  for (const auto& r : regs) {
    net.submit_all(r);
  }
  check(registered() == 40, "free ops: the rest get in once the minute has passed");
  // A request that needs a signature is not held to it.
  net.now -= std::chrono::seconds(61);  // no new tokens: the bound is spent
  net.submit_all(m.claim(0, 0));
  const auto c = ms::read_config(net.svcs[0]->state(), m.mda);
  check(c && c->executor == std::optional<std::uint16_t>(0),
        "free ops: a signed request is not counted");
  // The bound is per origin: once this origin's share is spent, another
  // node's client still registers.
  Net fresh(4, m);
  for (int i = 0; i < 30; ++i) {
    fresh.submit_all(regs[static_cast<std::size_t>(i)]);
  }
  const Digest256 salt = filled(0x7E);
  const auto late = ms::encode_register(salt, m.cfg);
  fresh.submit_all(late);
  check(!ms::read_config(fresh.svcs[0]->state(), ms::address_of(salt, m.cfg)).has_value(),
        "free ops: this origin's share is spent");
  const PeerId other_origin = peer_of(NodeIdentity::generate().public_key());
  std::vector<Byte> frame;
  frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
  frame.push_back(static_cast<Byte>(ShardService::Kind::kSubmit));
  frame.insert(frame.end(), late.begin(), late.end());
  for (std::size_t i = 0; i < fresh.n; ++i) {
    fresh.svcs[i]->handle(fresh.now, other_origin, ByteSpan(frame.data(), frame.size()));
  }
  fresh.pump();
  check(ms::read_config(fresh.svcs[0]->state(), ms::address_of(salt, m.cfg)).has_value(),
        "free ops: another origin has a share of its own");
}

// Signed requests (here a member's claim and release, over and over) are held
// to kSignedOpsPerMinute per origin: one node's clients cannot grow the log
// without bound.
void test_signed_ops_bounded() {
  const Members m;
  Net net(4, m);
  const std::uint64_t rounds = 80;  // 160 requests, all valid in turn
  for (std::uint64_t k = 0; k < rounds; ++k) {
    // Each one moves the lease on by one.
    net.submit_all(m.claim(0, 2 * k));
    net.submit_all(ms::encode_release(m.mda, 0, (2 * k) + 1,
                                      sign(m.ids[0], ms::release_digest(m.mda, 0, (2 * k) + 1))));
  }
  const std::uint64_t first = net.svcs[0]->last_committed_seq();
  std::printf("signed ops: %llu of %llu committed in the first minute\n",
              static_cast<unsigned long long>(first), static_cast<unsigned long long>(rounds * 2));
  check(first <= 120 && first >= 100, "signed ops: about 120 a minute from one origin");

  // From many origins together: at most kSignedOpsGlobalPerMinute a minute in
  // all, however many nodes relay them.
  Net many(4, m);
  std::vector<PeerId> origins;
  for (int i = 0; i < 12; ++i) {
    origins.push_back(peer_of(NodeIdentity::generate().public_key()));
  }
  const auto total = static_cast<std::size_t>(tier::node::registry_rate::kSignedOpsGlobalPerMinute);
  for (std::size_t i = 0; i < total + 240; ++i) {
    const auto cfg = ms::read_config(many.svcs[0]->state(), m.mda);
    if (!cfg) {
      break;
    }
    const std::vector<Byte> req =
        cfg->executor ? ms::encode_release(m.mda, 0, cfg->lease,
                                           sign(m.ids[0], ms::release_digest(m.mda, 0, cfg->lease)))
                      : m.claim(0, cfg->lease);
    std::vector<Byte> frame;
    frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
    frame.push_back(static_cast<Byte>(ShardService::Kind::kSubmit));
    frame.insert(frame.end(), req.begin(), req.end());
    const PeerId& from = origins[i % origins.size()];
    for (std::size_t r = 0; r < many.n; ++r) {
      many.svcs[r]->handle(many.now, from, ByteSpan(frame.data(), frame.size()));
    }
    many.pump();
    if ((i + 1) % 300 == 0) {
      std::printf("signed ops, many origins: %zu of %zu sent, %llu committed\n", i + 1,
                  total + 240,
                  static_cast<unsigned long long>(many.svcs[0]->last_committed_seq()));
      std::fflush(stdout);
    }
  }
  const std::uint64_t all = many.svcs[0]->last_committed_seq();
  std::printf("signed ops: %llu committed from %zu origins in the first minute\n",
              static_cast<unsigned long long>(all), origins.size());
  check(all <= total && all + 50 >= total,
        "signed ops: about kSignedOpsGlobalPerMinute a minute from all origins together");
}

int main() {
  test_consensus_and_authority();
  test_submit_envelope_path();
  test_catchup_via_tick();
  test_query();
  test_free_ops_bounded();
  test_signed_ops_bounded();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d shard service test(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all shard service tests passed");
  return 0;
}
