// The node's shard wiring (apps/node/src/shard_service), driven over an in-memory
// bus of ShardService instances - no libs/net. Verifies the control-message
// envelope and index<->PeerId mapping, that a committee reaches consensus on
// multisig approvals submitted through the service, that the MultisigAuthority
// then authorizes the exact tx_hash against the live folded state (and refuses
// others), and that a partitioned replica catches up through the service's own
// tick-driven sync.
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
      const std::vector<Ed25519PublicKey>& member_pubs)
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
      auto svc = ShardService::create(committee, validators[i], threshold,
                                      member_pubs, salt, "", send, &err);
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

std::vector<Byte> approve_for(const std::vector<NodeIdentity>& members,
                              std::uint16_t member_index,
                              const Digest256& tx_hash) {
  const std::vector<Byte> sig = members[member_index].signer().sign(
      ByteSpan(tx_hash.data(), tx_hash.size()));
  return ms::encode_spend_approve(tx_hash, member_index,
                                  ByteSpan(sig.data(), sig.size()));
}

// Build the 3 foundation members (threshold 2) shared by the tests.
struct Members {
  std::vector<NodeIdentity> ids;
  std::vector<Ed25519PublicKey> pubs;
  Members() {
    for (int i = 0; i < 3; ++i) {
      ids.push_back(NodeIdentity::generate());
      pubs.push_back(ids.back().public_key());
    }
  }
};

Digest256 some_tx(Byte tag) {
  Digest256 h{};
  h.fill(tag);
  return h;
}

void test_consensus_and_authority() {
  const Members m;
  Net net(4, 2, m.pubs);

  const Digest256 mda = net.svcs[0]->mda();
  const Digest256 tx = some_tx(0x11);

  // Two of three members approve, submitted through the shard like a client.
  net.submit_all(approve_for(m.ids, 0, tx));
  net.submit_all(approve_for(m.ids, 1, tx));

  // Every replica committed both approvals and authorizes exactly that tx.
  bool all_ok = true;
  for (std::size_t i = 0; i < net.n; ++i) {
    all_ok = all_ok && net.svcs[i]->last_committed_seq() == 2;
    const Owner mod_owner{tier::codec::kOwnerKindModule, mda};
    all_ok = all_ok && net.svcs[i]->authority().authorizes(mod_owner, tx);
    // A different tx is not authorized.
    all_ok = all_ok && !net.svcs[i]->authority().authorizes(mod_owner, some_tx(0x22));
    // The same tx under a different MDA is not authorized.
    const Owner other{tier::codec::kOwnerKindModule, some_tx(0x33)};
    all_ok = all_ok && !net.svcs[i]->authority().authorizes(other, tx);
  }
  check(all_ok, "all replicas committed and authorize the approved tx only");
}

void test_submit_envelope_path() {
  const Members m;
  Net net(4, 2, m.pubs);
  const Digest256 tx = some_tx(0x44);

  // Deliver the two approvals as kSubmit shard_message frames (the client path),
  // broadcast to every replica (a client submits to all, so the leader has it).
  const PeerId client = peer_of(net.validators[0].public_key());
  for (std::uint16_t mi = 0; mi < 2; ++mi) {
    const std::vector<Byte> approve = approve_for(m.ids, mi, tx);
    std::vector<Byte> frame;
    frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
    frame.push_back(static_cast<Byte>(ShardService::Kind::kSubmit));
    frame.insert(frame.end(), approve.begin(), approve.end());
    for (std::size_t i = 0; i < net.n; ++i) {
      net.svcs[i]->handle(net.now, client, ByteSpan(frame.data(), frame.size()));
    }
    net.pump();
  }

  const Owner mod_owner{tier::codec::kOwnerKindModule, net.svcs[0]->mda()};
  bool ok = true;
  for (std::size_t i = 0; i < net.n; ++i) {
    ok = ok && net.svcs[i]->authority().authorizes(mod_owner, tx);
  }
  check(ok, "approvals delivered via the kSubmit envelope reach consensus");
}

void test_catchup_via_tick() {
  const Members m;
  Net net(4, 2, m.pubs);
  net.down = 3;  // replica 3 partitioned during the approvals

  const Digest256 tx = some_tx(0x55);
  net.submit_all(approve_for(m.ids, 0, tx));
  net.submit_all(approve_for(m.ids, 1, tx));
  check(net.svcs[0]->last_committed_seq() == 2, "healthy replicas committed");
  check(net.svcs[3]->last_committed_seq() == 0, "partitioned replica is behind");

  // Heal the partition and let the service's periodic sync run (advance past the
  // sync interval). Replica 3 asks a peer, verifies, and folds the tail.
  net.down = -1;
  for (int round = 0; round < 4 && net.svcs[3]->last_committed_seq() < 2; ++round) {
    net.now += std::chrono::seconds(4);
    net.tick_all();
  }
  check(net.svcs[3]->last_committed_seq() == 2, "partitioned replica caught up");
  const Owner mod_owner{tier::codec::kOwnerKindModule, net.svcs[3]->mda()};
  check(net.svcs[3]->authority().authorizes(mod_owner, tx),
        "caught-up replica authorizes the tx");
}

// A state larger than one peer frame (64 KiB): the legacy whole-state query
// goes unanswered (an oversize frame would drop the link), while the chunked
// kQuery [nonce][offset] serves it in pieces that stitch back to the exact
// state, all at one seq.
std::uint32_t be32_at(ByteSpan b, std::size_t at) {
  std::uint32_t v = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    v = (v << 8) | b[at + i];
  }
  return v;
}

void test_state_chunks() {
  const Members m;
  Net net(4, 2, m.pubs);
  // 1000 authorized spends of unknown body: ~67 bytes of state each.
  constexpr std::uint32_t kSpends = 1000;
  for (std::uint32_t i = 0; i < kSpends; ++i) {
    Digest256 tx{};
    for (std::size_t b = 0; b < 4; ++b) {
      tx[b] = static_cast<Byte>(i >> (8 * b));
    }
    tx[31] = 0xA5;
    net.submit_all(approve_for(m.ids, 0, tx));
    net.submit_all(approve_for(m.ids, 1, tx));
  }
  check(net.svcs[0]->last_committed_seq() == 2 * kSpends, "spends committed");

  const std::vector<Byte> nonce = {1, 2, 3, 4, 5, 6, 7, 8};
  const std::vector<Byte> whole = net.svcs[0]->state_reply_payload(
      ByteSpan(nonce.data(), nonce.size()));
  const std::vector<Byte> state(whole.begin() + 48, whole.end());
  check(state.size() > std::size_t{64} * 1024, "the state outgrew a peer frame");

  const PeerId client{};  // not a replica
  const auto ask = [&](const std::vector<Byte>& payload) {
    std::vector<Byte> frame;
    frame.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
    frame.push_back(static_cast<Byte>(ShardService::Kind::kQuery));
    frame.insert(frame.end(), payload.begin(), payload.end());
    net.svcs[0]->handle(net.now, client, ByteSpan(frame.data(), frame.size()));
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

  check(ask(nonce).empty(), "an oversize legacy reply is not sent");

  std::vector<Byte> stitched;
  bool ok = true;
  int chunks = 0;
  while (ok && stitched.size() < state.size() && chunks < 10) {
    std::vector<Byte> q = nonce;
    const auto off = static_cast<std::uint32_t>(stitched.size());
    for (int sh = 24; sh >= 0; sh -= 8) {
      q.push_back(static_cast<Byte>(off >> sh));
    }
    const auto replies = ask(q);
    ok = replies.size() == 1;
    if (!ok) {
      break;
    }
    const ByteSpan r(replies[0].data(), replies[0].size());
    // [shard_message][kState][nonce:8][mda:32][seq:8][total:4][offset:4][chunk]
    ok = r.size() > 2 + 56 &&
         r[1] == static_cast<Byte>(ShardService::Kind::kState) &&
         std::equal(nonce.begin(), nonce.end(), r.begin() + 2) &&
         be32_at(r, 2 + 48) == state.size() && be32_at(r, 2 + 52) == off &&
         r.size() - (2 + 56) <= ShardService::kStateChunk &&
         r.size() <= std::size_t{64} * 1024;
    if (ok) {
      stitched.insert(stitched.end(), r.begin() + 2 + 56, r.end());
      ++chunks;
    }
  }
  check(ok && chunks > 1, "the state is served in several frame-sized chunks");
  check(stitched == state, "the chunks stitch back to the exact state");
}

}  // namespace

int main() {
  test_consensus_and_authority();
  test_submit_envelope_path();
  test_catchup_via_tick();
  test_state_chunks();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d shard service test(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all shard service tests passed");
  return 0;
}
