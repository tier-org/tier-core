// apps/node TransferProxy: drives a client transfer through an in-process
// committee on loopback - submit to every reachable member, collect votes,
// assemble a quorum certificate, commit, and report the commit bundle. Also: no
// quorum within the timeout fails with a reason, and a proxy node that is itself
// a committee member contributes its own vote through the local hook. The
// validators here only sign (no coin store): the proxy's job is transport and
// aggregation, the vote rules are covered by the ledger tests.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/consensus/pbft_messages.hpp"
#include "tier/core/control.hpp"
#include "tier/core/membership.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/net/node.hpp"
#include "transfer_proxy.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::crypto::Byte;
using tier::crypto::NodeIdentity;

constexpr const char* kNetwork = "proxy-test";

struct Committee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;
};

Committee make_committee() {
  Committee c;
  for (int i = 0; i < 4; ++i) {
    c.ids.push_back(NodeIdentity::generate());
  }
  std::sort(c.ids.begin(), c.ids.end(),
            [](const NodeIdentity& a, const NodeIdentity& b) {
              return a.public_key() < b.public_key();
            });
  c.version.network_id.fill(0x21);
  c.version.number = 0;
  for (const auto& id : c.ids) {
    c.version.members.push_back({id.public_key(), 1});
  }
  return c;
}

// A one-input, one-output transfer anchored to the committee. Its validity as
// a spend does not matter here: these validators sign whatever they are sent.
tier::ledger::Transfer make_transfer(const Committee& c) {
  const auto owner = NodeIdentity::generate();
  tier::ledger::Transfer t;
  t.body.network_id = c.version.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(c.version.network_id, 0);
  in.owner_pub = owner.public_key();
  in.source = tier::codec::InputSource::genesis;
  in.genesis_index = 0;
  t.body.inputs = {in};
  t.body.outputs = {tier::codec::Output{
      tier::codec::Owner{1, tier::crypto::sha256(owner.public_key())}, tier::codec::kByteAsset, 10}};
  const auto h = tier::codec::transfer_tx_hash(t.body);
  tier::codec::Signature w{};
  const auto raw = owner.signer().sign(h);
  std::copy(raw.begin(), raw.end(), w.begin());
  t.witnesses = {w};
  return t;
}

// A committee member on loopback that votes for every submit and records the
// commits it receives.
struct Validator {
  NodeIdentity id;
  tier::net::Node node;
  int commits = 0;
  std::vector<std::vector<Byte>> shard_frames;
  // Set: refuse every submit as a conflict with this tx holding the coin.
  std::optional<tier::crypto::Digest256> refuse_holding;

  Validator(const NodeIdentity& ident, const tier::codec::CommitteeVersion& v)
      : id(ident),
        node(NodeIdentity::from_seed(tier::crypto::ByteSpan(ident.seed().data(),
                                                             ident.seed().size())),
             tier::core::role_bit(tier::core::Role::validator), "127.0.0.1", 0,
             {}, kNetwork) {
    node.on_transfer_submit(
        [this, v](const tier::core::PeerId& /*from*/,
                  std::span<const Byte> payload)
            -> std::optional<std::vector<Byte>> {
          const auto t = tier::ledger::decode_transfer_submit(payload);
          if (!t) {
            return std::nullopt;
          }
          if (refuse_holding) {
            tier::ledger::TransferRefusal r;
            r.tx_hash = tier::ledger::transfer_hash(*t);
            r.member_key = id.public_key();
            r.reason = tier::ledger::VoteRefusal::conflict;
            r.conflict_tx = *refuse_holding;
            return tier::ledger::encode_transfer_refusal(r);
          }
          return tier::ledger::encode_transfer_vote(tier::ledger::make_vote(
              id.signer(), v, tier::ledger::transfer_hash(*t)));
        });
    node.on_transfer_commit(
        [this](const tier::core::PeerId& /*from*/, std::span<const Byte>) {
          ++commits;
        });
    node.on_shard_message(
        [this](const tier::core::PeerId& /*from*/, std::span<const Byte> frame) {
          shard_frames.emplace_back(frame.begin(), frame.end());
        });
  }
};

struct Result {
  bool finished = false;
  bool ok = false;
  std::vector<Byte> detail;
};

// Poll every node and the proxy until the job finishes or `budget` elapses.
void run_until_done(tier::net::Node& client,
                    std::vector<std::unique_ptr<Validator>>& vals,
                    tier::node::TransferProxy& proxy, const Result& r,
                    std::chrono::milliseconds budget) {
  const auto end = std::chrono::steady_clock::now() + budget;
  while (!r.finished && std::chrono::steady_clock::now() < end) {
    client.poll(5);
    for (auto& v : vals) {
      v->node.poll(5);
    }
    proxy.tick();
  }
  // Let the commit frames reach the validators.
  for (int i = 0; i < 40; ++i) {
    client.poll(5);
    for (auto& v : vals) {
      v->node.poll(5);
    }
  }
}

// Bring up validators for `seats` (indices into c.ids) and connect `client` to
// them.
std::vector<std::unique_ptr<Validator>> start(const Committee& c,
                                              const std::vector<int>& seats,
                                              tier::net::Node& client) {
  std::vector<std::unique_ptr<Validator>> vals;
  for (const int i : seats) {
    vals.push_back(std::make_unique<Validator>(
        c.ids[static_cast<std::size_t>(i)], c.version));
  }
  for (auto& v : vals) {
    client.connect("127.0.0.1", v->node.local_port());
  }
  for (int i = 0; i < 2000 && client.connected_peers().size() < vals.size(); ++i) {
    client.poll(5);
    for (auto& v : vals) {
      v->node.poll(5);
    }
  }
  check(client.connected_peers().size() == vals.size(),
        "client connected to the validators");
  return vals;
}

void test_quorum_commit() {
  const auto c = make_committee();
  tier::net::Node client(NodeIdentity::generate(),
                         tier::core::role_bit(tier::core::Role::client),
                         "127.0.0.1", 0, {}, kNetwork);
  auto vals = start(c, {0, 1, 2, 3}, client);
  tier::node::TransferProxy proxy(client, c.version);
  client.on_transfer_vote(
      [&proxy](const tier::core::PeerId&, std::span<const Byte> p) {
        proxy.on_vote(p);
      });

  const auto t = make_transfer(c);
  Result r;
  proxy.submit(tier::ledger::encode_transfer_submit(t),
               [&r](bool ok, std::vector<Byte> detail) {
                 r.finished = true;
                 r.ok = ok;
                 r.detail = std::move(detail);
               });
  run_until_done(client, vals, proxy, r, std::chrono::seconds(10));

  check(r.finished && r.ok, "transfer reached quorum");
  const auto commit = tier::ledger::decode_transfer_commit(
      tier::crypto::ByteSpan(r.detail.data(), r.detail.size()));
  check(commit.has_value(), "detail is a transfer_commit");
  if (commit) {
    check(tier::ledger::transfer_hash(commit->transfer) ==
              tier::ledger::transfer_hash(t),
          "commit carries the submitted transfer");
    check(tier::ledger::verify_certificate(commit->cert, c.version),
          "certificate verifies under the committee");
  }
  int committed = 0;
  for (const auto& v : vals) {
    committed += v->commits > 0 ? 1 : 0;
  }
  check(committed == 4, "every reachable member received the commit");
  check(proxy.pending() == 0, "job finished");
}

void test_no_quorum() {
  const auto c = make_committee();
  tier::net::Node client(NodeIdentity::generate(),
                         tier::core::role_bit(tier::core::Role::client),
                         "127.0.0.1", 0, {}, kNetwork);
  auto vals = start(c, {0, 1}, client);  // 2 of 4: below quorum
  tier::node::TransferProxy proxy(client, c.version, {}, {},
                                  std::chrono::milliseconds(1500));
  client.on_transfer_vote(
      [&proxy](const tier::core::PeerId&, std::span<const Byte> p) {
        proxy.on_vote(p);
      });
  Result r;
  proxy.submit(tier::ledger::encode_transfer_submit(make_transfer(c)),
               [&r](bool ok, std::vector<Byte> detail) {
                 r.finished = true;
                 r.ok = ok;
                 r.detail = std::move(detail);
               });
  run_until_done(client, vals, proxy, r, std::chrono::seconds(5));
  check(r.finished && !r.ok, "no quorum reported as failure");
  const std::string why(r.detail.begin(), r.detail.end());
  check(why.find("no quorum") != std::string::npos, "failure says no quorum");
  for (const auto& v : vals) {
    check(v->commits == 0, "nothing committed without quorum");
  }

  // A malformed submit fails at once.
  Result bad;
  proxy.submit(std::vector<Byte>{1, 2, 3},
               [&bad](bool ok, std::vector<Byte>) {
                 bad.finished = true;
                 bad.ok = ok;
               });
  check(bad.finished && !bad.ok, "malformed submit refused immediately");
}

// Members refuse (a conflict): once the refusals leave too little weight for a
// quorum the submit fails at once - well before its timeout - and says which
// tx holds the coin.
void test_refusals() {
  const auto c = make_committee();
  tier::net::Node client(NodeIdentity::generate(),
                         tier::core::role_bit(tier::core::Role::client),
                         "127.0.0.1", 0, {}, kNetwork);
  auto vals = start(c, {0, 1, 2, 3}, client);
  tier::crypto::Digest256 holder{};
  holder.fill(0xC4);
  vals[0]->refuse_holding = holder;
  vals[1]->refuse_holding = holder;
  tier::node::TransferProxy proxy(client, c.version, {}, {},
                                  std::chrono::seconds(60));
  client.on_transfer_vote(
      [&proxy](const tier::core::PeerId& from, std::span<const Byte> p) {
        proxy.on_vote(p, from);
      });
  Result r;
  const auto started = std::chrono::steady_clock::now();
  proxy.submit(tier::ledger::encode_transfer_submit(make_transfer(c)),
               [&r](bool ok, std::vector<Byte> detail) {
                 r.finished = true;
                 r.ok = ok;
                 r.detail = std::move(detail);
               });
  run_until_done(client, vals, proxy, r, std::chrono::seconds(10));
  const std::string why(r.detail.begin(), r.detail.end());
  check(r.finished && !r.ok, "2 refusals of 4: no quorum possible, failed");
  check(std::chrono::steady_clock::now() - started < std::chrono::seconds(30),
        "failed early, not at the 60 s timeout");
  check(why.find("refused by 2: 2 conflict") != std::string::npos,
        "failure counts the refusals");
  check(why.find("coin held by tx c4c4c4c4") != std::string::npos,
        "failure names the tx holding the coin");

  // A refusal is honoured only from the member it names.
  const auto t2 = make_transfer(c);
  Result r2;
  tier::node::TransferProxy proxy2(client, c.version, {}, {},
                                   std::chrono::milliseconds(800));
  proxy2.submit(tier::ledger::encode_transfer_submit(t2),
                [&r2](bool ok, std::vector<Byte> detail) {
                  r2.finished = true;
                  r2.ok = ok;
                  r2.detail = std::move(detail);
                });
  for (std::size_t i = 0; i < 2; ++i) {
    tier::ledger::TransferRefusal forged;
    forged.tx_hash = tier::ledger::transfer_hash(t2);
    forged.member_key = c.ids[i].public_key();
    forged.reason = tier::ledger::VoteRefusal::invalid;
    const auto bytes = tier::ledger::encode_transfer_refusal(forged);
    tier::core::PeerId stranger{};
    stranger.fill(0x99);
    proxy2.on_vote(bytes, stranger);
  }
  proxy2.tick();
  check(!r2.finished, "refusals from a non-member peer are ignored");
}

void test_local_vote() {
  const auto c = make_committee();
  // The proxy node holds seat 3; seats 0 and 1 are remote. 3 of 4 = quorum
  // only if the local vote counts.
  const auto& me = c.ids[3];
  tier::net::Node client(
      NodeIdentity::from_seed(
          tier::crypto::ByteSpan(me.seed().data(), me.seed().size())),
      tier::core::role_bit(tier::core::Role::validator), "127.0.0.1", 0, {},
      kNetwork);
  auto vals = start(c, {0, 1}, client);
  int local_commits = 0;
  tier::node::TransferProxy proxy(
      client, c.version,
      [&](std::span<const Byte> submit) -> std::optional<std::vector<Byte>> {
        const auto t = tier::ledger::decode_transfer_submit(submit);
        if (!t) {
          return std::nullopt;
        }
        return tier::ledger::encode_transfer_vote(tier::ledger::make_vote(
            me.signer(), c.version, tier::ledger::transfer_hash(*t)));
      },
      [&](std::span<const Byte>) { ++local_commits; });
  client.on_transfer_vote(
      [&proxy](const tier::core::PeerId&, std::span<const Byte> p) {
        proxy.on_vote(p);
      });
  Result r;
  proxy.submit(tier::ledger::encode_transfer_submit(make_transfer(c)),
               [&r](bool ok, std::vector<Byte> detail) {
                 r.finished = true;
                 r.ok = ok;
                 r.detail = std::move(detail);
               });
  run_until_done(client, vals, proxy, r, std::chrono::seconds(10));
  check(r.finished && r.ok, "local vote completes the quorum");
  check(local_commits == 1, "commit applied locally");
}

// A client shard request (multisig approve) goes to every remote member and
// to the local shard replica; other frame kinds are refused; with nobody
// reachable it fails after the delivery window.
void test_shard_submit() {
  const auto c = make_committee();
  const auto& me = c.ids[3];
  tier::net::Node client(
      NodeIdentity::from_seed(
          tier::crypto::ByteSpan(me.seed().data(), me.seed().size())),
      tier::core::role_bit(tier::core::Role::validator), "127.0.0.1", 0, {},
      kNetwork);
  auto vals = start(c, {0, 1, 2}, client);
  tier::node::TransferProxy proxy(client, c.version);
  std::vector<std::vector<Byte>> local;
  proxy.set_local_shard([&local](std::span<const Byte> frame) {
    local.emplace_back(frame.begin(), frame.end());
  });

  const std::vector<Byte> frame = {
      static_cast<Byte>(tier::core::ControlType::shard_message), 2, 0xAA, 0xBB};
  Result r;
  proxy.submit_shard(frame, [&r](bool ok, std::vector<Byte> detail) {
    r.finished = true;
    r.ok = ok;
    r.detail = std::move(detail);
  });
  run_until_done(client, vals, proxy, r, std::chrono::seconds(10));
  const std::string why(r.detail.begin(), r.detail.end());
  check(r.finished && r.ok, "shard submit delivered");
  check(why.find("4 of 4") != std::string::npos, "detail counts every member");
  check(local.size() == 1 && local[0] == frame, "local replica got the frame");
  for (const auto& v : vals) {
    check(v->shard_frames.size() == 1 && v->shard_frames[0] == frame,
          "remote member got the frame verbatim");
  }

  Result pbft;
  proxy.submit_shard(
      std::vector<Byte>{static_cast<Byte>(tier::core::ControlType::shard_message),
                        0, 1},
      [&pbft](bool ok, std::vector<Byte>) {
        pbft.finished = true;
        pbft.ok = ok;
      });
  check(pbft.finished && !pbft.ok, "non-submit shard kind refused");

  // A request past the registry's bound: refused at once, with the reason.
  for (const std::size_t size : {tier::consensus::kMaxRequestBytes + 1, std::size_t{64} * 1024}) {
    std::vector<Byte> big(size + 2, 0xCD);
    big[0] = static_cast<Byte>(tier::core::ControlType::shard_message);
    big[1] = 2;
    Result over;
    proxy.submit_shard(big, [&over](bool ok, std::vector<Byte> detail) {
      over.finished = true;
      over.ok = ok;
      over.detail = std::move(detail);
    });
    const std::string over_why(over.detail.begin(), over.detail.end());
    check(over.finished && !over.ok && over_why.find("the registry takes") != std::string::npos,
          "a request past the bound is refused at once");
  }
  check(local.size() == 1, "a refused request never reaches the local replica");
  check(proxy.pending() == 0, "nothing left pending");

  // Nobody reachable, no local replica: fails once the window closes.
  tier::net::Node lonely(NodeIdentity::generate(),
                         tier::core::role_bit(tier::core::Role::client),
                         "127.0.0.1", 0, {}, kNetwork);
  tier::node::TransferProxy lonely_proxy(lonely, c.version);
  Result none;
  lonely_proxy.submit_shard(frame, [&none](bool ok, std::vector<Byte> d) {
    none.finished = true;
    none.ok = ok;
    none.detail = std::move(d);
  });
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(6);
  while (!none.finished && std::chrono::steady_clock::now() < end) {
    lonely.poll(10);
    lonely_proxy.tick();
  }
  check(none.finished && !none.ok, "unreachable committee reported");
}

// C7: a module-state answer reports a seq that more than a third of the
// weight reaches, not the highest one any agreeing member claims.
void test_query_seq_not_inflated() {
  const auto c = make_committee();
  const auto& me = c.ids[3];
  tier::net::Node client(
      NodeIdentity::from_seed(tier::crypto::ByteSpan(me.seed().data(), me.seed().size())),
      tier::core::role_bit(tier::core::Role::validator), "127.0.0.1", 0, {}, kNetwork);
  tier::node::TransferProxy proxy(client, c.version);
  tier::crypto::Digest256 mda{};
  mda.fill(0x5A);
  const std::vector<Byte> state = {1, 2, 3};
  const auto answer = [&](std::span<const Byte> nonce, std::uint64_t seq) {
    std::vector<Byte> a(nonce.begin(), nonce.end());
    a.insert(a.end(), mda.begin(), mda.end());
    for (int sh = 56; sh >= 0; sh -= 8) {
      a.push_back(static_cast<Byte>(seq >> sh));
    }
    a.insert(a.end(), state.begin(), state.end());
    return a;
  };
  std::vector<Byte> nonce;
  proxy.set_local_state([&](std::span<const Byte> n, std::span<const Byte>) {
    nonce.assign(n.begin(), n.end());
    return std::optional<std::vector<Byte>>(answer(n, 5));
  });
  bool finished = false;
  std::uint64_t got_seq = 0;
  std::vector<Byte> got;
  proxy.query_module(mda, {0x01}, [&](bool ok, std::uint64_t seq, std::vector<Byte> st) {
    finished = ok;
    got_seq = seq;
    got = std::move(st);
  });
  check(!finished && nonce.size() == 8, "one answer (our own) is not yet enough");
  // Member 0 agrees on the state but claims a far later seq.
  const auto d = tier::crypto::sha256(
      tier::crypto::ByteSpan(c.ids[0].public_key().data(), c.ids[0].public_key().size()));
  tier::core::PeerId m0{};
  std::copy(d.begin(), d.end(), m0.begin());
  proxy.on_shard_state(m0, answer(nonce, 1000000000));
  check(finished && got == state, "two agreeing answers of four (> 1/3) settle the query");
  check(got_seq == 5, "the seq is one more than a third of the weight reaches, not a lone claim");
}

void test_split_host_port() {
  const auto v4 = tier::node::split_host_port("10.0.0.1:7777");
  check(v4 && v4->first == "10.0.0.1" && v4->second == 7777, "ipv4 split");
  const auto v6 = tier::node::split_host_port("[fd00::1]:7777");
  check(v6 && v6->first == "fd00::1" && v6->second == 7777, "ipv6 split");
  check(!tier::node::split_host_port("10.0.0.1").has_value(), "no port");
  check(!tier::node::split_host_port("10.0.0.1:0").has_value(), "port 0");
  check(!tier::node::split_host_port("10.0.0.1:99999").has_value(), "port range");
  check(!tier::node::split_host_port("x:7a").has_value(), "non-numeric port");
}

}  // namespace

int main() {
  test_split_host_port();
  test_quorum_commit();
  test_no_quorum();
  test_refusals();
  test_local_vote();
  test_shard_submit();
  test_query_seq_not_inflated();
  if (g_failures == 0) {
    std::puts("transfer_proxy: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
