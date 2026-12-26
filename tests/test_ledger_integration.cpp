// End-to-end integration of the owned-object payment protocol, in-process: a
// committee of four validators (each with its own durable LMDB store) and a
// client driving a genesis-funded transfer through the real vote -> certificate
// -> commit path. Covers the happy quorum commit and, crucially, the FastPay
// safety invariant: a client that equivocates (shows two conflicting spends of
// the same coin to different validators) can wedge the coin but can never get
// two certificates - no double spend. No network and no Docker; this exercises
// the integrated libs/ledger protocol before it is wired into tierd.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/coin_store.hpp"
#include "tier/ledger/lmdb_coin_store.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/spend.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::codec::Output;
using tier::codec::Owner;
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;

Digest256 filled(tier::crypto::Byte b) {
  Digest256 d{};
  d.fill(b);
  return d;
}

Owner owner_of(const NodeIdentity& id) {
  return Owner{1, tier::crypto::sha256(id.public_key())};
}

struct Committee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;
};

Committee make_committee() {
  Committee c;
  for (int i = 0; i < 4; ++i) {
    c.ids.push_back(NodeIdentity::generate());
  }
  std::sort(c.ids.begin(), c.ids.end(), [](const NodeIdentity& a, const NodeIdentity& b) {
    return a.public_key() < b.public_key();
  });
  c.version.network_id = filled(0x11);
  c.version.number = 2;
  c.version.prev_hash = filled(0x00);
  for (const auto& id : c.ids) {
    c.version.members.push_back({id.public_key(), 1});
  }
  return c;
}

class OneCommittee final : public tier::ledger::CommitteeSet {
 public:
  explicit OneCommittee(const tier::codec::CommitteeVersion& v) : v_(v) {}
  const tier::codec::CommitteeVersion* find(std::uint64_t number,
                                            const Digest256& hash) const override {
    if (number == v_.number && hash == tier::codec::committee_version_hash(v_)) {
      return &v_;
    }
    return nullptr;
  }

 private:
  tier::codec::CommitteeVersion v_;
};

class MapGenesis final : public tier::ledger::GenesisCoins {
 public:
  void set(std::uint16_t idx, const Output& out) { items_[idx] = out; }
  std::optional<Output> output(std::uint16_t idx) const override {
    const auto it = items_.find(idx);
    if (it == items_.end()) {
      return std::nullopt;
    }
    return it->second;
  }

 private:
  std::map<std::uint16_t, Output> items_;
};

// Build a client transfer that spends genesis coin `gidx` (owned by `from`),
// paying the whole amount to `to`.
tier::ledger::Transfer build_genesis_spend(const Committee& c, const NodeIdentity& from,
                                           const NodeIdentity& to, std::uint16_t gidx,
                                           std::uint64_t amount) {
  tier::ledger::Transfer t;
  t.body.network_id = c.version.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(c.version.network_id, gidx);
  in.owner_pub = from.public_key();
  in.source = tier::codec::InputSource::genesis;
  in.genesis_index = gidx;
  t.body.inputs = {in};
  t.body.outputs = {Output{owner_of(to), tier::codec::kByteAsset, amount}};
  t.body.fee = 0;
  const Digest256 h = tier::codec::transfer_tx_hash(t.body);
  tier::codec::Signature w{};
  const auto raw = from.signer().sign(h);
  std::copy(raw.begin(), raw.end(), w.begin());
  t.witnesses = {w};
  return t;
}

// A validator: its committee seat index plus a durable LMDB coin store.
struct ValidatorNode {
  std::size_t index;
  std::unique_ptr<tier::ledger::LmdbCoinStore> store;
  std::string path;
};

void remove_db(const std::string& path) {
  std::error_code ec;
  std::filesystem::remove(path, ec);
  std::filesystem::remove(path + "-lock", ec);
}

std::vector<ValidatorNode> make_validators(const std::string& prefix) {
  std::vector<ValidatorNode> vals;
  for (std::size_t i = 0; i < 4; ++i) {
    const auto p = (std::filesystem::temp_directory_path() /
                    (prefix + std::to_string(i) + ".mdb"))
                       .string();
    remove_db(p);
    vals.push_back({i, tier::ledger::LmdbCoinStore::open(p), p});
  }
  return vals;
}

void cleanup(const std::vector<ValidatorNode>& vals) {
  for (const auto& v : vals) {
    remove_db(v.path);
  }
}

// Each listed validator runs handle_vote against its own store; collect the
// votes that come back.
std::vector<tier::codec::Vote> collect_votes(const Committee& c,
                                             std::vector<ValidatorNode>& vals,
                                             const std::vector<std::size_t>& who,
                                             const tier::ledger::Transfer& t,
                                             const tier::ledger::CommitteeSet& committees,
                                             const tier::ledger::GenesisCoins& genesis) {
  std::vector<tier::codec::Vote> votes;
  for (const std::size_t i : who) {
    const auto vo =
        tier::ledger::handle_vote(t, *vals[i].store, committees, genesis, tier::codec::kByteAsset,
                                  c.version.network_id, c.ids[i].signer(), c.version);
    if (vo.vote) {
      votes.push_back(*vo.vote);
    }
  }
  return votes;
}

// Happy path: all four validators vote, the client assembles a quorum
// certificate, and the certificate commits on every validator. A later
// conflicting spend of the committed coin gets no votes.
void test_quorum_commit_across_validators() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto carol = NodeIdentity::generate();
  OneCommittee committees(c.version);
  MapGenesis genesis;
  const std::uint16_t gidx = 1;
  genesis.set(gidx, Output{owner_of(alice), tier::codec::kByteAsset, 1000});
  auto vals = make_validators("tier_ledger_int_s1_val");

  const auto t = build_genesis_spend(c, alice, bob, gidx, 1000);
  const auto coin = tier::ledger::transfer_input_ids(t)[0];

  auto votes = collect_votes(c, vals, {0, 1, 2, 3}, t, committees, genesis);
  check(votes.size() == 4, "all validators vote for the transfer");

  auto cert = tier::ledger::assemble_certificate(votes, c.version,
                                                 tier::ledger::transfer_hash(t));
  check(cert.has_value(), "quorum certificate assembles");

  bool all_committed = true;
  bool all_spent = true;
  if (cert) {
    for (std::size_t i = 0; i < 4; ++i) {
      const auto co =
          tier::ledger::handle_commit(t, *cert, *vals[i].store, committees);
      all_committed = all_committed && co.committed && !co.double_spend;
    }
    for (std::size_t i = 0; i < 4; ++i) {
      all_spent = all_spent && vals[i].store->lock_state(coin).kind ==
                                   tier::ledger::CoinLock::spent;
    }
  }
  check(all_committed, "certificate commits on every validator");
  check(all_spent, "coin spent on every validator");

  // The same coin cannot be spent again: a conflicting transfer gets no votes.
  const auto t2 = build_genesis_spend(c, alice, carol, gidx, 1000);
  auto votes2 = collect_votes(c, vals, {0, 1, 2, 3}, t2, committees, genesis);
  check(votes2.empty(), "double-spend of a committed coin gets no votes");

  cleanup(vals);
}

// Safety under client equivocation: the client shows transfer A to validators
// {0,1} and a conflicting transfer B (same coin) to {2,3}. Each half votes for
// what it saw first, so neither side reaches quorum - the coin is wedged but
// never double-spent, and honest validators refuse to switch sides.
void test_equivocation_is_safe() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto carol = NodeIdentity::generate();
  OneCommittee committees(c.version);
  MapGenesis genesis;
  const std::uint16_t gidx = 2;
  genesis.set(gidx, Output{owner_of(alice), tier::codec::kByteAsset, 1000});
  auto vals = make_validators("tier_ledger_int_s2_val");

  const auto a = build_genesis_spend(c, alice, bob, gidx, 1000);
  const auto b = build_genesis_spend(c, alice, carol, gidx, 1000);
  const auto coin = tier::ledger::transfer_input_ids(a)[0];

  auto votes_a = collect_votes(c, vals, {0, 1}, a, committees, genesis);
  auto votes_b = collect_votes(c, vals, {2, 3}, b, committees, genesis);
  check(votes_a.size() == 2 && votes_b.size() == 2,
        "each half votes for the transfer it saw first");

  auto cert_a = tier::ledger::assemble_certificate(votes_a, c.version,
                                                   tier::ledger::transfer_hash(a));
  auto cert_b = tier::ledger::assemble_certificate(votes_b, c.version,
                                                   tier::ledger::transfer_hash(b));
  check(!cert_a.has_value() && !cert_b.has_value(),
        "neither side of the equivocation reaches quorum");

  // Honest validators never equivocate: one that locked A refuses B, and
  // vice versa - so an attacker cannot re-ask to assemble a second quorum.
  auto late_b = collect_votes(c, vals, {0}, b, committees, genesis);
  auto late_a = collect_votes(c, vals, {2}, a, committees, genesis);
  check(late_b.empty(), "a validator that locked A refuses to vote B");
  check(late_a.empty(), "a validator that locked B refuses to vote A");

  bool none_spent = true;
  for (std::size_t i = 0; i < 4; ++i) {
    none_spent = none_spent &&
                 vals[i].store->lock_state(coin).kind != tier::ledger::CoinLock::spent;
  }
  check(none_spent, "the equivocated coin is never spent on any validator");

  cleanup(vals);
}

}  // namespace

int main() {
  test_quorum_commit_across_validators();
  test_equivocation_is_safe();
  if (g_failures == 0) {
    std::puts("ledger_integration: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
