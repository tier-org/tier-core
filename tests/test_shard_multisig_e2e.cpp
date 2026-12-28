// End to end: the multisig registry under a 4-replica PBFT shard, and a payout
// of the genesis coin a multisig owns driven through four validators' real
// vote and commit paths (handle_vote / handle_commit over their own coin
// stores), with each validator's MultisigAuthority-equivalent reading the
// shard's committed state and its own lock table.
//
// Flow: a multisig registers at run time through the shard and its member
// claims the executor; a genesis multisig pays a 2-part payout - the anchor
// takes the slot marker, the later part checks the anchor through the lock
// table; a second intent in the same slot can no longer start (the slot
// marker is spent); resubmitting a part is idempotent.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <memory>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"
#include "tier/consensus/shard.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/codec/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/coin_store.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/multisig/multisig.hpp"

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
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;
namespace ms = tier::modules::multisig;

Digest256 filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

// The test network (Committee::version.network_id): module signatures bind it.
Digest256 net() { return filled(0xE2); }

ms::Signature sign(const NodeIdentity& id, const Digest256& digest) {
  const auto d = tier::codec::network_bound(net(), digest);
  const auto s = id.signer().sign(ByteSpan(d.data(), d.size()));
  ms::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

struct Committee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;
  Committee() {
    for (int i = 0; i < 4; ++i) {
      ids.push_back(NodeIdentity::generate());
    }
    std::sort(ids.begin(), ids.end(), [](const NodeIdentity& a, const NodeIdentity& b) {
      return a.public_key() < b.public_key();
    });
    version.network_id = net();
    for (const auto& id : ids) {
      version.members.push_back({id.public_key(), 1});
    }
  }
};

// The registry on four replicas over an in-memory bus.
struct ShardNet {
  const Committee& committee;
  ms::RegistryModule module{net()};
  std::vector<Byte> config;
  std::vector<std::unique_ptr<tier::consensus::Shard>> shards;
  struct Msg {
    std::uint16_t from;
    std::uint16_t to;
    std::vector<Byte> bytes;
  };
  std::deque<Msg> bus;
  tier::consensus::Shard::Clock::time_point now = tier::consensus::Shard::Clock::now();

  ShardNet(const Committee& c, std::vector<Byte> cfg) : committee(c), config(std::move(cfg)) {
    tier::consensus::PbftConfig pcfg;
    for (std::size_t i = 0; i < c.ids.size(); ++i) {
      const auto idx = static_cast<std::uint16_t>(i);
      shards.push_back(std::make_unique<tier::consensus::Shard>(
          module, ByteSpan(config.data(), config.size()), c.version, idx, c.ids[i].signer(), pcfg,
          [this, idx](std::uint16_t to, const std::vector<Byte>& m) {
            bus.push_back(Msg{idx, to, m});
          }));
    }
  }
  ShardNet(const ShardNet&) = delete;
  ShardNet& operator=(const ShardNet&) = delete;
  ShardNet(ShardNet&&) = delete;
  ShardNet& operator=(ShardNet&&) = delete;
  ~ShardNet() = default;

  void submit(const std::vector<Byte>& req) {
    for (auto& s : shards) {
      s->submit(now, req);
    }
    while (!bus.empty()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      shards[m.to]->handle(now, m.from, m.bytes);
    }
  }
};

// One validator: its coin store and its authority over the shard replica.
struct Validator final : tier::ledger::ModuleAuthority {
  const tier::consensus::Shard* shard = nullptr;
  tier::ledger::InMemoryCoinStore store;
  [[nodiscard]] bool authorizes(const Digest256& module_id, const tier::codec::TransferBody& body,
                                const Digest256& tx_hash, ByteSpan auth) const override {
    const ms::LockLookup locks = [this](const Digest256& c) -> std::optional<Digest256> {
      const auto st = store.lock_state(c);
      if (st.kind == tier::ledger::CoinLock::free) {
        return std::nullopt;
      }
      return st.tx_hash;
    };
    return ms::verify_spend(net(), shard->state(), locks, module_id, body, tx_hash, auth);
  }
};

struct Ledger {
  const Committee& committee;
  std::vector<std::unique_ptr<Validator>> validators;
  tier::ledger::VectorCommitteeSet committees;
  tier::ledger::VectorGenesisCoins genesis;

  Ledger(const Committee& c, const ShardNet& net, std::vector<Output> outs)
      : committee(c),
        committees(std::vector<tier::codec::CommitteeVersion>{c.version}),
        genesis(std::move(outs)) {
    for (std::size_t i = 0; i < c.ids.size(); ++i) {
      validators.push_back(std::make_unique<Validator>());
      validators.back()->shard = net.shards[i].get();
    }
  }

  // Submit to every validator; on a quorum of votes, commit everywhere.
  bool pay(const tier::ledger::Transfer& t) {
    std::vector<tier::codec::Vote> votes;
    for (std::size_t i = 0; i < validators.size(); ++i) {
      const auto out = tier::ledger::handle_vote(t, validators[i]->store, committees, genesis, tier::codec::kByteAsset,
                                                 committee.version.network_id,
                                                 committee.ids[i].signer(), committee.version,
                                                 validators[i].get());
      if (out.vote) {
        votes.push_back(*out.vote);
      }
    }
    const auto cert = tier::ledger::assemble_certificate(votes, committee.version,
                                                         tier::ledger::transfer_hash(t));
    if (!cert) {
      return false;
    }
    bool all = true;
    for (auto& v : validators) {
      all = tier::ledger::handle_commit(t, *cert, v->store, committees).committed && all;
    }
    return all;
  }
};

void test_e2e() {
  const Committee c;
  // A genesis multisig, 2 of 3, owning one genesis coin.
  std::vector<NodeIdentity> m;
  ms::SignerConfig signers;
  signers.threshold = 2;
  for (int i = 0; i < 3; ++i) {
    m.push_back(NodeIdentity::generate());
    signers.members.push_back(m.back().public_key());
  }
  const Digest256 salt = filled(0x5A);
  const Digest256 mda = tier::codec::compute_module_address(ms::kType, ByteSpan(salt.data(), salt.size()));
  ShardNet net(c, ms::encode_registry_config({ms::GenesisInstance{mda, signers}}));
  const Owner self{tier::codec::kOwnerKindModule, mda};
  Ledger ledger(c, net, {Output{self, tier::codec::kByteAsset, 1'000'000}});

  // A multisig registered at run time through the shard.
  const Digest256 salt2 = filled(0x5B);
  const Digest256 mda2 = ms::address_of(salt2, signers);
  net.submit(ms::encode_register(salt2, signers));
  bool registered = true;
  for (const auto& s : net.shards) {
    registered = registered && ms::read_config(s->state(), mda2).has_value();
  }
  check(registered, "e2e: registered on every replica");

  // Member 2 claims the genesis multisig's executor.
  net.submit(ms::encode_claim(mda, 0, 0, 2, sign(m[2], ms::claim_digest(mda, 0, 0, 2))));
  const auto cfg = ms::read_config(net.shards[3]->state(), mda);
  check(cfg && cfg->executor == std::optional<std::uint16_t>(2), "e2e: executor claimed");

  // A payout of 20 x 1000 in two parts.
  std::vector<Output> pays;
  std::vector<NodeIdentity> payees;
  for (int i = 0; i < 20; ++i) {
    payees.push_back(NodeIdentity::generate());
    const auto pk = payees.back().public_key();
    pays.push_back(Output{Owner{tier::codec::kOwnerKindSingleKey, tier::crypto::sha256(pk)}, tier::codec::kByteAsset, 1000});
  }
  const auto parts = ms::split_parts(pays, 15);
  const auto intent = ms::make_intent(mda, 7, parts);
  const auto iid = ms::intent_id(intent);
  std::vector<Digest256> leaves;
  for (std::uint32_t i = 0; i < parts.size(); ++i) {
    leaves.push_back(ms::part_leaf(i, intent.parts, parts[i]));
  }
  const auto subject = ms::approve_digest(mda, 0, iid);
  const std::vector<ms::Approval> approvals{{0, sign(m[0], subject)}, {1, sign(m[1], subject)}};

  const auto base = [&]() {
    tier::ledger::Transfer t;
    t.body.network_id = c.version.network_id;
    t.body.committee_hash = tier::codec::committee_version_hash(c.version);
    return t;
  };
  const auto marker_in = [&](const Digest256& mk) {
    tier::codec::InputRef in;
    in.source = tier::codec::InputSource::marker;
    in.module_id = mda;
    in.marker = mk;
    in.coin_id = tier::codec::compute_marker_coin_id(mda, mk);
    return in;
  };
  const auto finish = [&](tier::ledger::Transfer& t, ms::SpendAuth a) {
    t.witnesses.assign(t.body.inputs.size(), tier::codec::Signature{});
    a.executor_sig = sign(m[2], ms::executor_digest(tier::codec::transfer_tx_hash(t.body)));
    t.module_auths.push_back(tier::ledger::ModuleAuth{mda, ms::encode_spend_auth(a)});
  };

  // Part 0, the anchor: the genesis coin, change back to the multisig.
  auto anchor = base();
  tier::codec::InputRef g0;
  g0.source = tier::codec::InputSource::genesis;
  g0.genesis_index = 0;
  g0.coin_id = tier::codec::compute_coin_id(c.version.network_id, 0);
  anchor.body.inputs = {marker_in(ms::slot_marker(7)), g0};
  anchor.body.outputs = parts[0];
  anchor.body.outputs.push_back(Output{self, tier::codec::kByteAsset, 1'000'000 - 15'000});
  anchor.body.memo_hash = ms::anchor_memo(iid);
  ms::SpendAuth aa;
  aa.kind = ms::kAuthAnchor;
  aa.slot = 7;
  aa.root = intent.root;
  aa.parts = intent.parts;
  aa.paid = 15;
  aa.path = ms::merkle_path(leaves, 0);
  aa.approvals = approvals;
  finish(anchor, aa);
  check(ledger.pay(anchor), "e2e: the anchor commits");
  const auto anchor_tx = tier::ledger::transfer_hash(anchor);

  // Part 1 from the anchor's change; it names the anchor.
  auto part = base();
  tier::codec::InputRef ch;
  ch.source = tier::codec::InputSource::transaction;
  ch.parent_tx_hash = anchor_tx;
  ch.output_index = 15;
  ch.coin_id = tier::codec::compute_coin_id(anchor_tx, 15);
  part.body.inputs = {marker_in(ms::part_marker(iid, 1)), ch};
  part.body.outputs = parts[1];
  part.body.outputs.push_back(Output{self, tier::codec::kByteAsset, 1'000'000 - 20'000});
  std::vector<tier::codec::Vote> votes;
  for (std::size_t i = 0; i < c.ids.size(); ++i) {
    votes.push_back(tier::ledger::make_vote(c.ids[i].signer(), c.version, anchor_tx));
  }
  part.input_proofs.push_back(tier::ledger::InputProof{
      anchor.body, *tier::ledger::assemble_certificate(votes, c.version, anchor_tx)});
  ms::SpendAuth pa = aa;
  pa.kind = ms::kAuthPart;
  pa.part = 1;
  pa.paid = 5;
  pa.path = ms::merkle_path(leaves, 1);
  pa.anchor_body = tier::codec::encode_transfer_body(anchor.body);
  finish(part, pa);
  check(ledger.pay(part), "e2e: part 1 commits against the committed anchor");
  check(ledger.pay(part), "e2e: the same part again is idempotent (one payment)");

  // Another intent in slot 7 can never start: its anchor needs the spent marker.
  std::vector<Output> other{Output{pays[0].owner, tier::codec::kByteAsset, 5}};
  const auto oparts = ms::split_parts(other, 15);
  const auto ointent = ms::make_intent(mda, 7, oparts);
  const auto oid = ms::intent_id(ointent);
  const auto osubject = ms::approve_digest(mda, 0, oid);
  auto oanchor = base();
  tier::codec::InputRef ch2 = ch;
  const auto part_tx = tier::ledger::transfer_hash(part);
  ch2.parent_tx_hash = part_tx;
  ch2.output_index = 5;
  ch2.coin_id = tier::codec::compute_coin_id(part_tx, 5);
  oanchor.body.inputs = {marker_in(ms::slot_marker(7)), ch2};
  oanchor.body.outputs = {other[0], Output{self, tier::codec::kByteAsset, 1'000'000 - 20'000 - 5}};
  oanchor.body.memo_hash = ms::anchor_memo(oid);
  votes.clear();
  for (std::size_t i = 0; i < c.ids.size(); ++i) {
    votes.push_back(tier::ledger::make_vote(c.ids[i].signer(), c.version, part_tx));
  }
  oanchor.input_proofs.push_back(tier::ledger::InputProof{
      part.body, *tier::ledger::assemble_certificate(votes, c.version, part_tx)});
  ms::SpendAuth oa;
  oa.kind = ms::kAuthAnchor;
  oa.slot = 7;
  oa.root = ointent.root;
  oa.parts = 1;
  oa.paid = 1;
  oa.path = ms::merkle_path({ms::part_leaf(0, 1, oparts[0])}, 0);
  oa.approvals = {{0, sign(m[0], osubject)}, {1, sign(m[1], osubject)}};
  finish(oanchor, oa);
  check(!ledger.pay(oanchor), "e2e: a second intent in a taken slot is refused");
  // The same intent in a fresh slot is fine (a new proposal).
  check(ms::slot_marker(8) != ms::slot_marker(7), "e2e: slots are distinct markers");
}

}  // namespace

int main() {
  test_e2e();
  if (g_failures == 0) {
    std::puts("shard_multisig_e2e: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
