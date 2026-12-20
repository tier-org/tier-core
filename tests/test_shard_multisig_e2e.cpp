// M3 + M4 end to end: the foundation multisig as a module instance running under
// a 4-replica PBFT shard, authorizing a spend of the genesis coin it owns
// (owner.kind=module / MDA), and the ledger's validate_transfer accepting that
// spend on the strength of the shard's authorization.
//
// Flow: build the genesis MDA coin; t=2 of 3 multisig members submit approve
// requests to the shard; consensus orders them and the module emits an
// authorize-spend output for the transfer's tx_hash; a ModuleAuthority backed by
// the shard's committed state then lets validate_transfer accept the MDA-coin
// spend. Also covers the MDA derivation and the negative (unauthorized tx).
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/consensus/shard.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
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
using tier::codec::TransferBody;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using tier::crypto::NodeIdentity;
namespace ms = tier::modules::multisig;

constexpr std::uint64_t kSupply = 1'000'000'000'000'000'000ULL;  // 1B @ 9 decimals

// Committee version from sorted identities, equal weight.
struct Committee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;
};

Committee make_committee(std::size_t n) {
  Committee c;
  for (std::size_t i = 0; i < n; ++i) {
    c.ids.push_back(NodeIdentity::generate());
  }
  std::sort(c.ids.begin(), c.ids.end(),
            [](const NodeIdentity& a, const NodeIdentity& b) {
              return a.public_key() < b.public_key();
            });
  c.version.network_id =
      tier::crypto::sha256(ByteSpan(reinterpret_cast<const Byte*>("e2e"), 3));
  c.version.number = 0;
  for (const auto& id : c.ids) {
    c.version.members.push_back({id.public_key(), 1});
  }
  return c;
}

class OneCommittee final : public tier::ledger::CommitteeSet {
 public:
  explicit OneCommittee(const tier::codec::CommitteeVersion& v) : v_(v) {}
  const tier::codec::CommitteeVersion* find(
      std::uint64_t number, const Digest256& hash) const override {
    if (number == v_.number && hash == tier::codec::committee_version_hash(v_)) {
      return &v_;
    }
    return nullptr;
  }

 private:
  tier::codec::CommitteeVersion v_;
};

class OneGenesisCoin final : public tier::ledger::GenesisCoins {
 public:
  OneGenesisCoin(std::uint16_t idx, Output out) : idx_(idx), out_(out) {}
  std::optional<Output> output(std::uint16_t idx) const override {
    if (idx == idx_) {
      return out_;
    }
    return std::nullopt;
  }

 private:
  std::uint16_t idx_;
  Output out_;
};

// Authority backed by a set of authorized tx_hashes for one module instance MDA.
class SetAuthority final : public tier::ledger::ModuleAuthority {
 public:
  SetAuthority(Digest256 mda, std::set<Digest256> authorized)
      : mda_(mda), authorized_(std::move(authorized)) {}
  bool authorizes(const Owner& owner, const Digest256& tx_hash) const override {
    return owner.kind == tier::codec::kOwnerKindModule && owner.id == mda_ &&
           authorized_.count(tx_hash) != 0;
  }

 private:
  Digest256 mda_;
  std::set<Digest256> authorized_;
};

// In-memory network of shards (same module instance logic per replica).
struct ShardNet {
  std::size_t n;
  const tier::state::Module& module;
  std::vector<Byte> config;
  Committee committee;
  std::vector<std::unique_ptr<tier::consensus::Shard>> shards;
  struct Msg {
    std::uint16_t from;
    std::uint16_t to;
    std::vector<Byte> bytes;
  };
  std::deque<Msg> bus;
  tier::consensus::Shard::Clock::time_point now;

  ShardNet(const tier::state::Module& m, std::vector<Byte> cfg, Committee c)
      : n(c.version.members.size()),
        module(m),
        config(std::move(cfg)),
        committee(std::move(c)),
        now(tier::consensus::Shard::Clock::now()) {
    tier::consensus::PbftConfig pcfg;
    pcfg.view_change_timeout = std::chrono::milliseconds(1000);
    for (std::size_t i = 0; i < n; ++i) {
      const auto idx = static_cast<std::uint16_t>(i);
      auto send = [this, idx](std::uint16_t to, const std::vector<Byte>& msg) {
        bus.push_back(Msg{idx, to, msg});
      };
      shards.push_back(std::make_unique<tier::consensus::Shard>(
          module, ByteSpan(config.data(), config.size()), committee.version,
          idx, committee.ids[i].signer(), pcfg, send));
    }
  }

  void pump() {
    while (!bus.empty()) {
      const Msg m = std::move(bus.front());
      bus.pop_front();
      shards[m.to]->handle(now, m.from, m.bytes);
    }
  }

  void client_broadcast(const std::vector<Byte>& req) {
    for (auto& s : shards) {
      s->submit(now, req);
    }
  }
};

TransferBody make_spend_body(const Committee& c, const Digest256& mda,
                             const Ed25519PublicKey& recipient) {
  TransferBody body;
  body.network_id = c.version.network_id;
  body.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(c.version.network_id, 0);
  in.owner_pub = Ed25519PublicKey{};  // module coin: keyless, zero
  in.source = tier::codec::InputSource::genesis;
  in.genesis_index = 0;
  body.inputs = {in};
  (void)mda;
  body.outputs = {Output{Owner{tier::codec::kOwnerKindSingleKey,
                               tier::crypto::sha256(recipient)},
                         0, kSupply}};
  body.fee = 0;
  return body;
}

std::vector<Byte> approve_for(const std::vector<NodeIdentity>& members,
                              std::uint16_t member_index,
                              const Digest256& tx_hash) {
  const std::vector<Byte> sig = members[member_index].signer().sign(
      ByteSpan(tx_hash.data(), tx_hash.size()));
  return ms::encode_spend_approve(tx_hash, member_index,
                                  ByteSpan(sig.data(), sig.size()));
}

Digest256 salt_filled(Byte b) {
  Digest256 s{};
  s.fill(b);
  return s;
}

void test_mda_deterministic() {
  // The address is derived from the random salt alone - deterministic in the
  // salt, independent of the member set, and distinct per module type.
  const Digest256 salt = salt_filled(0x11);
  const Digest256 a =
      tier::codec::compute_module_address(ms::kType, ByteSpan(salt.data(), salt.size()));
  const Digest256 b =
      tier::codec::compute_module_address(ms::kType, ByteSpan(salt.data(), salt.size()));
  check(a == b, "mda: deterministic in the salt");
  const Digest256 salt2 = salt_filled(0x22);
  const Digest256 c =
      tier::codec::compute_module_address(ms::kType, ByteSpan(salt2.data(), salt2.size()));
  check(a != c, "mda: differs by salt");
  const Digest256 d = tier::codec::compute_module_address(
      ms::kType + 1, ByteSpan(salt.data(), salt.size()));
  check(a != d, "mda: differs by module type");
}

void test_e2e() {
  const ms::MultisigModule module;
  const Committee c = make_committee(4);

  // Three foundation members, threshold 2.
  std::vector<NodeIdentity> members;
  std::vector<Ed25519PublicKey> member_pubs;
  for (int i = 0; i < 3; ++i) {
    members.push_back(NodeIdentity::generate());
    member_pubs.push_back(members.back().public_key());
  }
  const Digest256 salt = salt_filled(0x5A);
  const std::vector<Byte> config = ms::encode_config(2, member_pubs, salt);
  const Digest256 mda = tier::codec::compute_module_address(
      ms::kType, ByteSpan(salt.data(), salt.size()));

  // Genesis emission: one coin, full supply, owned by the module's MDA.
  const Output genesis_coin{Owner{tier::codec::kOwnerKindModule, mda}, 0, kSupply};
  OneGenesisCoin genesis(0, genesis_coin);
  OneCommittee committees(c.version);

  // The spend the foundation wants to make.
  const auto recipient = NodeIdentity::generate();
  const TransferBody body = make_spend_body(c, mda, recipient.public_key());
  const Digest256 tx_hash = tier::codec::transfer_tx_hash(body);

  // Run the shard: two members approve the exact tx_hash.
  ShardNet net(module, config, c);
  net.client_broadcast(approve_for(members, 0, tx_hash));
  net.client_broadcast(approve_for(members, 1, tx_hash));
  net.pump();

  bool all_two = true;
  for (auto& s : net.shards) {
    all_two = all_two && s->last_committed_seq() == 2;
  }
  check(all_two, "e2e: all shards committed both approvals");

  // Every replica's module state agrees and holds the authorization.
  bool state_ok = true;
  for (auto& s : net.shards) {
    const std::optional<ms::MultisigState> st = ms::decode_state(s->state());
    state_ok = state_ok && st && st->authorized.size() == 1 &&
               st->authorized.front() == tx_hash;
  }
  check(state_ok, "e2e: multisig state authorized the tx on every replica");

  // Collect the authorize-spend outputs the shard committed, with their shard
  // certificates, and verify one certificate against the committee.
  std::set<Digest256> authorized;
  bool cert_ok = false;
  for (const tier::consensus::CommittedResult& cr : net.shards[0]->committed()) {
    for (const tier::state::Output& o : cr.outputs) {
      if (o.type == ms::kOutputAuthorizeSpend) {
        const std::optional<Digest256> h = ms::decode_authorize_spend(
            ByteSpan(o.payload.data(), o.payload.size()));
        if (h) {
          authorized.insert(*h);
          cert_ok = tier::ledger::verify_certificate(cr.certificate, c.version);
        }
      }
    }
  }
  check(authorized.count(tx_hash) != 0, "e2e: shard emitted authorize-spend for tx");
  check(cert_ok, "e2e: shard certificate over the authorizing result verifies");

  // The ledger accepts the MDA-coin spend given the shard's authorization.
  tier::ledger::Transfer t;
  t.body = body;
  t.witnesses = {tier::codec::Signature{}};  // module input: zero witness
  const SetAuthority authority(mda, authorized);
  const auto ok = tier::ledger::validate_transfer(
      t, committees, genesis, 0, c.version.network_id, &authority);
  check(ok.ok, "e2e: validate_transfer accepts the authorized module spend");

  // Without the authority, the same spend is refused.
  const auto no_auth = tier::ledger::validate_transfer(
      t, committees, genesis, 0, c.version.network_id, nullptr);
  check(!no_auth.ok, "e2e: module spend refused without authority");

  // An authority that does not cover this tx refuses it.
  const SetAuthority empty_authority(mda, {});
  const auto unauth = tier::ledger::validate_transfer(
      t, committees, genesis, 0, c.version.network_id, &empty_authority);
  check(!unauth.ok, "e2e: unauthorized tx refused");

  // A module input must be keyless: a non-zero owner_pub or witness is rejected
  // even with a valid authority (one canonical form, no stray fields).
  {
    tier::ledger::Transfer bad = t;
    bad.body.inputs[0].owner_pub = recipient.public_key();
    // tx_hash changes with the body, so re-point the authority at the new hash.
    const Digest256 bad_h = tier::codec::transfer_tx_hash(bad.body);
    const SetAuthority auth2(mda, {bad_h});
    const auto r = tier::ledger::validate_transfer(
        bad, committees, genesis, 0, c.version.network_id, &auth2);
    check(!r.ok, "e2e: module input with non-zero owner_pub rejected");
  }
  {
    tier::ledger::Transfer bad = t;
    bad.witnesses[0].fill(0x01);
    const auto r = tier::ledger::validate_transfer(
        bad, committees, genesis, 0, c.version.network_id, &authority);
    check(!r.ok, "e2e: module input with non-zero witness rejected");
  }
}

}  // namespace

int main() {
  test_mda_deterministic();
  test_e2e();
  if (g_failures == 0) {
    std::puts("all shard+multisig e2e (M3/M4) tests passed");
  }
  return g_failures == 0 ? 0 : 1;
}
