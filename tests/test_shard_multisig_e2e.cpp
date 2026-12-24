// End to end: the multisig v2 as a module instance running under a 4-replica
// PBFT shard, spending the genesis coin it owns (owner.kind=module / MDA), and
// the ledger's validate_transfer accepting the transfer the module built on the
// strength of the shard's authorization.
//
// Flow: a 2-of-3 proposal is created and approved through the shard; the
// module builds and authorizes the transfer (coin selection, change); the
// ledger accepts it with an authority backed by the committed state; the
// payment committee's commit is reported back (Committed) and settles it; a
// second spend from the change coin carries the parent commit as its input
// proof and is accepted too. Also covers the MDA derivation and the negatives
// (unauthorized tx, non-keyless module input).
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

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"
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

// Authority backed by a shard's committed multisig state (what the node wires).
class StateAuthority final : public tier::ledger::ModuleAuthority {
 public:
  StateAuthority(Digest256 mda, const tier::consensus::Shard& shard)
      : mda_(mda), shard_(&shard) {}
  bool authorizes(const Owner& owner, const Digest256& tx_hash) const override {
    return owner.kind == tier::codec::kOwnerKindModule && owner.id == mda_ &&
           ms::authorizes(shard_->state(), tx_hash);
  }

 private:
  Digest256 mda_;
  const tier::consensus::Shard* shard_;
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

// Signed multisig requests of the members, nonces counted per member.
struct Members {
  std::vector<NodeIdentity> ids;
  std::vector<Ed25519PublicKey> pubs;
  std::map<std::uint16_t, std::uint64_t> nonce;
  Digest256 mda{};
  std::vector<Byte> req(std::uint16_t member, std::uint8_t op, const std::vector<Byte>& body) {
    const std::uint64_t n = nonce[member]++;
    const Digest256 d =
        ms::request_digest(mda, op, 0, member, n, ByteSpan(body.data(), body.size()));
    const auto sig = ids[member].signer().sign(ByteSpan(d.data(), d.size()));
    return ms::encode_signed(op, 0, member, n, ByteSpan(body.data(), body.size()),
                             ByteSpan(sig.data(), sig.size()));
  }
};

ms::PayOutput pay_key(const Ed25519PublicKey& pub, std::uint64_t amount) {
  ms::PayOutput o;
  o.owner = Owner{tier::codec::kOwnerKindSingleKey, tier::crypto::sha256(pub)};
  o.amount = amount;
  o.hint = pub;
  return o;
}

// The payment committee commits a transfer: its certificate.
tier::codec::Certificate certify(const Committee& c, const TransferBody& body) {
  const Digest256 tx = tier::codec::transfer_tx_hash(body);
  std::vector<tier::codec::Vote> votes;
  for (const auto& id : c.ids) {
    votes.push_back(tier::ledger::make_vote(id.signer(), c.version, tx));
  }
  return *tier::ledger::assemble_certificate(votes, c.version, tx);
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

// Approve a spend through the shard and return the transfer it authorized.
std::optional<tier::ledger::Transfer> approve_spend(ShardNet& net, Members& m,
                                                    const ms::PayOutput& out) {
  const std::uint64_t id = ms::read_config(net.shards[0]->state())->next_id;
  ms::CreateSpend cs;
  cs.outputs = {out};
  cs.open = true;
  net.client_broadcast(m.req(0, ms::kOpCreate, ms::encode_create_spend(cs)));
  net.pump();
  const auto p = ms::read_proposal(net.shards[0]->state(), id);
  if (!p) {
    return std::nullopt;
  }
  net.client_broadcast(m.req(1, ms::kOpVote, ms::encode_vote(id, true, p->digest)));
  net.pump();
  const auto txs = ms::read_txs(net.shards[0]->state(), Digest256{}, 10);
  if (txs.size() != 1) {
    return std::nullopt;
  }
  return ms::build_transfer(net.shards[0]->state(), txs[0].tx_hash);
}

void test_e2e() {
  const Committee c = make_committee(4);
  const ms::MultisigModule module(c.version);

  Members m;
  ms::SignerConfig signers;
  signers.threshold = 2;
  for (int i = 0; i < 3; ++i) {
    m.ids.push_back(NodeIdentity::generate());
    signers.members.push_back(m.ids.back().public_key());
  }
  const Digest256 salt = salt_filled(0x5A);
  const std::vector<Byte> config =
      ms::encode_config(signers, salt, c.version.network_id, {ms::GenesisCoin{0, 0, kSupply}});
  m.mda = tier::codec::compute_module_address(ms::kType, ByteSpan(salt.data(), salt.size()));

  // Genesis emission: one coin, full supply, owned by the module's MDA.
  const Output genesis_coin{Owner{tier::codec::kOwnerKindModule, m.mda}, 0, kSupply};
  OneGenesisCoin genesis(0, genesis_coin);
  OneCommittee committees(c.version);

  ShardNet net(module, config, c);
  const auto recipient = NodeIdentity::generate();
  const auto t = approve_spend(net, m, pay_key(recipient.public_key(), kSupply / 4));
  check(t.has_value(), "e2e: the shard authorized a transfer");
  if (!t) {
    return;
  }
  const Digest256 tx_hash = tier::codec::transfer_tx_hash(t->body);

  bool agree = true;
  for (auto& s : net.shards) {
    agree = agree && s->last_committed_seq() == 2 && ms::authorizes(s->state(), tx_hash) &&
            s->head() == net.shards[0]->head();
  }
  check(agree, "e2e: every replica committed and authorizes the same transfer");

  // The authorize-spend output comes with a shard certificate.
  std::set<Digest256> authorized;
  bool cert_ok = false;
  for (const tier::consensus::CommittedResult& cr : net.shards[0]->committed()) {
    for (const tier::state::Output& o : cr.outputs) {
      if (o.type == ms::kOutputAuthorizeSpend) {
        const std::optional<Digest256> h =
            ms::decode_authorize_spend(ByteSpan(o.payload.data(), o.payload.size()));
        if (h) {
          authorized.insert(*h);
          cert_ok = tier::ledger::verify_certificate(cr.certificate, c.version);
        }
      }
    }
  }
  check(authorized.count(tx_hash) != 0, "e2e: shard emitted authorize-spend for tx");
  check(cert_ok, "e2e: shard certificate over the authorizing result verifies");

  // The ledger accepts the transfer the module built.
  const StateAuthority authority(m.mda, *net.shards[0]);
  const auto ok = tier::ledger::validate_transfer(*t, committees, genesis, 0,
                                                  c.version.network_id, &authority);
  check(ok.ok, "e2e: validate_transfer accepts the module's transfer");
  check(t->body.outputs.size() == 2 && t->body.outputs[0].amount == kSupply / 4 &&
            t->body.outputs[1].owner.id == m.mda &&
            t->body.outputs[1].amount == kSupply - kSupply / 4,
        "e2e: payment plus change back to the multisig");
  const auto no_auth =
      tier::ledger::validate_transfer(*t, committees, genesis, 0, c.version.network_id, nullptr);
  check(!no_auth.ok, "e2e: module spend refused without authority");
  const SetAuthority empty_authority(m.mda, {});
  const auto unauth = tier::ledger::validate_transfer(*t, committees, genesis, 0,
                                                      c.version.network_id, &empty_authority);
  check(!unauth.ok, "e2e: unauthorized tx refused");
  {
    tier::ledger::Transfer bad = *t;
    bad.body.inputs[0].owner_pub = recipient.public_key();
    const SetAuthority auth2(m.mda, {tier::codec::transfer_tx_hash(bad.body)});
    const auto r = tier::ledger::validate_transfer(bad, committees, genesis, 0,
                                                   c.version.network_id, &auth2);
    check(!r.ok, "e2e: module input with non-zero owner_pub rejected");
  }
  {
    tier::ledger::Transfer bad = *t;
    bad.witnesses[0].fill(0x01);
    const auto r = tier::ledger::validate_transfer(bad, committees, genesis, 0,
                                                   c.version.network_id, &authority);
    check(!r.ok, "e2e: module input with non-zero witness rejected");
  }

  // The payment committee commits it; the commit is reported to the shard.
  const tier::codec::Certificate cert = certify(c, t->body);
  const auto body_bytes = tier::codec::encode_transfer_body(t->body);
  const auto cert_bytes = tier::codec::encode_certificate(cert);
  net.client_broadcast(ms::encode_committed(ByteSpan(body_bytes.data(), body_bytes.size()),
                                            ByteSpan(cert_bytes.data(), cert_bytes.size())));
  net.pump();
  const auto p1 = ms::read_proposal(net.shards[0]->state(), 1);
  check(p1 && p1->status == ms::Status::executed && !ms::authorizes(net.shards[0]->state(), tx_hash),
        "e2e: the reported commit settles the proposal");

  // A second spend uses the change coin: its input proof is the first commit,
  // and the ledger accepts it.
  const auto t2 = approve_spend(net, m, pay_key(recipient.public_key(), 1000));
  check(t2 && t2->input_proofs.size() == 1 &&
            t2->body.inputs[0].source == tier::codec::InputSource::transaction &&
            t2->body.inputs[0].parent_tx_hash == tx_hash,
        "e2e: the change coin is spent with its parent commit as proof");
  if (t2) {
    const auto ok2 = tier::ledger::validate_transfer(*t2, committees, genesis, 0,
                                                     c.version.network_id, &authority);
    check(ok2.ok, "e2e: validate_transfer accepts the spend of the change coin");
  }
}

}  // namespace

int main() {
  test_mda_deterministic();
  test_e2e();
  if (g_failures == 0) {
    std::puts("all shard+multisig e2e tests passed");
  }
  return g_failures == 0 ? 0 : 1;
}
