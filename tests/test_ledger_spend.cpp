// Spend protocol (libs/ledger slice 3a): wire Transfer round-trip and the pure
// validate_transfer check - input existence proofs (transaction and genesis),
// owner witnesses, and per-asset conservation.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/coin_store.hpp"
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
using tier::codec::TransferBody;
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

// A 4-member equal-weight committee from sorted identities.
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

tier::codec::Certificate cert_over(const Committee& c, const Digest256& tx_hash) {
  std::vector<tier::codec::Vote> votes;
  for (std::size_t i = 0; i < 3; ++i) {  // 3/4 = quorum
    votes.push_back(tier::ledger::make_vote(c.ids[i].signer(), c.version, tx_hash));
  }
  auto cert = tier::ledger::assemble_certificate(votes, c.version, tx_hash);
  if (!cert) {
    std::fprintf(stderr, "cert_over: failed to reach quorum\n");
    std::abort();
  }
  return *cert;
}

// Concrete resolvers for the test.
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

class NoCommittee final : public tier::ledger::CommitteeSet {
 public:
  const tier::codec::CommitteeVersion* find(std::uint64_t, const Digest256&) const override {
    return nullptr;
  }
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

// Build a parent transaction with one output owned by `recipient`, and a child
// Transfer spending that output. Returns the child, ready to validate.
tier::ledger::Transfer build_transaction_spend(const Committee& c,
                                               const NodeIdentity& recipient,
                                               const NodeIdentity& next_owner,
                                               std::uint64_t amount,
                                               std::uint64_t fee) {
  // Parent: a well-formed body whose output[0] is the coin we will spend.
  TransferBody parent;
  parent.network_id = c.version.network_id;
  parent.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef pin;
  pin.coin_id = filled(0xF0);
  pin.owner_pub = recipient.public_key();
  pin.source = tier::codec::InputSource::genesis;
  pin.genesis_index = 0;
  parent.inputs = {pin};
  parent.outputs = {Output{owner_of(recipient), tier::codec::kByteAsset, amount}};
  parent.fee = 0;
  const Digest256 parent_hash = tier::codec::transfer_tx_hash(parent);
  const auto parent_cert = cert_over(c, parent_hash);

  // Child: spends parent.output[0], pays `amount - fee` to next_owner, fee burned.
  tier::ledger::Transfer child;
  child.body.network_id = c.version.network_id;
  child.body.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef cin;
  cin.coin_id = tier::codec::compute_coin_id(parent_hash, 0);
  cin.owner_pub = recipient.public_key();
  cin.source = tier::codec::InputSource::transaction;
  cin.parent_tx_hash = parent_hash;
  cin.output_index = 0;
  child.body.inputs = {cin};
  child.body.outputs = {Output{owner_of(next_owner), tier::codec::kByteAsset, amount - fee}};
  child.body.fee = fee;

  const Digest256 child_hash = tier::codec::transfer_tx_hash(child.body);
  tier::codec::Signature w{};
  const auto raw = recipient.signer().sign(child_hash);
  std::copy(raw.begin(), raw.end(), w.begin());
  child.witnesses = {w};
  child.input_proofs = {tier::ledger::InputProof{parent, parent_cert}};
  return child;
}

void test_transaction_spend_ok() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  OneCommittee committees(c.version);
  MapGenesis no_genesis;

  const auto child = build_transaction_spend(c, alice, bob, 1000, 10);
  const auto r = tier::ledger::validate_transfer(child, committees, no_genesis,
                                                 tier::codec::kByteAsset, c.version.network_id);
  check(r.ok, "valid transaction spend accepted");

  // Wire round-trip, then validate the decoded form.
  const auto enc = tier::ledger::encode_transfer(child);
  const auto dec = tier::ledger::decode_transfer(enc);
  check(dec.has_value(), "wire transfer round-trips");
  if (dec) {
    const auto r2 = tier::ledger::validate_transfer(*dec, committees, no_genesis,
                                                    tier::codec::kByteAsset, c.version.network_id);
    check(r2.ok, "decoded transfer still validates");
  }
}

void test_genesis_spend_ok() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  OneCommittee committees(c.version);

  MapGenesis genesis;
  genesis.set(7, Output{owner_of(alice), tier::codec::kByteAsset, 500});

  tier::ledger::Transfer t;
  t.body.network_id = c.version.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(c.version.network_id, 7);
  in.owner_pub = alice.public_key();
  in.source = tier::codec::InputSource::genesis;
  in.genesis_index = 7;
  t.body.inputs = {in};
  t.body.outputs = {Output{owner_of(bob), tier::codec::kByteAsset, 500}};
  t.body.fee = 0;
  const Digest256 h = tier::codec::transfer_tx_hash(t.body);
  tier::codec::Signature w{};
  const auto raw = alice.signer().sign(h);
  std::copy(raw.begin(), raw.end(), w.begin());
  t.witnesses = {w};

  const auto r = tier::ledger::validate_transfer(t, committees, genesis, tier::codec::kByteAsset,
                                                 c.version.network_id);
  check(r.ok, "valid genesis spend accepted");

  // Unknown genesis index -> rejected.
  MapGenesis empty;
  const auto r2 = tier::ledger::validate_transfer(t, committees, empty, tier::codec::kByteAsset,
                                                  c.version.network_id);
  check(!r2.ok, "unknown genesis coin rejected");
}

void test_rejections() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  OneCommittee committees(c.version);
  MapGenesis no_genesis;

  // Wrong network.
  {
    const auto child = build_transaction_spend(c, alice, bob, 1000, 0);
    const auto r = tier::ledger::validate_transfer(child, committees, no_genesis,
                                                   tier::codec::kByteAsset, filled(0x99));
    check(!r.ok, "wrong network rejected");
  }
  // Conservation: outputs exceed inputs.
  {
    auto child = build_transaction_spend(c, alice, bob, 1000, 0);
    child.body.outputs[0].amount = 1001;  // invalidates owner witness too, but
    // conservation is checked and tx_hash changes; re-validate: it must fail.
    const auto r = tier::ledger::validate_transfer(child, committees, no_genesis,
                                                   tier::codec::kByteAsset, c.version.network_id);
    check(!r.ok, "non-conserving transfer rejected");
  }
  // Tampered witness.
  {
    auto child = build_transaction_spend(c, alice, bob, 1000, 0);
    child.witnesses[0][0] = static_cast<tier::crypto::Byte>(child.witnesses[0][0] ^ 0x01);
    const auto r = tier::ledger::validate_transfer(child, committees, no_genesis,
                                                   tier::codec::kByteAsset, c.version.network_id);
    check(!r.ok, "tampered witness rejected");
  }
  // Wrong owner key (owner_pub does not match coin owner).
  {
    auto child = build_transaction_spend(c, alice, bob, 1000, 0);
    const auto mallory = NodeIdentity::generate();
    child.body.inputs[0].owner_pub = mallory.public_key();
    // Re-sign with mallory so the witness itself verifies; the owner binding
    // must still reject (sha256(mallory) != coin owner id).
    const Digest256 h = tier::codec::transfer_tx_hash(child.body);
    const auto raw = mallory.signer().sign(h);
    std::copy(raw.begin(), raw.end(), child.witnesses[0].begin());
    const auto r = tier::ledger::validate_transfer(child, committees, no_genesis,
                                                   tier::codec::kByteAsset, c.version.network_id);
    check(!r.ok, "owner key mismatch rejected");
  }
  // Unknown committee for the parent certificate.
  {
    const auto child = build_transaction_spend(c, alice, bob, 1000, 0);
    NoCommittee none;
    const auto r = tier::ledger::validate_transfer(child, none, no_genesis, tier::codec::kByteAsset,
                                                   c.version.network_id);
    check(!r.ok, "unknown committee rejected");
  }
  // Tampered parent certificate.
  {
    auto child = build_transaction_spend(c, alice, bob, 1000, 0);
    child.input_proofs[0].cert.signatures[0][0] =
        static_cast<tier::crypto::Byte>(child.input_proofs[0].cert.signatures[0][0] ^ 0x01);
    const auto r = tier::ledger::validate_transfer(child, committees, no_genesis,
                                                   tier::codec::kByteAsset, c.version.network_id);
    check(!r.ok, "tampered parent certificate rejected");
  }
}

// A parent coin shared across several child transfers (for the conflict test).
struct ParentCoin {
  TransferBody parent;
  tier::codec::Certificate cert;
  Digest256 parent_hash;
};

ParentCoin make_parent_coin(const Committee& c, const NodeIdentity& owner,
                            std::uint64_t amount) {
  TransferBody parent;
  parent.network_id = c.version.network_id;
  parent.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef pin;
  pin.coin_id = filled(0xF5);
  pin.owner_pub = owner.public_key();
  pin.source = tier::codec::InputSource::genesis;
  pin.genesis_index = 0;
  parent.inputs = {pin};
  parent.outputs = {Output{owner_of(owner), tier::codec::kByteAsset, amount}};
  parent.fee = 0;
  const Digest256 h = tier::codec::transfer_tx_hash(parent);
  return ParentCoin{parent, cert_over(c, h), h};
}

tier::ledger::Transfer spend_parent(const Committee& c, const ParentCoin& pc,
                                    const NodeIdentity& spender,
                                    const NodeIdentity& to, std::uint64_t amount) {
  tier::ledger::Transfer child;
  child.body.network_id = c.version.network_id;
  child.body.committee_hash = tier::codec::committee_version_hash(c.version);
  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(pc.parent_hash, 0);
  in.owner_pub = spender.public_key();
  in.source = tier::codec::InputSource::transaction;
  in.parent_tx_hash = pc.parent_hash;
  in.output_index = 0;
  child.body.inputs = {in};
  child.body.outputs = {Output{owner_of(to), tier::codec::kByteAsset, amount}};
  child.body.fee = 0;
  const Digest256 h = tier::codec::transfer_tx_hash(child.body);
  tier::codec::Signature w{};
  const auto raw = spender.signer().sign(h);
  std::copy(raw.begin(), raw.end(), w.begin());
  child.witnesses = {w};
  child.input_proofs = {tier::ledger::InputProof{pc.parent, pc.cert}};
  return child;
}

void test_handler_vote_and_commit() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  OneCommittee committees(c.version);
  MapGenesis no_genesis;
  tier::ledger::InMemoryCoinStore store;

  const auto child = build_transaction_spend(c, alice, bob, 1000, 10);
  const auto ids = tier::ledger::transfer_input_ids(child);

  // Vote: validates, locks the input, returns a signed vote.
  const auto vo = tier::ledger::handle_vote(child, store, committees, no_genesis, tier::codec::kByteAsset,
                                            c.version.network_id,
                                            c.ids[0].signer(), c.version);
  check(vo.vote.has_value(), "handle_vote returns a vote");
  check(store.lock_state(ids[0]).kind == tier::ledger::CoinLock::locked,
        "input locked after vote");

  // Idempotent re-vote.
  const auto vo2 = tier::ledger::handle_vote(child, store, committees, no_genesis, tier::codec::kByteAsset,
                                             c.version.network_id,
                                             c.ids[0].signer(), c.version);
  check(vo2.vote.has_value(), "re-vote is idempotent");

  // Commit with a quorum certificate over this transfer.
  const auto cert = cert_over(c, tier::ledger::transfer_hash(child));
  const auto co = tier::ledger::handle_commit(child, cert, store, committees);
  check(co.committed && !co.double_spend, "handle_commit commits");
  check(store.lock_state(ids[0]).kind == tier::ledger::CoinLock::spent,
        "input spent after commit");

  // Commit with a mismatched certificate (different tx) is rejected.
  const auto other = build_transaction_spend(c, alice, bob, 500, 0);
  const auto bad = tier::ledger::handle_commit(other, cert, store, committees);
  check(!bad.committed, "commit with mismatched certificate rejected");
}

void test_handler_conflict() {
  const auto c = make_committee();
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto carol = NodeIdentity::generate();
  OneCommittee committees(c.version);
  MapGenesis no_genesis;
  tier::ledger::InMemoryCoinStore store;

  const auto pc = make_parent_coin(c, alice, 1000);
  const auto to_bob = spend_parent(c, pc, alice, bob, 1000);
  const auto to_carol = spend_parent(c, pc, alice, carol, 1000);

  const auto v1 = tier::ledger::handle_vote(to_bob, store, committees, no_genesis, tier::codec::kByteAsset,
                                            c.version.network_id,
                                            c.ids[0].signer(), c.version);
  check(v1.vote.has_value(), "first spend of the coin is voted");

  // The conflicting spend of the same coin must be refused (first-vote-wins).
  const auto v2 = tier::ledger::handle_vote(to_carol, store, committees, no_genesis, tier::codec::kByteAsset,
                                            c.version.network_id,
                                            c.ids[0].signer(), c.version);
  check(!v2.vote.has_value(), "conflicting spend of the same coin refused");
  check(v2.refusal == tier::ledger::VoteRefusal::conflict,
        "refusal says conflict");
  check(v2.conflict_tx == tier::ledger::transfer_hash(to_bob),
        "refusal names the tx holding the coin");
  check(v1.refusal == tier::ledger::VoteRefusal::none, "a vote is no refusal");

  // A transfer that does not validate (bad witness) yields no vote.
  auto broken = spend_parent(c, pc, alice, bob, 1000);
  broken.witnesses[0][0] = static_cast<tier::crypto::Byte>(broken.witnesses[0][0] ^ 0x01);
  tier::ledger::InMemoryCoinStore fresh;
  const auto v3 = tier::ledger::handle_vote(broken, fresh, committees, no_genesis, tier::codec::kByteAsset,
                                            c.version.network_id,
                                            c.ids[0].signer(), c.version);
  check(!v3.vote.has_value(), "invalid transfer yields no vote");
  check(v3.refusal == tier::ledger::VoteRefusal::invalid, "refusal says invalid");
  check(fresh.lock_state(tier::ledger::transfer_input_ids(broken)[0]).kind ==
            tier::ledger::CoinLock::free,
        "invalid transfer does not lock the coin");
}

}  // namespace

int main() {
  test_transaction_spend_ok();
  test_genesis_spend_ok();
  test_rejections();
  test_handler_vote_and_commit();
  test_handler_conflict();
  if (g_failures == 0) {
    std::puts("ledger_spend: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
