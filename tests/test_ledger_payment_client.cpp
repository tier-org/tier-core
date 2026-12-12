// Client-side transfer construction (libs/ledger slice 3): build_genesis_spend
// produces a signed transfer that validate_transfer accepts, with correct change
// and conservation, and refuses to build a non-conserving or unowned spend.
#include <algorithm>
#include <cstdio>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_client.hpp"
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

using tier::codec::CommitteeMember;
using tier::codec::CommitteeVersion;
using tier::codec::Output;
using tier::codec::Owner;
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;

Owner owner_of(const NodeIdentity& id) {
  return Owner{1, tier::crypto::sha256(id.public_key())};
}

CommitteeVersion make_committee(const Digest256& network_id) {
  CommitteeVersion cv;
  cv.network_id = network_id;
  cv.number = 0;
  std::vector<tier::crypto::Ed25519PublicKey> keys;
  keys.reserve(4);
  for (int i = 0; i < 4; ++i) {
    keys.push_back(NodeIdentity::generate().public_key());
  }
  std::sort(keys.begin(), keys.end());
  for (const auto& k : keys) {
    cv.members.push_back(CommitteeMember{k, 1});
  }
  return cv;
}

Digest256 filled(tier::crypto::Byte b) {
  Digest256 d{};
  d.fill(b);
  return d;
}

bool validates(const tier::ledger::Transfer& t, const CommitteeVersion& cv,
               const Output& coin) {
  std::vector<CommitteeVersion> versions;
  versions.push_back(cv);
  tier::ledger::VectorCommitteeSet committees(std::move(versions));
  tier::ledger::VectorGenesisCoins genesis(std::vector<Output>{coin});
  const auto res = tier::ledger::validate_transfer(t, committees, genesis,
                                                   /*fee_asset_id=*/0,
                                                   cv.network_id);
  if (!res.ok) {
    std::fprintf(stderr, "  validate_transfer: %s\n", res.reason);
  }
  return res.ok;
}

void test_spend_with_change() {
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto cv = make_committee(filled(0x5e));
  const Output coin{owner_of(alice), 0, 1000};

  const auto t = tier::ledger::build_genesis_spend(cv, alice.signer(), 0, coin,
                                                   owner_of(bob), 600, 10);
  check(t.has_value(), "spend built");
  if (!t) {
    return;
  }
  check(validates(*t, cv, coin), "spend validates");
  check(t->body.outputs.size() == 2, "payment + change outputs");
  if (t->body.outputs.size() == 2) {
    check(t->body.outputs[0].amount == 600, "recipient gets amount");
    check(t->body.outputs[1].amount == 390, "change = input - amount - fee");
    check(t->body.outputs[1].owner.id == owner_of(alice).id, "change back to owner");
  }
  check(t->body.fee == 10, "fee set");
}

void test_exact_spend_no_change() {
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto cv = make_committee(filled(0x11));
  const Output coin{owner_of(alice), 0, 1000};

  const auto t = tier::ledger::build_genesis_spend(cv, alice.signer(), 0, coin,
                                                   owner_of(bob), 990, 10);
  check(t.has_value(), "exact spend built");
  if (t) {
    check(t->body.outputs.size() == 1, "no change output when remainder is zero");
    check(validates(*t, cv, coin), "exact spend validates");
  }
}

void test_rejections() {
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto cv = make_committee(filled(0x22));
  const Output coin{owner_of(alice), 0, 1000};

  check(!tier::ledger::build_genesis_spend(cv, alice.signer(), 0, coin,
                                           owner_of(bob), 0, 0)
             .has_value(),
        "zero amount refused");
  check(!tier::ledger::build_genesis_spend(cv, alice.signer(), 0, coin,
                                           owner_of(bob), 1000, 1)
             .has_value(),
        "amount + fee over coin refused");
  // bob cannot spend alice's coin: his key does not match coin.owner.
  check(!tier::ledger::build_genesis_spend(cv, bob.signer(), 0, coin,
                                           owner_of(bob), 10, 0)
             .has_value(),
        "wrong owner key refused");
}

// A committee plus the member identities, so tests can both anchor to it and
// sign real votes for it.
struct SignedCommittee {
  CommitteeVersion cv;
  std::vector<NodeIdentity> members;  // parallel to cv.members, same key order
};

SignedCommittee make_signed_committee(const Digest256& network_id) {
  std::vector<NodeIdentity> ids;
  ids.reserve(4);
  for (int i = 0; i < 4; ++i) {
    ids.push_back(NodeIdentity::generate());
  }
  std::sort(ids.begin(), ids.end(), [](const NodeIdentity& a,
                                       const NodeIdentity& b) {
    return a.public_key() < b.public_key();
  });
  SignedCommittee c;
  c.cv.network_id = network_id;
  c.cv.number = 0;
  for (const auto& id : ids) {
    c.cv.members.push_back(CommitteeMember{id.public_key(), 1});
  }
  c.members = std::move(ids);
  return c;
}

// A quorum certificate over tx_hash from the first 3 of 4 members (weight 3 > 2/3
// of 4).
std::optional<tier::codec::Certificate> certify(const SignedCommittee& c,
                                                const Digest256& tx_hash) {
  std::vector<tier::codec::Vote> votes;
  for (std::size_t i = 0; i < c.members.size() && i < 3; ++i) {
    votes.push_back(tier::ledger::make_vote(c.members[i].signer(), c.cv, tx_hash));
  }
  return tier::ledger::assemble_certificate(votes, c.cv, tx_hash);
}

bool validates_full(const tier::ledger::Transfer& t, const CommitteeVersion& cv,
                    const std::vector<Output>& genesis_coins) {
  std::vector<CommitteeVersion> versions;
  versions.push_back(cv);
  tier::ledger::VectorCommitteeSet committees(std::move(versions));
  tier::ledger::VectorGenesisCoins genesis(genesis_coins);
  const auto res = tier::ledger::validate_transfer(t, committees, genesis,
                                                   /*fee_asset_id=*/0,
                                                   cv.network_id);
  if (!res.ok) {
    std::fprintf(stderr, "  validate_transfer: %s\n", res.reason);
  }
  return res.ok;
}

void test_tx_spend() {
  const auto committee = make_signed_committee(filled(0x5e));
  const auto& cv = committee.cv;
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto carol = NodeIdentity::generate();
  const Output coin{owner_of(alice), 0, 1000};

  // Parent: alice spends her genesis coin, 700 to bob, 300 change to alice.
  const auto parent = tier::ledger::build_genesis_spend(
      cv, alice.signer(), 0, coin, owner_of(bob), 700, 0);
  check(parent.has_value(), "parent spend built");
  if (!parent) {
    return;
  }
  const auto parent_tx = tier::ledger::transfer_hash(*parent);
  const auto cert = certify(committee, parent_tx);
  check(cert.has_value(), "parent certified");
  if (!cert) {
    return;
  }

  // Child: bob spends the coin he received (output index 0), 500 to carol.
  const auto child = tier::ledger::build_tx_spend(
      cv, bob.signer(), parent->body, *cert, 0, owner_of(carol), 500, 0);
  check(child.has_value(), "tx spend built");
  if (child) {
    check(child->input_proofs.size() == 1, "carries one input proof");
    check(validates_full(*child, cv, {coin}), "tx spend validates");
    check(child->body.outputs.size() == 2, "payment + change outputs");
    if (child->body.outputs.size() == 2) {
      check(child->body.outputs[0].amount == 500, "carol gets 500");
      check(child->body.outputs[1].amount == 200, "bob change 200");
      check(child->body.outputs[1].owner.id == owner_of(bob).id,
            "change back to bob");
    }
  }

  // carol cannot spend bob's output; an out-of-range index is refused.
  check(!tier::ledger::build_tx_spend(cv, carol.signer(), parent->body, *cert, 0,
                                      owner_of(carol), 100, 0)
             .has_value(),
        "wrong owner tx spend refused");
  check(!tier::ledger::build_tx_spend(cv, bob.signer(), parent->body, *cert, 9,
                                      owner_of(carol), 100, 0)
             .has_value(),
        "out-of-range output index refused");
}

void test_scan_owned_outputs() {
  const auto committee = make_signed_committee(filled(0x33));
  const auto& cv = committee.cv;
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const Output coin{owner_of(alice), 0, 1000};
  const auto parent = tier::ledger::build_genesis_spend(
      cv, alice.signer(), 0, coin, owner_of(bob), 700, 0);
  check(parent.has_value(), "parent built");
  if (!parent) {
    return;
  }
  // outputs: [0] = bob 700, [1] = alice change 300.
  const auto bob_outs =
      tier::ledger::scan_owned_outputs(parent->body, owner_of(bob).id);
  check(bob_outs.size() == 1, "bob owns exactly one output");
  if (bob_outs.size() == 1) {
    check(bob_outs[0].output_index == 0, "bob output index 0");
    check(bob_outs[0].output.amount == 700, "bob amount 700");
    const auto expect = tier::codec::compute_coin_id(
        tier::ledger::transfer_hash(*parent), 0);
    check(bob_outs[0].coin_id == expect, "coin_id derived from tx hash");
  }
  const auto alice_outs =
      tier::ledger::scan_owned_outputs(parent->body, owner_of(alice).id);
  check(alice_outs.size() == 1 && alice_outs[0].output.amount == 300,
        "alice owns the 300 change");
  // A stranger owns nothing.
  const auto carol = NodeIdentity::generate();
  check(tier::ledger::scan_owned_outputs(parent->body, owner_of(carol).id)
            .empty(),
        "stranger owns no outputs");
}

}  // namespace

int main() {
  test_spend_with_change();
  test_exact_spend_no_change();
  test_rejections();
  test_tx_spend();
  test_scan_owned_outputs();
  if (g_failures == 0) {
    std::puts("ledger_payment_client: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
