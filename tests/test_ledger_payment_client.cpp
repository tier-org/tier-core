// Client-side transfer construction (libs/ledger slice 3): build_genesis_spend
// produces a signed transfer that validate_transfer accepts, with correct change
// and conservation, and refuses to build a non-conserving or unowned spend.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <optional>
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
                                                   /*fee_asset_id=*/tier::codec::kByteAsset,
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
  const Output coin{owner_of(alice), tier::codec::kByteAsset, 1000};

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
  const Output coin{owner_of(alice), tier::codec::kByteAsset, 1000};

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
  const Output coin{owner_of(alice), tier::codec::kByteAsset, 1000};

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
                                                   /*fee_asset_id=*/tier::codec::kByteAsset,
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
  const Output coin{owner_of(alice), tier::codec::kByteAsset, 1000};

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
  const Output coin{owner_of(alice), tier::codec::kByteAsset, 1000};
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

// A ModuleAuthority that authorizes exactly one (module, tx_hash) pair.
class StubAuthority final : public tier::ledger::ModuleAuthority {
 public:
  StubAuthority(Owner owner, Digest256 tx) : owner_(owner), tx_(tx) {}
  [[nodiscard]] bool authorizes(const Digest256& module_id,
                                const tier::codec::TransferBody& /*body*/,
                                const Digest256& tx_hash,
                                tier::crypto::ByteSpan auth) const override {
    return module_id == owner_.id && tx_hash == tx_ && auth.size() == 1 && auth[0] == 0x01;
  }

 private:
  Owner owner_;
  Digest256 tx_;
};

void test_module_spend() {
  const auto bob = NodeIdentity::generate();
  const auto cv = make_committee(filled(0x3a));
  // A module(MDA)-owned genesis coin: keyless owner, id is the instance's MDA.
  const Owner mda{tier::codec::kOwnerKindModule, filled(0xab)};
  const Output coin{mda, tier::codec::kByteAsset, 1000};

  const auto t = tier::ledger::build_genesis_module_spend(cv, 0, coin,
                                                          owner_of(bob), 600, 10);
  check(t.has_value(), "module spend built");
  if (!t) {
    return;
  }
  // Keyless: the single input carries a zero owner_pub and a zero witness.
  check(t->witnesses.size() == 1 && t->witnesses[0] == tier::codec::Signature{},
        "module witness is zero");
  check(t->body.inputs.size() == 1 &&
            t->body.inputs[0].owner_pub == tier::crypto::Ed25519PublicKey{},
        "module input owner_pub is zero");
  // Change (1000-600-10=390) returns to the same MDA, staying under multisig.
  check(t->body.outputs.size() == 2 && t->body.outputs[1].owner.kind ==
                                           tier::codec::kOwnerKindModule &&
            t->body.outputs[1].owner.id == mda.id &&
            t->body.outputs[1].amount == 390,
        "change returns to the MDA");

  const auto tx = tier::ledger::transfer_hash(*t);
  std::vector<CommitteeVersion> versions;
  versions.push_back(cv);
  tier::ledger::VectorCommitteeSet committees(std::move(versions));
  tier::ledger::VectorGenesisCoins genesis(std::vector<Output>{coin});
  // The module's authorization travels outside the hashed body.
  auto authed = *t;
  authed.module_auths.push_back(tier::ledger::ModuleAuth{mda.id, {0x01}});

  // With no module authority, a module coin cannot be spent.
  check(!tier::ledger::validate_transfer(authed, committees, genesis, tier::codec::kByteAsset,
                                         cv.network_id, nullptr)
             .ok,
        "module spend rejected without authority");
  // An authority that attests the wrong tx_hash does not authorize it.
  StubAuthority wrong(mda, filled(0x00));
  check(!tier::ledger::validate_transfer(authed, committees, genesis, tier::codec::kByteAsset,
                                         cv.network_id, &wrong)
             .ok,
        "module spend rejected under wrong tx_hash");
  // The module attests this tx_hash: the spend validates.
  StubAuthority right(mda, tx);
  check(tier::ledger::validate_transfer(authed, committees, genesis, tier::codec::kByteAsset,
                                        cv.network_id, &right)
            .ok,
        "module spend validates with authority");
  // Without its authorization entry (or with one for another module) it does not.
  check(!tier::ledger::validate_transfer(*t, committees, genesis, tier::codec::kByteAsset, cv.network_id, &right).ok,
        "module spend rejected without its authorization");
  auto other = *t;
  other.module_auths.push_back(tier::ledger::ModuleAuth{filled(0xcd), {0x01}});
  check(!tier::ledger::validate_transfer(other, committees, genesis, tier::codec::kByteAsset, cv.network_id, &right).ok,
        "module spend rejected with another module's authorization");
  // The authorization survives the wire.
  const auto wire = tier::ledger::encode_transfer(authed);
  const auto back = tier::ledger::decode_transfer(tier::crypto::ByteSpan(wire.data(), wire.size()));
  check(back && back->module_auths.size() == 1 && back->module_auths[0].module_id == mda.id &&
            back->module_auths[0].auth == std::vector<tier::crypto::Byte>{0x01},
        "module authorization round-trips");

  // Conservation is still enforced: amount + fee must fit the coin.
  check(!tier::ledger::build_genesis_module_spend(cv, 0, coin, owner_of(bob),
                                                  1000, 1)
             .has_value(),
        "module spend rejects over-spend");
  // A key-owned coin cannot be spent through the module path.
  const Output key_coin{owner_of(bob), tier::codec::kByteAsset, 1000};
  check(!tier::ledger::build_genesis_module_spend(cv, 0, key_coin,
                                                  owner_of(bob), 10, 0)
             .has_value(),
        "module path rejects a key-owned coin");
}

// Multi-input spends: a genesis coin and a transaction coin together pay
// more than either holds, and validate; module coins likewise (keyless);
// mixed owners or assets, the same coin twice, more than kMaxTransferInputs
// coins, and an over-spend are refused.
void test_multi_input() {
  const auto committee = make_signed_committee(filled(0x6d));
  const auto& cv = committee.cv;
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const std::vector<Output> gen{Output{owner_of(alice), tier::codec::kByteAsset, 500},
                                Output{owner_of(alice), tier::codec::kByteAsset, 500},
                                Output{owner_of(bob), tier::codec::kByteAsset, 500}};

  // Alice's genesis coin 1 pays 300 to herself: a transaction coin of 300.
  const auto parent = tier::ledger::build_genesis_spend(
      cv, alice.signer(), 1, gen[1], owner_of(alice), 300, 0);
  const auto cert =
      parent ? certify(committee, tier::ledger::transfer_hash(*parent)) : std::nullopt;
  check(parent && cert, "parent built and certified");
  if (!parent || !cert) {
    return;
  }
  tier::ledger::SpendCoin g0;
  g0.coin = gen[0];
  g0.genesis_index = 0;
  const auto t0 = tier::ledger::tx_spend_coin(parent->body, *cert, 0);
  check(t0.has_value(), "tx coin view");
  if (!t0) {
    return;
  }
  const auto t = tier::ledger::build_spend(cv, &alice.signer(), {g0, *t0},
                                           owner_of(bob), 750, 5);
  check(t.has_value(), "two-input spend built");
  if (t) {
    check(t->body.inputs.size() == 2 && t->witnesses.size() == 2 &&
              t->input_proofs.size() == 1,
          "two inputs, two witnesses, one input proof (the tx coin)");
    check(t->body.outputs.size() == 2 && t->body.outputs[0].amount == 750 &&
              t->body.outputs[1].amount == 45 &&
              t->body.outputs[1].owner.id == owner_of(alice).id,
          "750 to bob, 45 change to alice");
    check(validates_full(*t, cv, gen), "two-input spend validates");
    const auto again = tier::ledger::build_spend(cv, &alice.signer(), {g0, *t0},
                                                 owner_of(bob), 750, 5);
    check(again && tier::ledger::transfer_hash(*again) ==
                       tier::ledger::transfer_hash(*t),
          "same coins, same order: same tx");
  }
  check(!tier::ledger::build_spend(cv, &alice.signer(), {g0, *t0}, owner_of(bob),
                                   800, 1)
             .has_value(),
        "over-spend refused");
  check(!tier::ledger::build_spend(cv, &alice.signer(), {g0, g0}, owner_of(bob), 10,
                                   0)
             .has_value(),
        "the same coin twice refused");
  tier::ledger::SpendCoin b2;
  b2.coin = gen[2];
  b2.genesis_index = 2;
  check(!tier::ledger::build_spend(cv, &alice.signer(), {g0, b2}, owner_of(bob), 10,
                                   0)
             .has_value(),
        "a coin of another owner refused");
  tier::ledger::SpendCoin other_asset = g0;
  other_asset.coin.asset_id = tier::codec::AssetId{7};
  other_asset.genesis_index = 5;
  check(!tier::ledger::build_spend(cv, &alice.signer(), {g0, other_asset},
                                   owner_of(bob), 10, 0)
             .has_value(),
        "mixed assets refused");
  std::vector<tier::ledger::SpendCoin> many;
  for (std::uint16_t i = 0; i <= tier::codec::kMaxTransferInputs; ++i) {
    tier::ledger::SpendCoin c = g0;
    c.genesis_index = i;
    many.push_back(c);
  }
  check(!tier::ledger::build_spend(cv, &alice.signer(), many, owner_of(bob), 10, 0)
             .has_value(),
        "more than kMaxTransferInputs coins refused");

  // Module coins: keyless, the shard authorizes the tx_hash.
  const Owner mda{tier::codec::kOwnerKindModule, filled(0xab)};
  const std::vector<Output> mgen{Output{mda, tier::codec::kByteAsset, 400}, Output{mda, tier::codec::kByteAsset, 400}};
  tier::ledger::SpendCoin m0;
  m0.coin = mgen[0];
  m0.genesis_index = 0;
  tier::ledger::SpendCoin m1 = m0;
  m1.coin = mgen[1];
  m1.genesis_index = 1;
  const auto mt =
      tier::ledger::build_spend(cv, nullptr, {m0, m1}, owner_of(bob), 700, 0);
  check(mt && mt->body.inputs.size() == 2 &&
            mt->witnesses == std::vector<tier::codec::Signature>(2) &&
            mt->body.outputs.size() == 2 && mt->body.outputs[1].owner.id == mda.id &&
            mt->body.outputs[1].amount == 100,
        "two-input module spend: keyless, change to the MDA");
  if (mt) {
    std::vector<CommitteeVersion> versions;
    versions.push_back(cv);
    tier::ledger::VectorCommitteeSet committees(std::move(versions));
    tier::ledger::VectorGenesisCoins genesis(mgen);
    StubAuthority right(mda, tier::ledger::transfer_hash(*mt));
    auto authed = *mt;
    authed.module_auths.push_back(tier::ledger::ModuleAuth{mda.id, {0x01}});
    check(tier::ledger::validate_transfer(authed, committees, genesis, tier::codec::kByteAsset,
                                          cv.network_id, &right)
              .ok,
          "two-input module spend validates with one authorization");
  }
  check(!tier::ledger::build_spend(cv, nullptr, {m0, g0}, owner_of(bob), 10, 0)
             .has_value(),
        "module and key coins together refused");
}

}  // namespace

int main() {
  test_spend_with_change();
  test_exact_spend_no_change();
  test_rejections();
  test_tx_spend();
  test_scan_owned_outputs();
  test_module_spend();
  test_multi_input();
  if (g_failures == 0) {
    std::puts("ledger_payment_client: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
