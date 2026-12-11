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

}  // namespace

int main() {
  test_spend_with_change();
  test_exact_spend_no_change();
  test_rejections();
  if (g_failures == 0) {
    std::puts("ledger_payment_client: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
