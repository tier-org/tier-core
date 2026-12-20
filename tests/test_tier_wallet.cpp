// apps/tier wallet logic, without a network: an in-memory genesis funds alice;
// she plans a payment to bob, a committee signs it, the parcel verifies, her
// coin is spent and her change recorded; bob ingests the parcel and can spend
// the received coin in turn. A tampered parcel, or one certified by another
// committee, is refused.
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "wallet.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::crypto::NodeIdentity;
namespace fs = std::filesystem;

constexpr const char* kNetwork = "wallet-test";

struct Committee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;
};

Committee make_committee(tier::crypto::Byte net) {
  Committee c;
  for (int i = 0; i < 4; ++i) {
    c.ids.push_back(NodeIdentity::generate());
  }
  std::sort(c.ids.begin(), c.ids.end(),
            [](const NodeIdentity& a, const NodeIdentity& b) {
              return a.public_key() < b.public_key();
            });
  c.version.network_id.fill(net);
  for (const auto& id : c.ids) {
    c.version.members.push_back({id.public_key(), 1});
  }
  return c;
}

// What tierd's transfer proxy returns on success: transfer + certificate.
std::vector<std::uint8_t> certify(const Committee& c,
                                  const tier::ledger::Transfer& t) {
  const auto h = tier::ledger::transfer_hash(t);
  std::vector<tier::codec::Vote> votes;
  for (const auto& id : c.ids) {
    votes.push_back(tier::ledger::make_vote(id.signer(), c.version, h));
  }
  const auto cert = tier::ledger::assemble_certificate(votes, c.version, h);
  check(cert.has_value(), "committee certifies");
  return cert ? tier::ledger::encode_transfer_commit(t, *cert)
              : std::vector<std::uint8_t>{};
}

std::uint64_t balance(const tier::client::Wallet& w) {
  std::uint64_t total = 0;
  for (const auto& c : w.store.spendable(w.owner_hex)) {
    total += c.amount;
  }
  return total;
}

void run(const fs::path& dir) {
  const auto c = make_committee(0x31);
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();

  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  gen.outputs.push_back(tier::codec::Output{
      tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, 0,
      1000});

  std::string err;
  auto aw = tier::client::open_wallet((dir / "alice.db").string(), kNetwork, gen,
                                      alice.public_key(), err);
  auto bw = tier::client::open_wallet((dir / "bob.db").string(), kNetwork, gen,
                                      bob.public_key(), err);
  check(aw.has_value() && bw.has_value(), "wallets open");
  if (!aw || !bw) {
    return;
  }
  check(balance(*aw) == 1000, "alice holds the genesis coin");
  check(balance(*bw) == 0, "bob starts empty");

  // Reopening ingests genesis idempotently.
  {
    auto again = tier::client::open_wallet((dir / "alice.db").string(), kNetwork,
                                           gen, alice.public_key(), err);
    check(again && balance(*again) == 1000, "genesis ingest is idempotent");
  }

  // Planning refuses what it cannot pay.
  check(!tier::client::plan_payment(*aw, alice,
                                    tier::client::owner_id_of(bob.public_key()),
                                    5000, 0, err)
             .has_value(),
        "overspend refused");
  check(!tier::client::plan_payment(*aw, bob,
                                    tier::client::owner_id_of(bob.public_key()),
                                    10, 0, err)
             .has_value(),
        "foreign identity refused");

  const auto spend = tier::client::plan_payment(
      *aw, alice, tier::client::owner_id_of(bob.public_key()), 400, 0, err);
  check(spend.has_value(), "alice plans 400 to bob");
  if (!spend) {
    return;
  }
  const auto parcel = certify(c, spend->transfer);
  const auto verified = tier::client::verify_parcel(
      gen, tier::crypto::ByteSpan(parcel.data(), parcel.size()));
  check(verified.has_value(), "parcel verifies");

  tier::client::apply_own_spend(*aw, *spend, parcel);
  check(balance(*aw) == 600, "alice keeps 600 change");

  const auto got = tier::client::ingest_parcel(*bw, parcel);
  check(got.size() == 1 && got[0].amount == 400, "bob ingests 400");
  check(balance(*bw) == 400, "bob's balance is 400");
  check(tier::client::ingest_parcel(*bw, parcel).size() == 1 && balance(*bw) == 400,
        "re-ingesting the same parcel does not double count");

  // Bob spends the received (transaction-kind) coin.
  const auto spend2 = tier::client::plan_payment(
      *bw, bob, tier::client::owner_id_of(alice.public_key()), 150, 0, err);
  check(spend2.has_value(), "bob plans a spend of the received coin");
  if (spend2) {
    const auto parcel2 = certify(c, spend2->transfer);
    tier::client::apply_own_spend(*bw, *spend2, parcel2);
    check(balance(*bw) == 250, "bob keeps 250 change");
    check(tier::client::ingest_parcel(*aw, parcel2).size() == 1 &&
              balance(*aw) == 750,
          "alice receives 150 back");
  }

  // Tampering breaks verification.
  auto bad = parcel;
  bad[bad.size() / 2] ^= 0x01;
  check(!tier::client::verify_parcel(
             gen, tier::crypto::ByteSpan(bad.data(), bad.size()))
             .has_value(),
        "tampered parcel refused");

  // A certificate from another committee is refused.
  const auto other = make_committee(0x31);
  const auto foreign = certify(other, spend->transfer);
  check(!tier::client::verify_parcel(
             gen, tier::crypto::ByteSpan(foreign.data(), foreign.size()))
             .has_value(),
        "parcel certified by another committee refused");

  // A wallet DB is bound to its network.
  check(!tier::client::open_wallet((dir / "alice.db").string(), kNetwork,
                                   [&] {
                                     auto g = gen;
                                     g.committee.network_id.fill(0x77);
                                     return g;
                                   }(),
                                   alice.public_key(), err)
             .has_value(),
        "wallet for another network id refused");
}

}  // namespace

int main() {
  const auto dir = fs::temp_directory_path() / "tier_wallet_test";
  fs::remove_all(dir);
  fs::create_directories(dir);
  run(dir);
  fs::remove_all(dir);
  if (g_failures == 0) {
    std::puts("tier_wallet: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
