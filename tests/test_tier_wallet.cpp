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
#include "tier/core/control.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "session.hpp"  // to_hex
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

// The genesis multisig: approvals are framed for the shard, only members may
// sign, set-config is validated, and a module-coin spend is deterministic.
void run_multisig() {
  namespace ms = tier::modules::multisig;
  const auto c = make_committee(0x41);
  const auto m1 = NodeIdentity::generate();
  const auto m2 = NodeIdentity::generate();
  const auto outsider = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();

  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  tier::ledger::GenesisModule mod;
  mod.type = ms::kType;
  mod.salt.fill(0x05);
  mod.threshold = 2;
  mod.members = {m1.public_key(), m2.public_key()};
  mod.mda = tier::codec::compute_module_address(
      ms::kType, tier::crypto::ByteSpan(mod.salt.data(), mod.salt.size()));
  gen.modules.push_back(mod);
  gen.outputs.push_back(tier::codec::Output{
      tier::ledger::Owner{tier::codec::kOwnerKindModule, mod.mda}, 0, 5000});
  gen.outputs.push_back(tier::codec::Output{
      tier::ledger::Owner{1, tier::client::owner_id_of(bob.public_key())}, 0, 7});

  std::string err;
  const auto found = tier::client::genesis_multisig(gen, err);
  check(found && found->members.size() == 2 && found->threshold == 2,
        "genesis multisig found");
  {
    auto two = gen;
    two.modules.push_back(mod);
    check(!tier::client::genesis_multisig(two, err).has_value(),
          "two multisig modules refused");
    auto none = gen;
    none.modules.clear();
    check(!tier::client::genesis_multisig(none, err).has_value(),
          "missing multisig module reported");
  }

  const auto bob_owner = tier::client::owner_id_of(bob.public_key());
  const auto t1 = tier::client::plan_module_spend(gen, 0, bob_owner, 1200, 0, err);
  const auto t2 = tier::client::plan_module_spend(gen, 0, bob_owner, 1200, 0, err);
  check(t1 && t2, "module spend builds");
  if (t1 && t2) {
    check(tier::ledger::transfer_hash(*t1) == tier::ledger::transfer_hash(*t2),
          "module spend is deterministic (same tx hash for every member)");
  }
  check(!tier::client::plan_module_spend(gen, 1, bob_owner, 1, 0, err).has_value(),
        "key-owned coin refused for a module spend");
  check(!tier::client::plan_module_spend(gen, 9, bob_owner, 1, 0, err).has_value(),
        "out-of-range coin refused");
  check(!tier::client::plan_module_spend(gen, 0, bob_owner, 6000, 0, err)
             .has_value(),
        "module overspend refused");

  tier::crypto::Digest256 tx{};
  if (t1) {
    tx = tier::ledger::transfer_hash(*t1);
  }
  const auto f2 = tier::client::multisig_approve_frame(mod.members, m2, tx, err);
  check(f2.has_value(), "member approves");
  if (f2) {
    check(f2->size() > 2 &&
              (*f2)[0] == static_cast<tier::crypto::Byte>(
                              tier::core::ControlType::shard_message) &&
              (*f2)[1] == 2,
          "approval is a shard kSubmit frame");
    const auto direct = ms::encode_spend_approve(
        tx, 1,
        [&] {
          const auto sig =
              m2.signer().sign(tier::crypto::ByteSpan(tx.data(), tx.size()));
          return std::vector<tier::crypto::Byte>(sig.begin(), sig.end());
        }());
    check(std::vector<tier::crypto::Byte>(f2->begin() + 2, f2->end()) == direct,
          "approval carries the member index and signature");
  }
  check(!tier::client::multisig_approve_frame(mod.members, outsider, tx, err)
             .has_value(),
        "outsider cannot approve");

  check(tier::client::multisig_set_config_frame(
            mod.members, m1, 0, 1, {m1.public_key()}, err)
            .has_value(),
        "member approves a set-config");
  check(!tier::client::multisig_set_config_frame(mod.members, m1, 0, 2,
                                                 {m1.public_key()}, err)
             .has_value(),
        "set-config threshold above members refused");
  check(!tier::client::multisig_set_config_frame(mod.members, outsider, 0, 1,
                                                 {m1.public_key()}, err)
             .has_value(),
        "outsider cannot approve a set-config");
}

// Multisig coins in the wallet: the genesis instance is tracked on open, its
// genesis coin recorded under the MDA; a spend is planned from a free coin,
// the commit marks the input spent and records the change for every member,
// the change (a transaction coin) can be spent again with its proof, and a
// payment into the multisig is recorded too.
void run_multisig_coins(const fs::path& dir) {
  namespace ms = tier::modules::multisig;
  const auto c = make_committee(0x51);
  const auto m1 = NodeIdentity::generate();
  const auto m2 = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();

  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  tier::ledger::GenesisModule mod;
  mod.type = ms::kType;
  mod.salt.fill(0x06);
  mod.threshold = 2;
  mod.members = {m1.public_key(), m2.public_key()};
  mod.mda = tier::codec::compute_module_address(
      ms::kType, tier::crypto::ByteSpan(mod.salt.data(), mod.salt.size()));
  gen.modules.push_back(mod);
  gen.outputs.push_back(tier::codec::Output{
      tier::ledger::Owner{tier::codec::kOwnerKindModule, mod.mda}, 0, 5000});
  gen.outputs.push_back(tier::codec::Output{
      tier::ledger::Owner{1, tier::client::owner_id_of(bob.public_key())}, 0, 70});

  std::string err;
  auto w1 = tier::client::open_wallet((dir / "m1.db").string(), kNetwork, gen,
                                      m1.public_key(), err);
  auto w2 = tier::client::open_wallet((dir / "m2.db").string(), kNetwork, gen,
                                      m2.public_key(), err);
  auto bw = tier::client::open_wallet((dir / "mbob.db").string(), kNetwork, gen,
                                      bob.public_key(), err);
  check(w1 && w2 && bw, "member wallets open");
  if (!w1 || !w2 || !bw) {
    return;
  }
  const std::string mda_hex = tier::client::to_hex(mod.mda);
  auto ms_balance = [&](const tier::client::Wallet& w) {
    std::uint64_t t = 0;
    for (const auto& coin : w.store.spendable(mda_hex)) {
      t += coin.amount;
    }
    return t;
  };
  const auto tracked = w1->store.multisig("foundation");
  check(tracked && tracked->mda == mda_hex, "genesis multisig tracked as foundation");
  check(ms_balance(*w1) == 5000, "multisig genesis coin recorded");

  const tier::ledger::Owner to_bob{1, tier::client::owner_id_of(bob.public_key())};
  const auto planned =
      tier::client::plan_multisig_spend(*w1, mod.mda, to_bob, 1200, 0, {}, err);
  check(planned.has_value(), "multisig spend planned from the genesis coin");
  if (!planned) {
    return;
  }
  const auto same = tier::client::plan_module_spend(gen, 0, to_bob.id, 1200, 0, err);
  check(same && tier::ledger::transfer_hash(*same) ==
                    tier::ledger::transfer_hash(planned->transfer),
        "same tx as the genesis-index builder");
  check(!tier::client::plan_multisig_spend(*w1, mod.mda, to_bob, 1200, 0,
                                           {planned->coins[0].coin_id}, err)
             .has_value(),
        "a coin of an open proposal is skipped");

  const auto parcel = certify(c, planned->transfer);
  (void)tier::client::ingest_parcel(*w1, parcel);
  check(ms_balance(*w1) == 3800, "proposer: input spent, change recorded");
  const auto got2 = tier::client::ingest_parcel(*w2, parcel);
  check(got2.size() == 1 && ms_balance(*w2) == 3800,
        "other member: input spent, change recorded");

  // Spend the change (a transaction-kind module coin).
  const auto planned2 =
      tier::client::plan_multisig_spend(*w2, mod.mda, to_bob, 800, 0, {}, err);
  check(planned2.has_value() && planned2->transfer.input_proofs.size() == 1,
        "change coin spend carries its input proof");
  if (planned2) {
    const auto rebuilt =
        tier::client::module_transfer_from_body(*w1, planned2->transfer.body, err);
    check(rebuilt && tier::ledger::encode_transfer_submit(*rebuilt) ==
                         tier::ledger::encode_transfer_submit(planned2->transfer),
          "any member rebuilds the submit-ready transfer from the body");
  }

  // Bob pays into the multisig.
  const tier::ledger::Owner to_ms{tier::codec::kOwnerKindModule, mod.mda};
  const auto pay = tier::client::plan_payment_to(*bw, bob, to_ms, 50, 0, err);
  check(pay.has_value(), "bob plans a payment into the multisig");
  if (pay) {
    const auto pparcel = certify(c, pay->transfer);
    const auto in = tier::client::ingest_parcel(*w1, pparcel);
    check(in.size() == 1 && in[0].owner_id == mda_hex && ms_balance(*w1) == 3850,
          "payment into the multisig recorded by a member");
  }
}

}  // namespace

// A spend is kept as pending, its coin reserved, until it commits: the coin
// is not offered to another spend, a commit of the same spend settles it, a
// commit of a different spend of the coin frees the pending one's other
// coins, and abandoning frees the coin.
void run_pending(const fs::path& dir) {
  const auto c = make_committee(0x41);
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  for (int i = 0; i < 2; ++i) {
    gen.outputs.push_back(tier::codec::Output{
        tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, 0,
        500});
  }
  std::string err;
  auto aw = tier::client::open_wallet((dir / "pending.db").string(), kNetwork,
                                      gen, alice.public_key(), err);
  check(aw.has_value(), "wallet opens");
  if (!aw) {
    return;
  }
  const auto to_bob = tier::client::owner_id_of(bob.public_key());
  const auto s1 = tier::client::plan_payment(*aw, alice, to_bob, 300, 0, err);
  check(s1.has_value(), "plan 300");
  if (!s1) {
    return;
  }
  const auto tx1 = tier::client::to_hex(tier::ledger::transfer_hash(s1->transfer));
  tier::cli::PendingSpend p1;
  p1.tx_hash = tx1;
  p1.owner_id = aw->owner_hex;
  p1.transfer = tier::ledger::encode_transfer_submit(s1->transfer);
  p1.recipients = {tier::client::to_hex(bob.public_key())};
  check(aw->store.reserve_spend(p1, {s1->coins[0].coin_id}), "spend 1 reserved");
  check(aw->store.reserve_spend(p1, {s1->coins[0].coin_id}),
        "reserving the same spend again is fine (a resubmit)");
  check(balance(*aw) == 500, "the reserved coin is not spendable");
  const auto c1 = aw->store.coin(s1->coins[0].coin_id);
  check(c1 && c1->status == 1 && c1->spent_tx == tx1, "coin marked in spend 1");
  const auto pend = aw->store.pending_spends(aw->owner_hex);
  check(pend.size() == 1 && pend[0].tx_hash == tx1 &&
            pend[0].recipients == p1.recipients && pend[0].transfer == p1.transfer,
        "pending spend recorded with its transfer and recipients");

  // Another spend may not take the reserved coin.
  tier::cli::PendingSpend other = p1;
  other.tx_hash = std::string(64, 'e');
  check(!aw->store.reserve_spend(other, {s1->coins[0].coin_id}),
        "a different spend of the reserved coin is refused");

  // The planner offers only the other coin.
  const auto s2 = tier::client::plan_payment(*aw, alice, to_bob, 200, 0, err);
  check(s2 && s2->coins[0].coin_id != s1->coins[0].coin_id,
        "next spend uses the free coin");

  // Spend 1 commits (its parcel comes in): coin spent, pending gone, change in.
  const auto parcel1 = certify(c, s1->transfer);
  (void)tier::client::ingest_parcel(*aw, parcel1);
  const auto c1b = aw->store.coin(s1->coins[0].coin_id);
  check(c1b && c1b->status == 2 && c1b->spent_tx == tx1, "coin spent in spend 1");
  check(aw->store.pending_spends(aw->owner_hex).empty(), "pending spend settled");
  check(balance(*aw) == 500 + 200, "free coin + 200 change");

  // A pending spend superseded by a different committed spend of its coin is
  // dropped and its other coin freed.
  if (s2) {
    const auto tx2 = tier::client::to_hex(tier::ledger::transfer_hash(s2->transfer));
    tier::cli::PendingSpend p2 = p1;
    p2.tx_hash = tx2;
    p2.transfer = tier::ledger::encode_transfer_submit(s2->transfer);
    check(aw->store.reserve_spend(p2, {s2->coins[0].coin_id}), "spend 2 reserved");
    check(aw->store.abandon_pending(tx2), "abandon spend 2");
    const auto c2 = aw->store.coin(s2->coins[0].coin_id);
    check(c2 && c2->status == 0 && c2->spent_tx.empty(),
          "abandoned spend's coin is spendable again");
    check(!aw->store.abandon_pending(tx2), "abandoning twice reports nothing");
  }
}

// Multi-input: 800 from two coins of 500 (the planner picks both, the spend
// commits, change 200); coin selection prefers one covering coin, uses the
// fewest coins, and says why when it cannot pay; consolidation merges coins.
void run_multi_input(const fs::path& dir) {
  const auto c = make_committee(0x51);
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  for (int i = 0; i < 2; ++i) {
    gen.outputs.push_back(tier::codec::Output{
        tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, 0,
        500});
  }
  std::string err;
  auto aw = tier::client::open_wallet((dir / "multi_a.db").string(), kNetwork, gen,
                                      alice.public_key(), err);
  auto bw = tier::client::open_wallet((dir / "multi_b.db").string(), kNetwork, gen,
                                      bob.public_key(), err);
  check(aw && bw, "wallets open");
  if (!aw || !bw) {
    return;
  }
  const auto to_bob = tier::client::owner_id_of(bob.public_key());
  check(!tier::client::plan_payment(*aw, alice, to_bob, 1001, 0, err).has_value() &&
            err.find("not enough funds") != std::string::npos,
        "over the balance: not enough funds");
  const auto one = tier::client::plan_payment(*aw, alice, to_bob, 400, 0, err);
  check(one && one->coins.size() == 1, "400: one coin covers it");

  const auto s = tier::client::plan_payment(*aw, alice, to_bob, 800, 0, err);
  check(s && s->coins.size() == 2 && s->transfer.body.inputs.size() == 2,
        "800 from two coins of 500");
  if (!s) {
    return;
  }
  const auto parcel = certify(c, s->transfer);
  check(tier::client::verify_parcel(
            gen, tier::crypto::ByteSpan(parcel.data(), parcel.size()))
            .has_value(),
        "two-input parcel verifies");
  (void)tier::client::ingest_parcel(*aw, parcel);
  check(balance(*aw) == 200, "alice: both coins spent, 200 change");
  (void)tier::client::ingest_parcel(*bw, parcel);
  check(balance(*bw) == 800, "bob receives 800");

  // Selection on its own.
  auto coin = [](const char* id, std::uint64_t amount) {
    tier::cli::WalletCoin w;
    w.coin_id = id;
    w.amount = amount;
    return w;
  };
  const std::vector<tier::cli::WalletCoin> pool{coin("a", 10), coin("b", 60),
                                                coin("c", 30), coin("d", 50)};
  auto pick = tier::client::select_coins(pool, 55, err);
  check(pick && pick->size() == 1 && (*pick)[0].coin_id == "b",
        "smallest single covering coin");
  pick = tier::client::select_coins(pool, 100, err);
  check(pick && pick->size() == 2 && (*pick)[0].coin_id == "d" &&
            (*pick)[1].coin_id == "b",
        "fewest coins, ordered by amount");
  pick = tier::client::select_coins(pool, 151, err);
  check(!pick && err.find("not enough funds") != std::string::npos,
        "151 of 150: not enough funds");
  std::vector<tier::cli::WalletCoin> dust;
  for (int i = 0; i < 20; ++i) {
    dust.push_back(coin(i < 10 ? "0" : "1", 1));
    dust.back().coin_id += std::to_string(i);
  }
  pick = tier::client::select_coins(dust, 17, err);
  check(!pick && err.find("consolidate") != std::string::npos,
        "more coins than one transfer takes: consolidate");
  pick = tier::client::select_coins(dust, 16, err);
  check(pick && pick->size() == 16, "16 coins fit one transfer");

  // Consolidation: bob has one coin - nothing to merge; alice after a payment
  // back has two.
  check(!tier::client::plan_consolidation(*bw, bob, 0, err).has_value(),
        "one coin: nothing to merge");
  const auto back = tier::client::plan_payment(
      *bw, bob, tier::client::owner_id_of(alice.public_key()), 100, 0, err);
  if (back) {
    const auto p2 = certify(c, back->transfer);
    (void)tier::client::ingest_parcel(*aw, p2);
  }
  const auto merge = tier::client::plan_consolidation(*aw, alice, 0, err);
  check(merge && merge->coins.size() == 2 && merge->transfer.body.outputs.size() == 1 &&
            merge->transfer.body.outputs[0].amount == 300,
        "alice merges 200 + 100 into one coin of 300");
  if (merge) {
    const auto p3 = certify(c, merge->transfer);
    (void)tier::client::ingest_parcel(*aw, p3);
    check(balance(*aw) == 300 && aw->store.spendable(aw->owner_hex).size() == 1,
          "one coin of 300 after the merge");
  }
}

int main() {
  const auto dir = fs::temp_directory_path() / "tier_wallet_test";
  fs::remove_all(dir);
  fs::create_directories(dir);
  run(dir);
  run_multisig();
  run_multisig_coins(dir);
  run_pending(dir);
  run_multi_input(dir);
  fs::remove_all(dir);
  if (g_failures == 0) {
    std::puts("tier_wallet: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
