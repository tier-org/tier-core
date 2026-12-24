// apps/tier wallet logic, without a network: an in-memory genesis funds alice;
// she plans a payment to bob, a committee signs it, the parcel verifies, her
// coin is spent and her change recorded; bob ingests the parcel and can spend
// the received coin in turn. A tampered parcel, or one certified by another
// committee, is refused.
#include <algorithm>
#include <cstdio>
#include <map>
#include <optional>
#include <filesystem>
#include <string>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/core/control.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/instance.hpp"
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

// The client side of the multisig: the genesis multisig is tracked by label;
// a registry request is framed as a shard kSubmit; payout lists parse with
// line-numbered errors; the multisig's coins come from keeper records (a coin
// the keepers drop is gone); proposals, payments and votes are stored and
// assembled; the executor's parts and consolidation pass the real ledger
// validation against a registry; the payout's recipient takes in the bare
// commit and spends the coin with it as the proof.
tier::modules::multisig::Signature sign_ms(const NodeIdentity& id,
                                           const tier::crypto::Digest256& d) {
  const auto s = id.signer().sign(tier::crypto::ByteSpan(d.data(), d.size()));
  tier::modules::multisig::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

std::vector<std::uint8_t> keeper_record(tier::keeper::RecordType type,
                                        const tier::crypto::Digest256& recipient,
                                        std::vector<std::uint8_t> data) {
  tier::keeper::Record r;
  r.type = type;
  r.recipient = recipient;
  r.data = std::move(data);
  return tier::keeper::encode_record(r);
}

void run_multisig(const fs::path& dir) {
  namespace ms = tier::modules::multisig;
  const auto c = make_committee(0x41);
  const auto m1 = NodeIdentity::generate();
  const auto m2 = NodeIdentity::generate();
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
  const tier::ledger::Owner self{tier::codec::kOwnerKindModule, mod.mda};
  gen.outputs.push_back(tier::codec::Output{self, 0, 5000});
  gen.outputs.push_back(tier::codec::Output{self, 0, 70});
  gen.outputs.push_back(tier::codec::Output{self, 0, 30});

  std::string err;
  check(tier::client::genesis_multisigs(gen).size() == 1, "genesis multisig found");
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
  const auto tracked = w1->store.multisig("foundation");
  check(tracked && tracked->mda == mda_hex, "genesis multisig tracked as foundation");
  check(w1->store.spendable(mda_hex).empty(), "no multisig coins before the keepers are asked");
  check(tier::client::member_index(mod.members, m2.public_key()) == 1 &&
            !tier::client::member_index(mod.members, bob.public_key()),
        "member index");

  // The registry (what the shard holds), member 0 the executor.
  ms::RegistryModule registry_module;
  const ms::SignerConfig signers{mod.threshold, mod.members};
  const auto rcfg = ms::encode_registry_config({ms::GenesisInstance{mod.mda, signers}});
  tier::state::Instance registry(registry_module,
                                 tier::crypto::ByteSpan(rcfg.data(), rcfg.size()));
  const auto claim =
      ms::encode_claim(mod.mda, 0, 0, 0, sign_ms(m1, ms::claim_digest(mod.mda, 0, 0, 0)));
  const auto frame = tier::client::shard_submit_frame(claim);
  check(frame.size() == claim.size() + 2 &&
            frame[0] == static_cast<tier::crypto::Byte>(tier::core::ControlType::shard_message) &&
            frame[1] == 2,
        "registry request framed as a shard kSubmit");
  check(registry.submit(tier::crypto::ByteSpan(claim.data(), claim.size())).ok,
        "member 0 claims the executor");
  const auto cfg = ms::read_config(registry.state(), mod.mda);
  check(cfg && cfg->executor == std::optional<std::uint16_t>(0), "executor in the registry");
  if (!cfg) {
    return;
  }
  std::map<tier::crypto::Digest256, tier::crypto::Digest256> locks;
  struct Authority final : tier::ledger::ModuleAuthority {
    const tier::state::StateView* state = nullptr;
    ms::LockLookup lookup;
    [[nodiscard]] bool authorizes(const tier::crypto::Digest256& module_id,
                                  const tier::codec::TransferBody& body,
                                  const tier::crypto::Digest256& tx_hash,
                                  tier::crypto::ByteSpan auth) const override {
      return ms::verify_spend(*state, lookup, module_id, body, tx_hash, auth);
    }
  } authority;
  authority.state = &registry.state();
  authority.lookup = [&locks](const tier::crypto::Digest256& coin) {
    const auto it = locks.find(coin);
    return it == locks.end() ? std::nullopt : std::optional<tier::crypto::Digest256>(it->second);
  };
  const tier::ledger::VectorCommitteeSet committees({c.version});
  const tier::ledger::VectorGenesisCoins genesis_coins(gen.outputs);
  const auto valid = [&](const tier::ledger::Transfer& t) {
    return tier::ledger::validate_transfer(t, committees, genesis_coins, 0, c.version.network_id,
                                           &authority)
        .ok;
  };

  // The keepers hold the genesis coins: they become the multisig's coins.
  std::vector<std::vector<std::uint8_t>> records;
  for (std::uint16_t i = 0; i < 3; ++i) {
    records.push_back(keeper_record(tier::keeper::RecordType::genesis, mod.mda,
                                    tier::keeper::encode_genesis_data(i)));
  }
  auto intake = tier::client::ingest_multisig_records(*w1, mod.mda, records);
  check(intake.added == 3 && intake.coins == 3, "genesis records become the multisig's coins");
  intake = tier::client::ingest_multisig_records(*w1, mod.mda, records);
  check(intake.added == 0 && intake.gone == 0 && intake.coins == 3, "a repeated intake is a no-op");

  // Payout lists.
  const std::string bob_addr = tier::client::address_of(bob.public_key());
  const std::string ms_addr = tier::client::module_address_of(mod.mda);
  const auto list = tier::client::parse_payments(
      "# payroll\n" + bob_addr + ",100\r\n\n  " + ms_addr + " , 7 \n" + bob_addr + ",3,2\n", err);
  check(list && list->size() == 3 && (*list)[0].output.amount == 100 && (*list)[0].hint &&
            *(*list)[0].hint == bob.public_key() &&
            (*list)[0].output.owner.id == tier::client::owner_id_of(bob.public_key()) &&
            (*list)[1].output.owner.kind == tier::codec::kOwnerKindModule &&
            (*list)[1].output.owner.id == mod.mda && !(*list)[1].hint &&
            (*list)[2].output.asset_id == 2,
        "payout list parses (comments, CRLF, blanks, spaces, asset)");
  check(list && tier::client::part_size_for(*list) == tier::codec::kMaxTransferOutputs - 2,
        "part size leaves one change output per asset");
  check(!tier::client::parse_payments(bob_addr + ",0\n", err) && err.find("line 1") == 0,
        "zero amount refused with its line");
  check(!tier::client::parse_payments("\n" + bob_addr + "\n", err) && err.find("line 2") == 0,
        "missing amount refused with its line");
  check(!tier::client::parse_payments(bob_addr + ",18446744073709551616\n", err),
        "amount overflow refused");
  check(!tier::client::parse_payments("# nothing\n", err), "empty list refused");

  // A payout of 16 payments (two parts): bob 1200, 15 others 10 each.
  std::vector<ms::Payment> pays;
  pays.push_back(*tier::client::payment_to(bob_addr, 1200));
  for (int i = 0; i < 15; ++i) {
    pays.push_back(*tier::client::payment_to(
        tier::client::address_of(NodeIdentity::generate().public_key()), 10));
  }
  ms::Proposal p;
  p.kind = ms::kKindPay;
  p.mda = mod.mda;
  p.creator = m2.public_key();
  p.memo = "march";
  p.slot = 77;
  p.part_size = tier::client::part_size_for(pays);
  p.payments = static_cast<std::uint32_t>(pays.size());
  const auto intent = ms::make_intent(mod.mda, p.slot,
                                      ms::split_parts(tier::client::outputs_of(pays), p.part_size));
  p.root = intent.root;
  p.parts = intent.parts;
  p.sig = sign_ms(m2, ms::proposal_digest(p));
  check(p.parts == 2, "16 payments make two parts");
  const auto subject = ms::proposal_subject(p);
  const std::string subject_hex = tier::client::to_hex(subject);
  const auto proposal = ms::encode_proposal(p);
  const auto chunk = ms::encode_chunk(ms::Chunk{subject, 0, pays});
  const auto vote1 = ms::encode_vote(ms::Vote{subject, 0, true, sign_ms(m1, subject)});
  const auto vote2 = ms::encode_vote(ms::Vote{subject, 1, true, sign_ms(m2, subject)});
  std::string what;
  check(tier::client::store_coordination(*w1, proposal, &what) && what.find("proposal") == 0,
        "proposal stored");
  check(!tier::client::load_proposal(w1->store, mda_hex, subject_hex)->complete,
        "a proposal without its payments is incomplete");
  // The chunk and one vote arrive through the keepers (proposal records).
  intake = tier::client::ingest_multisig_records(
      *w1, mod.mda,
      {records[0], records[1], records[2],
       keeper_record(tier::keeper::RecordType::proposal, mod.mda, chunk),
       keeper_record(tier::keeper::RecordType::proposal, mod.mda, vote2)});
  check(intake.parcels.size() == 2, "proposal records are handed to the caller");
  for (const auto& parcel : intake.parcels) {
    check(tier::client::store_coordination(*w1, parcel), "coordination parcel stored");
  }
  check(tier::client::store_coordination(*w1, vote1), "own vote stored");
  auto tampered_vote = vote1;
  tampered_vote.back() ^= 1;
  (void)tier::client::store_coordination(*w1, tampered_vote);
  const auto full = tier::client::load_proposal(w1->store, mda_hex, subject_hex);
  check(full && full->complete && full->payments.size() == 16 &&
            full->payments[0].output.amount == 1200,
        "the full proposal is assembled");
  const auto approvals = tier::client::approvals_of(w1->store, *cfg, subject);
  check(approvals.size() == 2, "two valid approvals collected");

  // Not the executor: refused.
  check(!tier::client::plan_multisig_part(*w2, *cfg, p, pays, 0, approvals, {}, m2, err),
        "a non-executor cannot plan a part");

  // Part 0, the anchor.
  const auto anchor =
      tier::client::plan_multisig_part(*w1, *cfg, p, pays, 0, approvals, {}, m1, err);
  check(anchor.has_value(), "anchor planned");
  if (!anchor) {
    std::fprintf(stderr, "  %s\n", err.c_str());
    return;
  }
  check(valid(anchor->transfer), "anchor passes the ledger with the registry");
  check(!tier::client::plan_multisig_part(*w1, *cfg, p, pays, 1, approvals, {}, m1, err),
        "part 1 needs the anchor");
  const auto anchor_parcel = certify(c, anchor->transfer);
  const auto anchor_msg = tier::ledger::decode_transfer_commit(
      tier::crypto::ByteSpan(anchor_parcel.data(), anchor_parcel.size()));
  check(anchor_msg.has_value(), "anchor certified");
  if (!anchor_msg) {
    return;
  }
  const auto anchor_tx = tier::ledger::transfer_hash(anchor->transfer);
  for (const auto& in : anchor->transfer.body.inputs) {
    locks[in.coin_id] = anchor_tx;
  }
  tier::client::note_executed_part(*w1, mod.mda, anchor->transfer.body, anchor_msg->cert);
  check(!w1->store.ms_items(mda_hex, "A", subject_hex).empty() &&
            !w1->store.ms_items(mda_hex, "D", subject_hex).empty(),
        "the anchor and part 0 are recorded");

  // The keepers now hold the anchor (change to the multisig) and the coins it
  // did not spend; the spent genesis coin is gone.
  const auto bare_anchor = tier::client::encode_bare_commit(anchor->transfer.body, anchor_msg->cert);
  std::vector<std::vector<std::uint8_t>> after;
  for (std::uint16_t i = 0; i < 3; ++i) {
    const auto coin = tier::client::to_hex(tier::codec::compute_coin_id(c.version.network_id, i));
    const bool spent = std::any_of(anchor->coins.begin(), anchor->coins.end(),
                                   [&](const tier::cli::WalletCoin& x) { return x.coin_id == coin; });
    if (!spent) {
      after.push_back(records[i]);
    }
  }
  after.push_back(keeper_record(tier::keeper::RecordType::utxo, mod.mda, bare_anchor));
  intake = tier::client::ingest_multisig_records(*w1, mod.mda, after);
  const auto spendable = w1->store.spendable(mda_hex);
  bool none_spent = intake.added == 1 && spendable.size() == 3;
  for (const auto& x : anchor->coins) {
    none_spent = none_spent &&
                 std::none_of(spendable.begin(), spendable.end(),
                              [&](const tier::cli::WalletCoin& y) { return y.coin_id == x.coin_id; });
  }
  check(none_spent, "the spent coin is gone, the anchor's change added");
  // A coin the keepers stop holding (spent by a transfer this wallet never
  // saw) is gone; held again, it is back.
  auto without = after;
  without.erase(without.begin());
  intake = tier::client::ingest_multisig_records(*w1, mod.mda, without);
  check(intake.gone == 1 && intake.coins == 2, "a coin the keepers dropped is gone");
  intake = tier::client::ingest_multisig_records(*w1, mod.mda, after);
  check(intake.coins == 3, "held again, it is back");

  // Part 1 against the anchor.
  const auto part = tier::client::plan_multisig_part(
      *w1, *cfg, p, pays, 1, approvals,
      tier::codec::encode_transfer_body(anchor->transfer.body), m1, err);
  check(part.has_value(), "part 1 planned");
  if (part) {
    check(valid(part->transfer), "part 1 passes the ledger against its anchor");
    // Another member's wallet learns the executed part from the keepers' part
    // record (a proposal record holding the bare commit), with or without
    // change: once it holds the proposal, part 1 shows as done.
    const auto part_parcel = certify(c, part->transfer);
    const auto part_msg = tier::ledger::decode_transfer_commit(
        tier::crypto::ByteSpan(part_parcel.data(), part_parcel.size()));
    if (part_msg) {
      (void)tier::client::store_coordination(*w2, proposal);
      const auto bare_part = tier::client::encode_bare_commit(part->transfer.body, part_msg->cert);
      const auto in2 = tier::client::ingest_multisig_records(
          *w2, mod.mda, {keeper_record(tier::keeper::RecordType::proposal, mod.mda, bare_part)});
      bool stored = in2.parcels.size() == 1;
      for (const auto& parcel : in2.parcels) {
        stored = stored && tier::client::store_coordination(*w2, parcel);
      }
      const auto done = w2->store.ms_items(mda_hex, "D", subject_hex);
      check(stored && done.size() == 1 && done[0].key == "0000000001",
            "a keepers' part record marks the part done in another wallet");
    }
    locks.clear();
    check(!valid(part->transfer), "part 1 refused while the slot is not bound to the anchor");
  }

  // Consolidation by the executor.
  const auto merged = tier::client::plan_multisig_consolidation(*w1, *cfg, 0, m1, err);
  check(merged && valid(merged->transfer), "consolidation passes the ledger");
  check(!tier::client::plan_multisig_consolidation(*w1, *cfg, 0, m2, err),
        "a non-executor cannot consolidate");

  // Bob takes in the anchor (it pays him) and spends with it as the proof.
  const auto got = tier::client::ingest_parcel(*bw, bare_anchor);
  check(got.size() == 1 && got[0].amount == 1200 && balance(*bw) == 1200,
        "recipient takes in a bare-commit payout");
  auto tampered = bare_anchor;
  tampered[10] ^= 1;
  check(tier::client::ingest_parcel(*bw, tampered).empty(), "a tampered bare commit is refused");
  const auto spend = tier::client::plan_payment(
      *bw, bob, tier::client::owner_id_of(m1.public_key()), 500, 0, err);
  check(spend && spend->transfer.input_proofs.size() == 1 &&
            tier::codec::transfer_tx_hash(spend->transfer.input_proofs[0].parent) == anchor_tx,
        "the received coin is spent with the payout commit as proof");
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
  run_multisig(dir);
  run_pending(dir);
  run_multi_input(dir);
  fs::remove_all(dir);
  if (g_failures == 0) {
    std::puts("tier_wallet: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
