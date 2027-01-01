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
#include <utility>
#include <vector>

#include "tier/app/frame.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/core/control.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/codec/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/ledger/asset_name.hpp"
#include "tier/modules/assets/assets.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/msg/sealed.hpp"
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

Committee make_committee(tier::crypto::Byte net, int members = 4) {
  Committee c;
  for (int i = 0; i < members; ++i) {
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
      tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, tier::codec::kTierAsset,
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
  check(tier::client::ingest_parcel(*bw, parcel).empty() && balance(*bw) == 400,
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

  // Tampering with the certified body breaks verification. The parcel is
  // [tag][u32 transfer length][u32 body length][body]...; the owner witnesses
  // after the body are not part of the certified hash, so flip a body byte.
  auto bad = parcel;
  const std::size_t body_len =
      tier::codec::encode_transfer_body(spend->transfer.body).size();
  bad[9 + body_len / 2] ^= 0x01;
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
// A module signature: over network_bound(network, digest), as the wallet signs.
tier::modules::multisig::Signature sign_ms(const tier::crypto::Digest256& network,
                                           const NodeIdentity& id,
                                           const tier::crypto::Digest256& digest) {
  const auto d = tier::codec::network_bound(network, digest);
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
  gen.outputs.push_back(tier::codec::Output{self, tier::codec::kTierAsset, 5000});
  gen.outputs.push_back(tier::codec::Output{self, tier::codec::kTierAsset, 70});
  gen.outputs.push_back(tier::codec::Output{self, tier::codec::kTierAsset, 30});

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
  ms::RegistryModule registry_module{c.version.network_id};
  const ms::SignerConfig signers{mod.threshold, mod.members};
  const auto rcfg = ms::encode_registry_config({ms::GenesisInstance{mod.mda, signers}});
  tier::state::Instance registry(registry_module,
                                 tier::crypto::ByteSpan(rcfg.data(), rcfg.size()));
  const auto claim =
      ms::encode_claim(mod.mda, 0, 0, 0, sign_ms(c.version.network_id, m1, ms::claim_digest(mod.mda, 0, 0, 0)));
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
    tier::crypto::Digest256 net{};
    ms::LockLookup lookup;
    [[nodiscard]] bool authorizes(const tier::crypto::Digest256& module_id,
                                  const tier::codec::TransferBody& body,
                                  const tier::crypto::Digest256& tx_hash,
                                  tier::crypto::ByteSpan auth) const override {
      return ms::verify_spend(net, *state, lookup, module_id, body, tx_hash, auth);
    }
  } authority;
  authority.state = &registry.state();
  authority.net = c.version.network_id;
  authority.lookup = [&locks](const tier::crypto::Digest256& coin) {
    const auto it = locks.find(coin);
    return it == locks.end() ? std::nullopt : std::optional<tier::crypto::Digest256>(it->second);
  };
  const tier::ledger::VectorCommitteeSet committees({c.version});
  const tier::ledger::VectorGenesisCoins genesis_coins(gen.outputs);
  const auto valid = [&](const tier::ledger::Transfer& t) {
    return tier::ledger::validate_transfer(t, committees, genesis_coins, tier::codec::kByteAsset, c.version.network_id,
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
      "# payroll\n" + bob_addr + ",100\r\n\n  " + ms_addr + " , 7 \n" + bob_addr + ",3,BYTE\n", err);
  check(list && list->size() == 3 && (*list)[0].output.amount == 100 && (*list)[0].hint &&
            *(*list)[0].hint == bob.public_key() &&
            (*list)[0].output.owner.id == tier::client::owner_id_of(bob.public_key()) &&
            (*list)[1].output.owner.kind == tier::codec::kOwnerKindModule &&
            (*list)[1].output.owner.id == mod.mda && !(*list)[1].hint &&
            (*list)[0].output.asset_id == tier::codec::kTierAsset &&
            (*list)[2].output.asset_id == tier::codec::kByteAsset,
        "payout list parses (comments, CRLF, blanks, spaces, asset)");
  check(list && tier::client::part_size_for(*list) == tier::codec::kMaxTransferOutputs - 2,
        "part size leaves one change output per asset");
  check(!tier::client::parse_payments(bob_addr + ",3,7\n", err) && err.find("line 1") == 0,
        "a numeric asset refused (BYTE, TIER or an asset address)");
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
  p.sig = sign_ms(c.version.network_id, m2, ms::proposal_digest(p));
  check(p.parts == 2, "16 payments make two parts");
  const auto subject = ms::proposal_subject(p);
  const std::string subject_hex = tier::client::to_hex(subject);
  const auto proposal = ms::encode_proposal(p);
  // A chunk signed by the proposal's creator (m2), and one with other payments
  // signed by another member (m1): only the creator's is taken.
  const auto chunk_by = [&](const NodeIdentity& who, const std::vector<ms::Payment>& chunk_pays,
                            const tier::crypto::Digest256& subj) {
    ms::Chunk ch{subj, 0, chunk_pays, who.public_key(), {}};
    ch.sig = sign_ms(c.version.network_id, who, ms::chunk_digest(ch));
    return ms::encode_chunk(ch);
  };
  const auto chunk = chunk_by(m2, pays, subject);
  auto other_pays = pays;
  other_pays[0].output.amount = 1;
  const auto stranger_chunk = chunk_by(m1, other_pays, subject);
  const auto vote1 = ms::encode_vote(ms::Vote{subject, 0, true, sign_ms(c.version.network_id, m1, subject)});
  const auto vote2 = ms::encode_vote(ms::Vote{subject, 1, true, sign_ms(c.version.network_id, m2, subject)});
  std::string what;
  check(tier::client::store_coordination(*w1, proposal, &what) && what.find("proposal") == 0,
        "proposal stored");
  check(!tier::client::load_proposal(c.version.network_id, w1->store, mda_hex, subject_hex)->complete,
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
  check(tier::client::store_coordination(*w1, stranger_chunk),
        "a chunk signed by another member is stored (and ignored)");
  check(!tier::client::store_coordination(*w1, chunk_by(NodeIdentity::generate(), other_pays, subject)),
        "a chunk signed by no known signer is not kept");
  auto tampered_chunk = chunk;
  tampered_chunk.back() ^= 1;
  check(!tier::client::store_coordination(*w1, tampered_chunk), "a badly signed chunk refused");
  auto tampered_vote = vote1;
  tampered_vote.back() ^= 1;
  check(!tier::client::store_coordination(*w1, tampered_vote),
        "a vote not signed by the signer it names is not kept");
  const NodeIdentity vote_stranger = NodeIdentity::generate();
  check(!tier::client::store_coordination(
            *w1, ms::encode_vote(ms::Vote{subject, 0, true,
                                          sign_ms(c.version.network_id, vote_stranger, subject)})),
        "a stranger's vote on a known proposal is not kept");
  {
    // One kept before the signers were known still does not count.
    const auto tv = ms::decode_vote(tampered_vote);
    check(tv && w1->store.put_ms_item(tier::cli::MultisigItem{
                    "", "V", subject_hex,
                    std::to_string(tv->member) + ":" + tier::client::to_hex(tv->sig), tampered_vote, 1}),
          "a forged vote kept before the signers were known");
  }
  const auto full = tier::client::load_proposal(c.version.network_id, w1->store, mda_hex, subject_hex);
  check(full && full->complete && full->payments.size() == 16 &&
            full->payments[0].output.amount == 1200,
        "the full proposal is assembled from the creator's chunk only");
  {
    // A stranger's copy of the proposal (same subject: it binds the intent, not
    // the creator or the memo), sent without payments: not kept, the signers
    // being known. One kept anyway (taken in before they were known) does not
    // leave the real one incomplete, and a member's is preferred.
    const auto stranger = NodeIdentity::generate();
    ms::Proposal fake = p;
    fake.creator = stranger.public_key();
    fake.memo = "fake";
    fake.sig = sign_ms(c.version.network_id, stranger, ms::proposal_digest(fake));
    check(ms::proposal_subject(fake) == subject &&
              !tier::client::store_coordination(*w1, ms::encode_proposal(fake)),
          "a stranger's copy is not kept: not proposed by a signer");
    check(w1->store.put_ms_item(tier::cli::MultisigItem{
              mda_hex, "P", subject_hex, tier::client::to_hex(fake.creator),
              ms::encode_proposal(fake), 1}),
          "a stranger's copy kept before the signers were known");
    const auto got = tier::client::load_proposal(c.version.network_id, w1->store, mda_hex, subject_hex);
    check(got && got->complete && got->proposal.memo == "march",
          "the stranger's copy does not leave the real proposal incomplete");
    const auto by_member = tier::client::load_proposal(c.version.network_id, w1->store, mda_hex,
                                                       subject_hex, &cfg->signers.members);
    check(by_member && by_member->proposal.creator == m2.public_key(),
          "a current member's proposal is preferred");
  }
  {
    // The creator signing two different chunks for one index: nothing to
    // choose between, the proposal stays incomplete.
    ms::Proposal q = p;
    q.slot = 78;  // the subject binds the intent (the slot), not the memo
    const auto q_intent = ms::make_intent(
        mod.mda, q.slot, ms::split_parts(tier::client::outputs_of(pays), q.part_size));
    q.root = q_intent.root;
    q.parts = q_intent.parts;
    q.sig = sign_ms(c.version.network_id, m2, ms::proposal_digest(q));
    const auto q_subject = ms::proposal_subject(q);
    check(tier::client::store_coordination(*w1, ms::encode_proposal(q)) &&
              tier::client::store_coordination(*w1, chunk_by(m2, pays, q_subject)) &&
              tier::client::store_coordination(*w1, chunk_by(m2, other_pays, q_subject)),
          "a proposal and two chunks for one index by its creator stored");
    const auto eq = tier::client::load_proposal(c.version.network_id, w1->store, mda_hex,
                                                tier::client::to_hex(q_subject));
    check(eq && !eq->complete, "two chunks for one index by the creator: incomplete");
  }
  const auto approvals = tier::client::approvals_of(c.version.network_id, w1->store, *cfg, subject);
  check(approvals.size() == 2, "two valid approvals collected");
  {
    // Only the threshold goes into a request: with a threshold of 1 the two
    // votes give one approval.
    ms::ConfigView low = *cfg;
    low.signers.threshold = 1;
    check(tier::client::approvals_of(c.version.network_id, w1->store, low, subject).size() == 1,
          "approvals are cut at the threshold");
  }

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
  {
    // Part 0 sent but not committed (kept as an unconfirmed spend, its coins
    // reserved): planning it again would pick other coins with the same slot
    // marker - a different spend of the marker that can freeze it. Refused;
    // the part is only ever sent again as itself.
    tier::cli::PendingSpend pend;
    pend.tx_hash = tier::client::to_hex(tier::ledger::transfer_hash(anchor->transfer));
    pend.owner_id = mda_hex;
    pend.transfer = tier::ledger::encode_transfer_submit(anchor->transfer);
    std::vector<std::string> coin_ids;
    for (const auto& in : anchor->transfer.body.inputs) {
      if (in.source != tier::codec::InputSource::marker) {
        coin_ids.push_back(tier::client::to_hex(in.coin_id));
      }
    }
    check(w1->store.reserve_spend(pend, coin_ids), "anchor kept as an unconfirmed spend");
    std::string why;
    check(!tier::client::plan_multisig_part(*w1, *cfg, p, pays, 0, approvals, {}, m1, why) &&
              why.find("not committed") != std::string::npos,
          "a part still unconfirmed is not planned again");
    check(w1->store.abandon_pending(pend.tx_hash), "unconfirmed anchor abandoned");
  }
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

  {
    // The same commit coming back from a resend of the unconfirmed spend (not
    // from the planning run): taken in for the multisig - the part noted done,
    // the anchor kept, the change to the multisig recorded. A fresh wallet of
    // the multisig shows what the commit alone records.
    auto w4 = tier::client::open_wallet((dir / "m4.db").string(), kNetwork, gen,
                                        NodeIdentity::generate().public_key(), err);
    check(w4.has_value(), "a fresh wallet opens");
    if (!w4) {
      return;
    }
    // A stranger's copy under another epoch: the same payout (intent), another
    // subject. Not kept now that the signers are known; one kept before (put
    // in directly here) must not take the anchor from the real one.
    const auto stranger = NodeIdentity::generate();
    ms::Proposal copy = p;
    copy.creator = stranger.public_key();
    copy.epoch = p.epoch + 1;
    copy.sig = sign_ms(c.version.network_id, stranger, ms::proposal_digest(copy));
    const std::string copy_subject = tier::client::to_hex(ms::proposal_subject(copy));
    check(copy_subject != subject_hex &&
              !tier::client::store_coordination(*w4, ms::encode_proposal(copy)),
          "a stranger's copy under another epoch is not kept");
    check(w4->store.put_ms_item(tier::cli::MultisigItem{
              mda_hex, "P", copy_subject, tier::client::to_hex(copy.creator),
              ms::encode_proposal(copy), 1}),
          "a stranger's copy kept before the signers were known");
    check(tier::client::store_coordination(*w4, proposal), "the fresh wallet holds the proposal");
    {
      // A multisig known only from a registry answer (not added): its signers
      // count as known signers too.
      const auto outsider = NodeIdentity::generate();
      tier::crypto::Digest256 other_mda = mod.mda;
      other_mda[0] ^= 1;
      const ms::SignerConfig other_signers{1, {outsider.public_key()}};
      const auto ocfg = ms::encode_registry_config({ms::GenesisInstance{other_mda, other_signers}});
      tier::state::Instance other_registry(registry_module, tier::crypto::ByteSpan(ocfg.data(), ocfg.size()));
      const auto answer = ms::answer_query(other_registry.state(), ms::query_config(other_mda));
      check(answer.has_value() &&
                w4->store.put_ms_item(tier::cli::MultisigItem{tier::client::to_hex(other_mda), "R", "", "",
                                                              *answer, 1}),
            "a registry answer about another multisig kept");
      // Its proposal and chunk go in; a signer of it is no signer of another
      // multisig's proposal, and a stranger signs for neither.
      ms::Proposal op = p;
      op.mda = other_mda;
      op.creator = outsider.public_key();
      op.sig = sign_ms(c.version.network_id, outsider, ms::proposal_digest(op));
      const auto op_subject = ms::proposal_subject(op);
      check(tier::client::store_coordination(*w4, ms::encode_proposal(op)) &&
                tier::client::store_coordination(*w4, chunk_by(outsider, other_pays, op_subject)),
            "a proposal and chunk by a signer known only from a registry answer are kept");
      check(!tier::client::store_coordination(*w4, chunk_by(outsider, other_pays, subject)),
            "a signer of one multisig sends no chunk for another's proposal");
      check(!tier::client::store_coordination(*w4, chunk_by(stranger, other_pays, op_subject)),
            "a stranger's chunk is still not kept");
      tier::crypto::Digest256 unknown_subject = op_subject;
      unknown_subject[0] ^= 1;
      check(!tier::client::store_coordination(*w4, chunk_by(outsider, other_pays, unknown_subject)),
            "a chunk for a proposal not here, by no signer of this wallet's multisigs, is not kept");
      const auto vote_u = ms::encode_vote(
          ms::Vote{unknown_subject, 0, true, sign_ms(c.version.network_id, outsider, unknown_subject)});
      check(tier::client::store_coordination(*w4, vote_u) &&
                !tier::client::store_coordination(*w4, vote_u) &&
                w4->store.ms_items("", "H", tier::client::to_hex(unknown_subject)).size() == 1,
            "a vote for a proposal not here is kept aside in the wallet (once), so it is let go");
      {
        tier::client::HeldParcel junk;
        check(!tier::client::store_coordination(*w4, {ms::kTagChunk, 1, 2}, nullptr, &junk) &&
                  !junk.later,
              "a malformed parcel is not kept aside");
      }
      // A chunk by a signer of this wallet's multisig, before its proposal: kept
      // aside, and taken in when the proposal comes.
      ms::Proposal p3 = p;
      p3.epoch = p.epoch + 7;
      p3.sig = sign_ms(c.version.network_id, m2, ms::proposal_digest(p3));
      const auto p3_subject = ms::proposal_subject(p3);
      const std::string p3_hex = tier::client::to_hex(p3_subject);
      check(tier::client::store_coordination(*w4, chunk_by(m2, pays, p3_subject)) &&
                w4->store.ms_items("", "H", p3_hex).size() == 1 &&
                w4->store.ms_items_by_subject("C", p3_hex).empty(),
            "a signer's chunk before its proposal is kept aside");
      check(tier::client::store_coordination(*w4, ms::encode_proposal(p3)) &&
                w4->store.ms_items("", "H", p3_hex).empty() &&
                w4->store.ms_items_by_subject("C", p3_hex).size() == 1,
            "when the proposal comes, what was kept aside for it is taken in");
      // Votes for made-up proposals: the place kept aside stays bounded.
      for (int i = 0; i < 300; ++i) {
        tier::crypto::Digest256 junk_subject{};
        junk_subject[0] = static_cast<std::uint8_t>(i & 0xFF);
        junk_subject[1] = static_cast<std::uint8_t>(i >> 8);
        junk_subject[2] = 0xEE;
        (void)tier::client::store_coordination(
            *w4, ms::encode_vote(ms::Vote{junk_subject, 0, true,
                                          sign_ms(c.version.network_id, outsider, junk_subject)}));
      }
      check(w4->store.ms_items("", "H").size() == 256,
            "votes for made-up proposals fill at most 256 places kept aside");
      // Fetched together in any order (a sync): the chunk before its proposal
      // is kept too, as proposals go in first.
      ms::Proposal op2 = op;
      op2.epoch = op.epoch + 1;
      op2.sig = sign_ms(c.version.network_id, outsider, ms::proposal_digest(op2));
      const auto op2_chunk = chunk_by(outsider, other_pays, ms::proposal_subject(op2));
      check(tier::client::store_coordination_all(*w4, {op2_chunk, ms::encode_proposal(op2)}) == 2,
            "a sync keeps a chunk that came before its proposal");
      ms::Proposal random_msig = op;
      random_msig.mda[1] ^= 1;
      random_msig.sig = sign_ms(c.version.network_id, outsider, ms::proposal_digest(random_msig));
      tier::client::HeldParcel held_p;
      check(!tier::client::store_coordination(*w4, ms::encode_proposal(random_msig), nullptr,
                                              &held_p) &&
                held_p.later && held_p.mda == tier::client::to_hex(random_msig.mda),
            "a proposal for a multisig unknown here is not kept, held naming its multisig");
    }
    std::size_t to_multisig = 0;
    for (const auto& o : anchor->transfer.body.outputs) {
      if (o.owner.kind == tier::codec::kOwnerKindModule && o.owner.id == mod.mda) {
        ++to_multisig;
      }
    }
    check(to_multisig > 0, "the anchor pays change back to the multisig");
    const std::size_t before = w4->store.spendable(mda_hex).size();
    const auto part = tier::client::ingest_multisig_commit(*w4, mod.mda, anchor_parcel);
    check(part.has_value() && *part == 0, "a committed anchor is taken in as part 0");
    check(!w4->store.ms_items(mda_hex, "A", subject_hex).empty() &&
              !w4->store.ms_items(mda_hex, "D", subject_hex).empty(),
          "the fresh wallet recorded the anchor and part 0");
    check(!w4->store.ms_items(mda_hex, "A", copy_subject).empty(),
          "the copy naming the same payout got the record too, not instead");
    check(w4->store.spendable(mda_hex).size() == before + to_multisig,
          "the change to the multisig is recorded");
  }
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

  // Carried by hand (an exchange file), no keepers: a wallet that has nothing
  // of the multisig (a member's new device; an import needs no key) takes in
  // the proposal with its votes and anchor, and the multisig's coin proofs.
  {
    auto w3 = tier::client::open_wallet((dir / "m3.db").string(), kNetwork, gen,
                                        NodeIdentity::generate().public_key(), err);
    check(w3.has_value(), "a fresh wallet opens");
    if (w3) {
      const auto prop_file = tier::client::encode_exchange(
          kNetwork, tier::client::export_proposal(w1->store, mda_hex, subject_hex));
      const auto coin_file =
          tier::client::encode_exchange(kNetwork, tier::client::export_coins(w1->store, mda_hex));
      check(tier::client::export_coins(w1->store, mda_hex).size() ==
                w1->store.spendable(mda_hex).size(),
            "every spendable coin is exported (the anchor's change and genesis coins)");
      std::string xerr;
      check(!tier::client::decode_exchange("othernet", prop_file, xerr) &&
                xerr.find("othernet") != std::string::npos,
            "a file for another network refused");
      check(!tier::client::decode_exchange(kNetwork, "00ff\n", xerr),
            "a file without the header refused");
      // Two files joined with cat, a garbage line among them.
      const auto joined = tier::client::decode_exchange(
          kNetwork, prop_file + "zz\n" + coin_file, xerr);
      check(joined.has_value() && !joined->empty(), "joined files decode");
      std::size_t stored = 0;
      std::size_t refused = 0;
      if (joined) {
        for (const auto& parcel : *joined) {
          const auto r = tier::client::import_parcel(*w3, parcel);
          if (r.stored) {
            ++stored;
          } else {
            ++refused;
          }
        }
      }
      check(refused >= 1, "the garbage line is refused");
      const auto full3 =
          tier::client::load_proposal(c.version.network_id, w3->store, mda_hex, subject_hex);
      check(full3 && full3->complete && full3->payments.size() == 16,
            "the proposal arrives whole by hand");
      check(tier::client::approvals_of(c.version.network_id, w3->store, *cfg, subject).size() == 2,
            "its votes arrive by hand");
      check(!w3->store.ms_items(mda_hex, "A", subject_hex).empty(),
            "its anchor arrives by hand");
      check(w3->store.spendable(mda_hex).size() == w1->store.spendable(mda_hex).size(),
            "the multisig's coins arrive by hand");
      bool again = false;
      if (joined) {
        for (const auto& parcel : *joined) {
          again = again || tier::client::import_parcel(*w3, parcel).stored;
        }
      }
      check(stored > 0 && !again, "importing the same files again stores nothing");
    }
  }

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
  const auto merged = tier::client::plan_multisig_consolidation(*w1, *cfg, tier::codec::kTierAsset, m1, err);
  check(merged && valid(merged->transfer), "consolidation passes the ledger");
  check(!tier::client::plan_multisig_consolidation(*w1, *cfg, tier::codec::kTierAsset, m2, err),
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
        tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, tier::codec::kTierAsset,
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
    check(aw->store.abandoned_spend(tx2).has_value(), "the abandoned spend is kept");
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
        tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, tier::codec::kTierAsset,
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


// Assets: a mint list, the mint delivery transfer, a payment of the
// asset, the seizure transfer, and the payloads of a multisig's asset /
// seize proposals.
void run_assets(const fs::path& dir) {
  namespace assets = tier::modules::assets;
  namespace ms = tier::modules::multisig;
  const auto c = make_committee(0x35);
  const auto alice = NodeIdentity::generate();  // the issuer
  const auto bob = NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  gen.outputs.push_back(tier::codec::Output{
      tier::ledger::Owner{1, tier::client::owner_id_of(alice.public_key())}, tier::codec::kTierAsset, 1000});
  std::string err;
  auto aw = tier::client::open_wallet((dir / "ins_alice.db").string(), kNetwork, gen,
                                      alice.public_key(), err);
  auto bw = tier::client::open_wallet((dir / "ins_bob.db").string(), kNetwork, gen,
                                      bob.public_key(), err);
  check(aw && bw, "assets: wallets open");
  if (!aw || !bw) {
    return;
  }
  const tier::codec::AssetId a7{7};  // a created asset's id (any non-built-in id)
  const auto of_asset = [](const tier::client::Wallet& w, const tier::codec::AssetId& asset) {
    std::uint64_t total = 0;
    for (const auto& x : w.store.spendable(w.owner_hex)) {
      total += x.asset_id == asset ? x.amount : 0;
    }
    return total;
  };
  const tier::ledger::Owner bob_owner{1, tier::client::owner_id_of(bob.public_key())};
  const tier::ledger::Owner alice_owner{1, tier::client::owner_id_of(alice.public_key())};
  const std::string bob_addr = tier::client::address_of(bob.public_key());
  const std::string alice_addr = tier::client::address_of(alice.public_key());

  // The mint list.
  const auto list =
      tier::client::parse_mint_list(bob_addr + ",100\n# note\n\n" + alice_addr + ",5\n", a7, err);
  check(list && list->size() == 2 && (*list)[0].output.asset_id == a7 &&
            (*list)[0].output.amount == 100 && (*list)[0].hint == bob.public_key() &&
            (*list)[1].output.asset_id == a7,
        "mint list: two recipients of asset 7, keys as hints");
  check(!tier::client::parse_mint_list(bob_addr + ",100,BYTE\n", a7, err) &&
            err.find("no asset column") != std::string::npos,
        "mint list: an asset column refused");
  std::string many;
  for (int i = 0; i < 17; ++i) {
    many += bob_addr + ",1\n";
  }
  check(!tier::client::parse_mint_list(many, a7, err) && err.find("at most 16") != std::string::npos,
        "mint list: 17 recipients refused");

  // The mint delivery: the registry marker in, the record's outputs out.
  assets::MintRecord rec;
  rec.asset_id = a7;
  rec.outputs = {tier::codec::Output{bob_owner, a7, 100}, tier::codec::Output{alice_owner, a7, 5}};
  const auto mt = tier::client::mint_transfer(gen, 3, rec);
  check(mt.body.inputs.size() == 1 &&
            mt.body.inputs[0].source == tier::codec::InputSource::marker &&
            mt.body.inputs[0].module_id == assets::assets_id() &&
            mt.body.inputs[0].marker == assets::mint_marker(a7, 3) &&
            mt.body.inputs[0].coin_id ==
                tier::codec::compute_marker_coin_id(assets::assets_id(), assets::mint_marker(a7, 3)),
        "mint transfer: spends the mint marker");
  check(mt.body.outputs.size() == 2 && mt.body.outputs[0].amount == 100 && mt.body.fee == 0 &&
            mt.witnesses.size() == 1 && mt.module_auths.size() == 1 &&
            mt.module_auths[0].module_id == assets::assets_id() &&
            mt.module_auths[0].auth == assets::encode_mint_auth(),
        "mint transfer: the record's outputs, fee 0, the mint authorization");
  const auto parcel = certify(c, mt);
  (void)tier::client::ingest_parcel(*bw, parcel);
  (void)tier::client::ingest_parcel(*aw, parcel);
  check(of_asset(*bw, a7) == 100 && of_asset(*aw, a7) == 5, "mint delivered: bob 100, alice 5");

  // Paying the asset: fee 0 only, coins of that asset.
  check(!tier::client::plan_payment_to(*bw, bob, alice_owner, 30, 1, err, a7) &&
            err.find("fee 0") != std::string::npos,
        "asset payment: a fee refused");
  check(!tier::client::plan_payment_to(*bw, bob, alice_owner, 101, 0, err, a7) &&
            err.find("(" + tier::ledger::asset_name(a7) + ")") != std::string::npos,
        "asset payment: not enough of asset 7");
  const auto pay = tier::client::plan_payment_to(*bw, bob, alice_owner, 30, 0, err, a7);
  check(pay && pay->transfer.body.outputs.size() == 2 &&
            pay->transfer.body.outputs[0].asset_id == a7 &&
            pay->transfer.body.outputs[1].amount == 70,
        "asset payment: 30 of asset 7, 70 change");

  // The coin bob got, as the mint commit shows it and as wallets store it.
  const auto commit = tier::client::decode_commit_any(
      tier::crypto::ByteSpan(parcel.data(), parcel.size()));
  const auto bob_coin = tier::codec::compute_coin_id(tier::codec::transfer_tx_hash(mt.body), 0);
  const auto sc = commit ? tier::client::coin_in_commit(*commit, bob_coin) : std::nullopt;
  check(sc && sc->coin.amount == 100 && sc->coin.owner.id == bob_owner.id,
        "coin in commit: bob's 100");
  check(commit && !tier::client::coin_in_commit(*commit, tier::crypto::Digest256{}),
        "coin in commit: an unknown id");
  check(!tier::client::stored_spend_coin(*aw, tier::client::to_hex(bob_coin), err),
        "stored coin: the issuer does not hold bob's coin yet");
  (void)tier::client::ingest_parcel_for(*aw, parcel, bob_owner);  // the issuer notes it
  const auto stored = tier::client::stored_spend_coin(*aw, tier::client::to_hex(bob_coin), err);
  check(stored && stored->coin.amount == 100, "stored coin: the issuer's note of bob's coin");
  check(of_asset(*aw, a7) == 5, "noting bob's coin does not change alice's balance");

  // The seizure: keyless inputs, all to one owner, fee 0.
  auto st = sc ? tier::client::seize_transfer(gen, {*sc}, alice_owner, err) : std::nullopt;
  check(st && st->body.inputs.size() == 1 &&
            st->body.inputs[0].owner_pub == tier::crypto::Ed25519PublicKey{} &&
            st->body.inputs[0].coin_id == bob_coin && st->input_proofs.size() == 1 &&
            st->witnesses.size() == 1 && st->witnesses[0] == tier::ledger::Signature{},
        "seizure: bob's coin, keyless");
  check(st && st->body.outputs.size() == 1 && st->body.outputs[0].amount == 100 &&
            st->body.outputs[0].asset_id == a7 && st->body.outputs[0].owner.id == alice_owner.id &&
            st->body.fee == 0 && st->module_auths.empty(),
        "seizure: 100 to alice, fee 0, no authorization yet");
  check(!tier::client::seize_transfer(gen, {}, alice_owner, err), "seizure: no coins refused");
  if (sc) {
    check(!tier::client::seize_transfer(gen, {*sc, *sc}, alice_owner, err),
          "seizure: the same coin twice refused");
    tier::ledger::SpendCoin genesis_coin;
    genesis_coin.coin = tier::codec::Output{alice_owner, a7, 1};
    check(!tier::client::seize_transfer(gen, {*sc, genesis_coin}, alice_owner, err),
          "seizure: a genesis coin refused");
    auto other = *sc;
    other.coin.asset_id = tier::codec::AssetId{8};
    check(!tier::client::seize_transfer(gen, {*sc, other}, alice_owner, err),
          "seizure: mixed assets refused");
  }
  if (!st) {
    return;
  }

  // Proposal payloads.
  const auto sp = tier::client::encode_seize_payload(a7, *st);
  const auto back = tier::client::decode_seize_payload(tier::crypto::ByteSpan(sp.data(), sp.size()));
  check(back && back->asset_id == a7 &&
            tier::ledger::transfer_hash(back->transfer) == tier::ledger::transfer_hash(*st),
        "seize payload: round trip");
  check(tier::client::asset_proposal_inner(ms::kKindSeize, sp) ==
            assets::seize_digest(a7, tier::ledger::transfer_hash(*st)),
        "seize payload: approvals are for seize_digest(asset, tx_hash)");
  auto authorized = *st;
  tier::client::add_seize_auth(authorized, a7, assets::Authority{assets::kAuthorityKey, alice.public_key()},
                               assets::AuthProof{});
  check(authorized.module_auths.size() == 1 &&
            authorized.module_auths[0].module_id == assets::assets_id(),
        "seizure: the registry's authorization attached");
  const auto with_auth = tier::client::encode_seize_payload(a7, authorized);
  check(!tier::client::decode_seize_payload(
            tier::crypto::ByteSpan(with_auth.data(), with_auth.size())),
        "seize payload: one already authorized refused");
  const auto op = assets::pause_signed(assets::kOpPause, a7, 2);
  check(tier::client::asset_proposal_inner(ms::kKindAsset, op) ==
            assets::op_digest(tier::crypto::ByteSpan(op.data(), op.size())),
        "asset payload: approvals are for op_digest(op)");
  check(!tier::client::asset_proposal_inner(ms::kKindAsset, {0x41, 1, 2}),
        "asset payload: not an authority op");
  check(!tier::client::asset_proposal_inner(ms::kKindPay, op), "payload: wrong kind");

  // A wallet keeps an asset proposal only when its inner digest is its
  // payload's.
  ms::Proposal p;
  p.kind = ms::kKindAsset;
  p.mda.fill(0x5A);
  p.epoch = 1;
  p.creator = alice.public_key();
  p.payload = op;
  p.inner = assets::op_digest(tier::crypto::ByteSpan(op.data(), op.size()));
  p.sig = sign_ms(c.version.network_id, alice, ms::proposal_digest(p));
  const auto good = ms::encode_proposal(p);
  const auto decoded = ms::decode_proposal(c.version.network_id, tier::crypto::ByteSpan(good.data(), good.size()));
  check(decoded && decoded->payload == op && decoded->inner == p.inner &&
            ms::proposal_subject(*decoded) == ms::approve_digest(p.mda, 1, p.inner),
        "asset proposal: round trip, subject over inner");
  check(!tier::client::store_coordination(*aw, good),
        "asset proposal: not kept for a multisig whose signers are unknown here");
  check(aw->store.add_multisig(tier::cli::WalletMultisig{"assets-msig", std::string(64, '0'), 1,
                                                         {tier::client::to_hex(alice.public_key())},
                                                         tier::client::to_hex(p.mda)}),
        "asset proposal: the multisig added");
  check(tier::client::store_coordination(*aw, good), "asset proposal: kept");
  ms::Proposal forged = p;
  forged.inner = assets::op_digest(tier::crypto::ByteSpan(sp.data(), sp.size()));
  forged.sig = sign_ms(c.version.network_id, alice, ms::proposal_digest(forged));
  check(!tier::client::store_coordination(*aw, ms::encode_proposal(forged)),
        "asset proposal: inner not the payload's refused");
  ms::Proposal swapped = p;
  swapped.payload = assets::pause_signed(assets::kOpUnpause, a7, 2);
  const auto swapped_bytes = ms::encode_proposal(swapped);  // the old signature
  check(!ms::decode_proposal(c.version.network_id, tier::crypto::ByteSpan(swapped_bytes.data(), swapped_bytes.size())),
        "asset proposal: the creator signs the payload");
}

// Spends from coins with the largest proofs, under the largest committee
// (64 members, so every certificate is as large as it gets): each spend is
// planned to fit the parcel that carries its commit to the recipients.
void run_sizes(const fs::path& dir) {
  namespace ms = tier::modules::multisig;
  const auto c = make_committee(0x51, 64);
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto carol = NodeIdentity::generate();
  const auto m1 = NodeIdentity::generate();
  tier::crypto::Digest256 mda{};
  mda.fill(0x6d);
  const tier::ledger::Owner self{tier::codec::kOwnerKindModule, mda};
  // Light coins (genesis coins carry no proof): ten of 10 for carol, ten of
  // 10 for the multisig.
  tier::ledger::GenesisFile gen;
  gen.committee = c.version;
  const tier::ledger::Owner carol_owner{1, tier::client::owner_id_of(carol.public_key())};
  for (int i = 0; i < 10; ++i) {
    gen.outputs.push_back(tier::codec::Output{carol_owner, tier::codec::kTierAsset, 10});
  }
  for (int i = 0; i < 10; ++i) {
    gen.outputs.push_back(tier::codec::Output{self, tier::codec::kTierAsset, 10});
  }
  std::string err;
  auto aw = tier::client::open_wallet((dir / "size-alice.db").string(), kNetwork, gen,
                                      alice.public_key(), err);
  auto cw = tier::client::open_wallet((dir / "size-carol.db").string(), kNetwork, gen,
                                      carol.public_key(), err);
  auto mw = tier::client::open_wallet((dir / "size-m1.db").string(), kNetwork, gen,
                                      m1.public_key(), err);
  auto mw2 = tier::client::open_wallet((dir / "size-m1b.db").string(), kNetwork, gen,
                                       m1.public_key(), err);
  check(aw && cw && mw && mw2, "size wallets open");
  if (!aw || !cw || !mw || !mw2) {
    return;
  }
  // A committed transfer as large as a body gets (16 transaction inputs, 16
  // outputs), every output paying `to` `amount`: each coin it makes carries a
  // proof of the largest size.
  const auto heavy_parcel = [&](const tier::ledger::Owner& to, tier::crypto::Byte tag,
                                std::uint64_t amount) {
    tier::ledger::Transfer t;
    t.body.network_id = c.version.network_id;
    t.body.committee_hash = tier::codec::committee_version_hash(c.version);
    tier::codec::TransferBody small;
    small.network_id = c.version.network_id;
    small.inputs.push_back(tier::codec::InputRef{});
    small.outputs.push_back(tier::codec::Output{to, tier::codec::kTierAsset, 1});
    for (std::uint8_t i = 0; i < tier::codec::kMaxTransferInputs; ++i) {
      tier::codec::InputRef in;
      in.source = tier::codec::InputSource::transaction;
      in.coin_id[0] = tag;
      in.coin_id[1] = i;
      in.parent_tx_hash[0] = tag;
      in.output_index = i;
      t.body.inputs.push_back(in);
      t.input_proofs.push_back(tier::ledger::InputProof{small, {}});
    }
    for (std::size_t i = 0; i < tier::codec::kMaxTransferOutputs; ++i) {
      t.body.outputs.push_back(tier::codec::Output{to, tier::codec::kTierAsset, amount});
    }
    t.witnesses.assign(t.body.inputs.size(), tier::ledger::Signature{});
    return certify(c, t);
  };
  // Does the commit of `t` fit the sealed parcel to its recipients?
  const auto parcel_fits = [&](const tier::ledger::Transfer& t) {
    tier::app::AppFrame frame;
    frame.type = tier::app::AppType::payment;
    frame.payload = certify(c, t);
    const std::size_t size = tier::app::encode_app_frame(frame).size();
    std::printf("  parcel %zu bytes of %zu\n", size, tier::msg::kMaxSealedPlaintext);
    return size <= tier::msg::kMaxSealedPlaintext;
  };

  // A key's coins: two heavy parcels, 32 coins of 10.
  const tier::ledger::Owner alice_owner{1, tier::client::owner_id_of(alice.public_key())};
  for (const tier::crypto::Byte tag : {tier::crypto::Byte{1}, tier::crypto::Byte{2}}) {
    (void)tier::client::ingest_parcel(*aw, heavy_parcel(alice_owner, tag, 10));
  }
  check(balance(*aw) == 320, "alice holds 32 heavy coins");
  const auto bob_id = tier::client::owner_id_of(bob.public_key());
  const auto six = tier::client::plan_payment(*aw, alice, bob_id, 60, 0, err);
  check(six && six->coins.size() == 6 && parcel_fits(six->transfer),
        "six heavy coins: planned, and the parcel fits");
  check(!tier::client::plan_payment(*aw, alice, bob_id, 150, 0, err) &&
            err.find("consolidate") != std::string::npos,
        "fifteen heavy coins do not fit one transfer: consolidate first");
  // Merging, as often as it takes, makes the 150 payable.
  std::size_t merges = 0;
  bool merges_fit = true;
  while (!tier::client::plan_payment(*aw, alice, bob_id, 150, 0, err) && merges < 20) {
    const auto merge = tier::client::plan_consolidation(*aw, alice, 0, err);
    if (!merge) {
      std::fprintf(stderr, "  merge %zu: %s\n", merges + 1, err.c_str());
      break;
    }
    ++merges;
    std::printf("  merge %zu: %zu coins\n", merges, merge->coins.size());
    merges_fit = merges_fit && merge->coins.size() > 2 && parcel_fits(merge->transfer);
    (void)tier::client::ingest_parcel(*aw, certify(c, merge->transfer));
  }
  const auto paid = tier::client::plan_payment(*aw, alice, bob_id, 150, 0, err);
  check(merges > 0 && merges_fit && paid && parcel_fits(paid->transfer),
        "merges (each more than two coins, each fitting) make 150 payable");
  // Carol holds sixteen heavy coins of 20 and ten light ones of 10: 200 takes
  // the heavy coins that fit and light ones for the rest.
  (void)tier::client::ingest_parcel(*cw, heavy_parcel(carol_owner, 5, 20));
  const auto mixed = tier::client::plan_payment(*cw, carol, bob_id, 200, 0, err);
  if (!mixed) {
    std::fprintf(stderr, "  %s\n", err.c_str());
  }
  check(mixed && parcel_fits(mixed->transfer) &&
            std::any_of(mixed->coins.begin(), mixed->coins.end(),
                        [](const tier::cli::WalletCoin& k) { return k.source == 0; }),
        "heavy and light coins: the heavy ones that fit, light ones for the rest");

  // A multisig at the limits: kMaxMembers signers, all of them the threshold,
  // so a payout part carries kMaxMembers approvals.
  ms::ConfigView cfg;
  cfg.mda = mda;
  cfg.signers.threshold = static_cast<std::uint16_t>(ms::kMaxMembers);
  cfg.signers.members.push_back(m1.public_key());
  for (std::size_t i = 1; i < ms::kMaxMembers; ++i) {
    tier::crypto::Ed25519PublicKey k{};
    k[0] = static_cast<tier::crypto::Byte>(i & 0xFF);
    k[1] = static_cast<tier::crypto::Byte>(1 + (i >> 8));
    cfg.signers.members.push_back(k);
  }
  cfg.executor = 0;
  std::vector<ms::Approval> approvals(ms::kMaxMembers);
  for (std::size_t i = 0; i < approvals.size(); ++i) {
    approvals[i].member = static_cast<std::uint16_t>(i);
  }
  for (const tier::crypto::Byte tag : {tier::crypto::Byte{3}, tier::crypto::Byte{4}}) {
    (void)tier::client::ingest_parcel_for(*mw, heavy_parcel(self, tag, 20), self);
  }
  const std::string mda_hex = tier::client::to_hex(cfg.mda);
  check(mw->store.spendable(mda_hex).size() == 32, "the multisig holds 32 heavy coins");
  const auto payout = [&](tier::client::Wallet& w, std::uint64_t amount) {
    std::vector<ms::Payment> pays{
        ms::Payment{tier::codec::Output{tier::ledger::Owner{1, bob_id}, tier::codec::kTierAsset,
                                        amount},
                    bob.public_key()}};
    ms::Proposal p;
    p.kind = ms::kKindPay;
    p.mda = cfg.mda;
    p.slot = amount;
    p.part_size = tier::client::part_size_for(pays);
    p.payments = static_cast<std::uint32_t>(pays.size());
    const auto intent = ms::make_intent(
        cfg.mda, p.slot, ms::split_parts(tier::client::outputs_of(pays), p.part_size));
    p.root = intent.root;
    p.parts = intent.parts;
    return tier::client::plan_multisig_part(w, cfg, p, pays, 0, approvals, {}, m1, err);
  };
  const auto part = payout(*mw, 80);
  check(part && part->coins.size() == 4 && parcel_fits(part->transfer),
        "a part with all approvals and four heavy coins: planned, and the parcel fits");
  check(!payout(*mw, 300) && err.find("multisig consolidate") != std::string::npos,
        "a part needing fifteen heavy coins does not fit: consolidate the multisig first");
  const auto merged =
      tier::client::plan_multisig_consolidation(*mw, cfg, tier::codec::kTierAsset, m1, err);
  check(merged && merged->coins.size() > 2 && merged->coins.size() < 16 &&
            parcel_fits(merged->transfer),
        "the multisig merges as many heavy coins as fit, and the parcel fits");

  // The same multisig in another wallet with its ten light coins too (from
  // the keepers' genesis records, before the heavy coins: an intake is the
  // whole set): 170 takes the heavy coins that fit and light ones for the rest.
  std::vector<std::vector<std::uint8_t>> records;
  for (std::uint16_t i = 10; i < 20; ++i) {
    records.push_back(keeper_record(tier::keeper::RecordType::genesis, mda,
                                    tier::keeper::encode_genesis_data(i)));
  }
  (void)tier::client::ingest_multisig_records(*mw2, mda, records);
  for (const tier::crypto::Byte tag : {tier::crypto::Byte{3}, tier::crypto::Byte{4}}) {
    (void)tier::client::ingest_parcel_for(*mw2, heavy_parcel(self, tag, 20), self);
  }
  check(mw2->store.spendable(mda_hex).size() == 42, "the multisig holds 32 heavy and 10 light");
  const auto mixed_part = payout(*mw2, 170);
  if (!mixed_part) {
    std::fprintf(stderr, "  %s\n", err.c_str());
  }
  check(mixed_part && parcel_fits(mixed_part->transfer) &&
            std::any_of(mixed_part->coins.begin(), mixed_part->coins.end(),
                        [](const tier::cli::WalletCoin& k) { return k.source == 0; }),
        "a part from heavy and light coins: the heavy ones that fit, light ones for the rest");
}

int main() {
  (void)std::setvbuf(stdout, nullptr, _IOLBF, 0);
  const auto dir = fs::temp_directory_path() / "tier_wallet_test";
  fs::remove_all(dir);
  fs::create_directories(dir);
  const std::vector<std::pair<const char*, void (*)(const fs::path&)>> parts = {
      {"payments", run},         {"multisig", run_multisig},
      {"pending", run_pending},  {"multi-input", run_multi_input},
      {"assets", run_assets},    {"sizes", run_sizes}};
  for (std::size_t i = 0; i < parts.size(); ++i) {
    const int before = g_failures;
    parts[i].second(dir);
    std::printf("tier_wallet [%zu/%zu] %s: %s\n", i + 1, parts.size(), parts[i].first,
                g_failures == before ? "ok" : "FAILED");
  }
  fs::remove_all(dir);
  if (g_failures == 0) {
    std::puts("tier_wallet: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
