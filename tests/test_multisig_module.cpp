// The multisig module v2 (libs/modules/multisig) as a pure transition over the
// libs/state fold - no consensus, but a real payment committee certifying the
// transfers it authorizes (Committed reports). Covers: proposals and votes,
// the reject rule, withdraw, stale after a signer change, the per-member quota,
// nonces, failed-for-funds (10 tokens, 20 proposals of 1), batch payouts with
// fan-out and consolidation, double reports, deposits, queries and the
// transfer a validator builds. See docs-internal/multisig-v2-design.md.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/instance.hpp"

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
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using tier::crypto::NodeIdentity;
using tier::state::ApplyResult;
namespace ms = tier::modules::multisig;

Digest256 filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

// A key recipient: any 32 bytes work as the hint, the owner id is its hash.
ms::PayOutput pay_to(std::uint32_t n, std::uint64_t amount) {
  Ed25519PublicKey hint{};
  for (std::size_t i = 0; i < 4; ++i) {
    hint[i] = static_cast<Byte>(n >> (8 * i));
  }
  hint[31] = 0x77;
  ms::PayOutput o;
  o.owner.kind = tier::codec::kOwnerKindSingleKey;
  o.owner.id = tier::crypto::sha256(ByteSpan(hint.data(), hint.size()));
  o.amount = amount;
  o.hint = hint;
  return o;
}

// The payment committee: certifies any transfer body (the module only checks
// the certificate, the payment layer checks the transfer itself).
struct PaymentCommittee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;

  explicit PaymentCommittee(std::size_t n) {
    std::vector<NodeIdentity> raw;
    raw.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      raw.push_back(NodeIdentity::generate());
    }
    std::vector<std::size_t> order(n);
    for (std::size_t i = 0; i < n; ++i) {
      order[i] = i;
    }
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
      return raw[a].public_key() < raw[b].public_key();
    });
    version.network_id = filled(0x4E);
    version.number = 0;
    for (const std::size_t k : order) {
      version.members.push_back(tier::codec::CommitteeMember{raw[k].public_key(), 1});
      ids.push_back(raw[k]);
    }
  }

  std::vector<Byte> certify(const tier::codec::TransferBody& body) const {
    const Digest256 tx = tier::codec::transfer_tx_hash(body);
    std::vector<tier::codec::Vote> votes;
    for (const auto& id : ids) {
      votes.push_back(tier::ledger::make_vote(id.signer(), version, tx));
    }
    const auto cert = tier::ledger::assemble_certificate(votes, version, tx);
    return cert ? tier::codec::encode_certificate(*cert) : std::vector<Byte>{};
  }
};

struct World {
  PaymentCommittee pay{4};
  std::vector<NodeIdentity> ids;
  ms::SignerConfig signers;
  Digest256 salt = filled(0x5A);
  Digest256 mda{};
  ms::MultisigModule module;
  std::optional<tier::state::Instance> inst;
  std::map<std::uint16_t, std::uint64_t> nonce;  // next nonce per member
  std::uint64_t epoch = 0;
  std::uint32_t deposits = 0;

  World(std::size_t n, std::uint16_t threshold, const std::vector<ms::GenesisCoin>& coins)
      : module(pay.version) {
    for (std::size_t i = 0; i < n; ++i) {
      ids.push_back(NodeIdentity::generate());
      signers.members.push_back(ids.back().public_key());
    }
    signers.threshold = threshold;
    mda = tier::codec::compute_module_address(ms::kType, ByteSpan(salt.data(), salt.size()));
    const auto config = ms::encode_config(signers, salt, pay.version.network_id, coins);
    inst.emplace(module, ByteSpan(config.data(), config.size()));
  }

  const tier::state::StateView& state() const { return inst->state(); }

  std::vector<Byte> signed_req(std::uint16_t member, std::uint8_t op,
                               const std::vector<Byte>& body, std::uint64_t n,
                               const NodeIdentity* as = nullptr) const {
    const Digest256 d = ms::request_digest(mda, op, epoch, member, n,
                                           ByteSpan(body.data(), body.size()));
    const auto sig = (as != nullptr ? *as : ids[member]).signer().sign(
        ByteSpan(d.data(), d.size()));
    return ms::encode_signed(op, epoch, member, n, ByteSpan(body.data(), body.size()),
                             ByteSpan(sig.data(), sig.size()));
  }

  ApplyResult raw(const std::vector<Byte>& req) {
    return inst->submit(ByteSpan(req.data(), req.size()));
  }

  ApplyResult req(std::uint16_t member, std::uint8_t op, const std::vector<Byte>& body) {
    const std::uint64_t n = nonce[member];
    ApplyResult r = raw(signed_req(member, op, body, n));
    if (r.ok) {
      nonce[member] = n + 1;
    }
    return r;
  }

  std::uint64_t next_id() const { return ms::read_config(state())->next_id; }

  // Create a spend proposal; returns its id (0 on refusal).
  std::uint64_t propose(std::uint16_t member, const std::vector<ms::PayOutput>& outs,
                        bool open = true) {
    const std::uint64_t id = next_id();
    ms::CreateSpend cs;
    cs.outputs = outs;
    cs.open = open;
    return req(member, ms::kOpCreate, ms::encode_create_spend(cs)).ok ? id : 0;
  }

  bool vote(std::uint16_t member, std::uint64_t id, bool approve) {
    const auto p = ms::read_proposal(state(), id);
    if (!p) {
      return false;
    }
    return req(member, ms::kOpVote, ms::encode_vote(id, approve, p->digest)).ok;
  }

  ms::Status status(std::uint64_t id) const {
    const auto p = ms::read_proposal(state(), id);
    return p ? p->status : ms::Status::stale;
  }

  ms::AssetView asset(std::uint32_t a = 0) const {
    for (const auto& v : ms::read_assets(state())) {
      if (v.asset_id == a) {
        return v;
      }
    }
    return ms::AssetView{};
  }

  ApplyResult report(const tier::codec::TransferBody& body) {
    const auto b = tier::codec::encode_transfer_body(body);
    const auto c = pay.certify(body);
    return raw(ms::encode_committed(ByteSpan(b.data(), b.size()), ByteSpan(c.data(), c.size())));
  }

  // Commit every authorized transfer in flight (as the payment layer would)
  // and report it, until none is left. Returns the transfers committed.
  std::vector<tier::codec::TransferBody> settle_all(std::size_t max_rounds = 100000) {
    std::vector<tier::codec::TransferBody> done;
    for (std::size_t round = 0; round < max_rounds; ++round) {
      const auto txs = ms::read_txs(state(), Digest256{}, 64);
      if (txs.empty()) {
        break;
      }
      for (const auto& t : txs) {
        const auto body = tier::codec::decode_transfer_body(
            ByteSpan(t.body.data(), t.body.size()));
        if (!body || !report(*body).ok) {
          return done;
        }
        done.push_back(*body);
      }
    }
    return done;
  }

  // A payment to the multisig from outside (a keyed coin), committed.
  ApplyResult deposit(std::uint64_t amount, std::uint32_t asset = 0) {
    tier::codec::TransferBody body;
    body.network_id = pay.version.network_id;
    body.committee_hash = tier::codec::committee_version_hash(pay.version);
    tier::codec::InputRef in;
    in.coin_id = filled(static_cast<Byte>(0xA0 + (deposits & 0x1F)));
    in.coin_id[0] = static_cast<Byte>(deposits >> 8);
    in.coin_id[1] = static_cast<Byte>(deposits);
    in.source = tier::codec::InputSource::genesis;
    body.inputs.push_back(in);
    body.outputs.push_back(tier::codec::Output{
        tier::codec::Owner{tier::codec::kOwnerKindModule, mda}, asset, amount});
    ++deposits;
    return report(body);
  }
};

std::vector<ms::GenesisCoin> coins_of(std::size_t count, std::uint64_t each) {
  std::vector<ms::GenesisCoin> v;
  for (std::size_t i = 0; i < count; ++i) {
    v.push_back(ms::GenesisCoin{static_cast<std::uint16_t>(i), 0, each});
  }
  return v;
}

// Every payment the committed transfers made to key owners: owner id -> sum.
std::map<Digest256, std::uint64_t> paid_out(const std::vector<tier::codec::TransferBody>& txs,
                                            const Digest256& mda) {
  std::map<Digest256, std::uint64_t> m;
  for (const auto& b : txs) {
    for (const auto& o : b.outputs) {
      if (!(o.owner.kind == tier::codec::kOwnerKindModule && o.owner.id == mda)) {
        m[o.owner.id] += o.amount;
      }
    }
  }
  return m;
}

// --- Tests ------------------------------------------------------------------

void test_init() {
  World w(3, 2, coins_of(2, 50));
  const auto c = ms::read_config(w.state());
  check(c && c->epoch == 0 && c->signers.threshold == 2 &&
            c->signers.members.size() == 3 && c->mda == w.mda && c->next_id == 1,
        "init: config");
  check(w.asset().free == 100 && w.asset().change == 0 && w.asset().reserved == 0,
        "init: genesis balance");
  check(ms::read_coins(w.state(), Digest256{}, 10).size() == 2, "init: genesis coins");

  ms::MultisigModule m;
  ms::SignerConfig bad;
  bad.threshold = 3;
  bad.members = w.signers.members;
  bad.members.pop_back();  // 3-of-2
  const auto cfg = ms::encode_config(bad, w.salt, w.pay.version.network_id, {});
  bool threw = false;
  try {
    (void)m.init(ByteSpan(cfg.data(), cfg.size()));
  } catch (const tier::codec::CodecError&) {
    threw = true;
  }
  check(threw, "init: threshold above members refused");
}

// 10 tokens, 20 approved proposals of 1: the first 10 execute, the other 10
// fail for funds - nothing is paid twice, nothing hangs.
void test_ten_of_twenty() {
  World w(3, 2, coins_of(1, 10));
  std::vector<std::uint64_t> ids;
  for (std::uint32_t i = 0; i < 20; ++i) {
    ids.push_back(w.propose(0, {pay_to(i, 1)}));
  }
  bool created = std::all_of(ids.begin(), ids.end(), [](std::uint64_t id) { return id != 0; });
  check(created, "10/20: twenty proposals created");
  for (const auto id : ids) {
    check(w.vote(1, id, true), "10/20: second approval accepted");
  }
  std::size_t executing = 0;
  std::size_t failed = 0;
  for (const auto id : ids) {
    const auto p = ms::read_proposal(w.state(), id);
    executing += p->status == ms::Status::executing ? 1 : 0;
    if (p->status == ms::Status::failed && p->fail == ms::FailReason::insufficient_funds) {
      ++failed;
    }
  }
  check(executing == 10 && failed == 10, "10/20: ten executing, ten failed for funds");
  check(w.asset().reserved == 10 - 1, "10/20: reserved for the rest of the ten");

  const auto txs = w.settle_all();
  std::size_t executed = 0;
  for (std::size_t i = 0; i < 10; ++i) {
    executed += w.status(ids[i]) == ms::Status::executed ? 1 : 0;
  }
  check(executed == 10, "10/20: the first ten executed");
  const auto paid = paid_out(txs, w.mda);
  bool exact = paid.size() == 10;
  for (std::uint32_t i = 0; i < 10; ++i) {
    const auto it = paid.find(pay_to(i, 1).owner.id);
    exact = exact && it != paid.end() && it->second == 1;
  }
  check(exact, "10/20: each of the ten recipients paid exactly once");
  const auto a = w.asset();
  check(a.free == 0 && a.change == 0 && a.reserved == 0, "10/20: balance drained to zero");
  check(ms::read_txs(w.state(), Digest256{}, 10).empty(), "10/20: nothing left in flight");
  // A failed proposal cannot be revived.
  check(!w.vote(2, ids[15], true), "10/20: no vote on a failed proposal");
}

void test_reject_rule() {
  World w(5, 3, coins_of(1, 100));  // n - t = 2
  const auto id = w.propose(0, {pay_to(1, 5)});
  check(w.vote(1, id, false) && w.vote(2, id, false), "reject: two against accepted");
  check(w.status(id) == ms::Status::active, "reject: still reachable at n - t against");
  check(w.vote(3, id, false), "reject: third against accepted");
  check(w.status(id) == ms::Status::rejected, "reject: unreachable threshold rejects");
  check(!w.vote(4, id, true), "reject: no vote after the end");
  check(w.asset().reserved == 0, "reject: nothing reserved");

  // A member votes once, either way.
  const auto id2 = w.propose(0, {pay_to(2, 5)});
  check(w.vote(1, id2, true), "vote: first vote");
  check(!w.vote(1, id2, true) && !w.vote(1, id2, false), "vote: no second vote");
  check(!w.vote(0, id2, false), "vote: the creator already voted yes");
  // A vote must bind the content the voter saw.
  const auto bad = ms::encode_vote(id2, true, filled(0x01));
  check(!w.req(2, ms::kOpVote, bad).ok, "vote: wrong content digest refused");
}

void test_withdraw() {
  World w(3, 2, coins_of(1, 100));
  const auto draft = w.propose(0, {pay_to(1, 5)}, /*open=*/false);
  const auto active = w.propose(0, {pay_to(2, 5)});
  check(w.status(draft) == ms::Status::draft && w.status(active) == ms::Status::active,
        "withdraw: draft and active");
  check(!w.vote(1, draft, true), "withdraw: no vote on a draft");
  check(ms::read_member(w.state(), 0, 0)->open == 2, "withdraw: two in the quota");
  check(!w.req(1, ms::kOpWithdraw, ms::encode_withdraw(active)).ok,
        "withdraw: only the creator");
  check(w.req(0, ms::kOpWithdraw, ms::encode_withdraw(draft)).ok &&
            w.req(0, ms::kOpWithdraw, ms::encode_withdraw(active)).ok,
        "withdraw: creator withdraws draft and active");
  check(w.status(draft) == ms::Status::withdrawn && w.status(active) == ms::Status::withdrawn,
        "withdraw: withdrawn");
  check(ms::read_member(w.state(), 0, 0)->open == 0 &&
            ms::read_member(w.state(), 0, 0)->open_bytes == 0,
        "withdraw: quota released");
  check(!w.vote(1, active, true), "withdraw: no vote after withdraw");
  check(!w.req(0, ms::kOpWithdraw, ms::encode_withdraw(active)).ok,
        "withdraw: not twice");

  // Draft -> append -> open: votes bind the full content.
  const auto id = w.propose(1, {pay_to(3, 1)}, false);
  check(w.req(1, ms::kOpAppend, ms::encode_append(id, {pay_to(4, 2)})).ok,
        "draft: creator appends");
  check(!w.req(0, ms::kOpAppend, ms::encode_append(id, {pay_to(5, 2)})).ok,
        "draft: only the creator appends");
  check(w.req(1, ms::kOpOpen, ms::encode_open(id)).ok, "draft: open");
  check(!w.req(1, ms::kOpAppend, ms::encode_append(id, {pay_to(6, 2)})).ok,
        "draft: no append once open");
  const auto p = ms::read_proposal(w.state(), id);
  check(p && p->outputs == 2 && p->total == 3 &&
            p->digest == ms::spend_digest({pay_to(3, 1), pay_to(4, 2)}),
        "draft: content digest over all outputs");
}

void test_stale_after_rotation() {
  World w(3, 2, coins_of(1, 100));
  const auto spend = w.propose(0, {pay_to(1, 5)});
  std::vector<NodeIdentity> fresh;
  ms::SignerConfig next;
  next.threshold = 1;
  for (int i = 0; i < 2; ++i) {
    fresh.push_back(NodeIdentity::generate());
    next.members.push_back(fresh.back().public_key());
  }
  const auto cfg_id = w.next_id();
  check(w.req(1, ms::kOpCreate, ms::encode_create_config(next, true)).ok,
        "rotate: config proposal");
  const auto cp = ms::read_proposal(w.state(), cfg_id);
  check(cp && cp->config && cp->digest == ms::config_digest(next),
        "rotate: proposal shows the new signers");
  check(w.vote(2, cfg_id, true), "rotate: approved");
  const auto c = ms::read_config(w.state());
  check(c && c->epoch == 1 && c->signers.members == next.members && c->signers.threshold == 1,
        "rotate: new signer set, next epoch");
  check(w.status(spend) == ms::Status::stale, "rotate: open proposal is stale");
  check(!w.vote(2, spend, true), "rotate: old-epoch vote refused");

  // The new signers act in epoch 1; the address and the coins stay.
  w.epoch = 1;
  w.ids = std::move(fresh);
  w.nonce.clear();
  const auto id = w.propose(0, {pay_to(9, 7)});
  check(id != 0 && w.status(id) == ms::Status::executing, "rotate: 1-of-2 executes at once");
  w.settle_all();
  check(w.status(id) == ms::Status::executed && w.asset().free == 93,
        "rotate: paid from the same address");
}

void test_nonces_and_signatures() {
  World w(3, 2, coins_of(1, 100));
  ms::CreateSpend cs;
  cs.outputs = {pay_to(1, 1)};
  const auto body = ms::encode_create_spend(cs);
  const auto r0 = w.signed_req(0, ms::kOpCreate, body, 0);
  check(w.raw(r0).ok, "nonce: first");
  check(!w.raw(r0).ok, "nonce: replay refused");
  check(w.raw(w.signed_req(0, ms::kOpCreate, body, 5)).ok, "nonce: out of order in window");
  check(w.raw(w.signed_req(0, ms::kOpCreate, body, 1)).ok, "nonce: a gap filled later");
  check(!w.raw(w.signed_req(0, ms::kOpCreate, body, 5)).ok, "nonce: used one refused");
  check(!w.raw(w.signed_req(0, ms::kOpCreate, body, 2 + ms::kNonceWindow)).ok,
        "nonce: beyond the window refused");
  const auto m = ms::read_member(w.state(), 0, 0);
  check(m && m->nonce_floor == 2 && (m->nonce_bits & (1U << 3U)) != 0,
        "nonce: floor and bitmap");

  const NodeIdentity stranger = NodeIdentity::generate();
  check(!w.raw(w.signed_req(1, ms::kOpCreate, body, 0, &stranger)).ok,
        "sig: forged signature refused");
  check(!w.raw(w.signed_req(7, ms::kOpCreate, body, 0, &stranger)).ok,
        "sig: non-member refused");
  w.epoch = 3;
  check(!w.req(1, ms::kOpCreate, body).ok, "sig: wrong epoch refused");
  w.epoch = 0;
  auto mangled = w.signed_req(1, ms::kOpCreate, body, 0);
  mangled.back() ^= 1;
  check(!w.raw(mangled).ok, "sig: mangled signature refused");
  // Requests for another instance do not replay here.
  World other(3, 2, coins_of(1, 100));
  check(!w.raw(other.signed_req(0, ms::kOpCreate, body, 9)).ok,
        "sig: another instance's request refused");
}

void test_invalid_outputs() {
  World w(3, 2, coins_of(1, 100));
  auto zero = pay_to(1, 0);
  check(w.propose(0, {zero}) == 0, "outputs: zero amount refused");
  auto nohint = pay_to(1, 1);
  nohint.hint.reset();
  check(w.propose(0, {nohint}) == 0, "outputs: key owner without hint refused");
  auto badhint = pay_to(1, 1);
  (*badhint.hint)[0] ^= 1;
  check(w.propose(0, {badhint}) == 0, "outputs: hint not matching owner refused");
  ms::PayOutput self;
  self.owner = tier::codec::Owner{tier::codec::kOwnerKindModule, filled(0x33)};
  self.amount = 1;
  check(w.propose(0, {self}) != 0, "outputs: module recipient accepted");
  check(w.propose(0, {pay_to(1, UINT64_MAX), pay_to(2, 1)}) == 0,
        "outputs: total overflow refused");
  check(w.propose(0, {}) == 0, "outputs: empty spend refused");
  // More than the multisig has: approved, then failed - never hangs.
  const auto big = w.propose(0, {pay_to(3, 101)});
  check(w.vote(1, big, true) && w.status(big) == ms::Status::failed,
        "outputs: approved over balance fails");
}

// The anti-DoS quota: kMaxOpenPerMember open proposals per member, others
// unaffected, released as proposals end.
void test_quota() {
  World w(3, 2, coins_of(1, 100));
  ms::CreateSpend cs;
  cs.outputs = {pay_to(1, 1)};
  const auto body = ms::encode_create_spend(cs);
  std::uint32_t made = 0;
  for (std::uint32_t i = 0; i < ms::kMaxOpenPerMember; ++i) {
    made += w.req(0, ms::kOpCreate, body).ok ? 1 : 0;
  }
  check(made == ms::kMaxOpenPerMember, "quota: up to the limit accepted");
  check(!w.req(0, ms::kOpCreate, body).ok, "quota: one more refused");
  check(w.req(1, ms::kOpCreate, body).ok, "quota: another member unaffected");
  check(w.req(0, ms::kOpWithdraw, ms::encode_withdraw(1)).ok, "quota: withdraw one");
  check(w.req(0, ms::kOpCreate, body).ok, "quota: room again");
  check(ms::read_proposals(w.state(), 1, 50, true).size() == 50, "quota: paged listing");
}

// One proposal, 1000 payments (Create 500 + Append 500): fan-out from a single
// coin, every transfer within the payment layer's limits, every recipient
// paid exactly once.
void test_large_payout() {
  World w(1, 1, coins_of(1, 10'000'000));
  std::vector<ms::PayOutput> all;
  std::uint64_t total = 0;
  for (std::uint32_t i = 0; i < 1000; ++i) {
    all.push_back(pay_to(i, 1000 + i));
    total += 1000 + i;
  }
  const std::vector<ms::PayOutput> first(all.begin(), all.begin() + 500);
  const std::vector<ms::PayOutput> second(all.begin() + 500, all.end());
  const auto id = w.propose(0, first, /*open=*/false);
  check(id != 0, "payout: create with 500 outputs");
  check(w.req(0, ms::kOpAppend, ms::encode_append(id, second)).ok, "payout: append 500");
  check(w.req(0, ms::kOpOpen, ms::encode_open(id)).ok, "payout: open (1-of-1 approves)");
  check(w.status(id) == ms::Status::executing, "payout: executing");

  const auto txs = w.settle_all();
  check(w.status(id) == ms::Status::executed, "payout: executed");
  bool limits = true;
  for (const auto& b : txs) {
    limits = limits && !b.inputs.empty() && b.inputs.size() <= 16 && !b.outputs.empty() &&
             b.outputs.size() <= 16 && b.fee == 0;
  }
  check(limits, "payout: every transfer within 16 inputs / 16 outputs");
  const auto paid = paid_out(txs, w.mda);
  bool exact = paid.size() == 1000;
  for (const auto& o : all) {
    const auto it = paid.find(o.owner.id);
    exact = exact && it != paid.end() && it->second == o.amount;
  }
  check(exact, "payout: all 1000 recipients paid exactly");
  const auto a = w.asset();
  check(a.free == 10'000'000 - total && a.change == 0 && a.reserved == 0,
        "payout: remaining balance exact");
  const auto p = ms::read_proposal(w.state(), id);
  check(p && p->paid > 0 && p->paid <= txs.size(), "payout: committed transfers kept");
  std::size_t kept = 0;
  for (std::uint32_t from = 0;;) {
    const auto page = ms::read_paid(w.state(), id, from, 64);
    if (page.empty()) {
      break;
    }
    kept += page.size();
    from += static_cast<std::uint32_t>(page.size());
  }
  check(kept == p->paid, "payout: delivery records readable in pages");
  std::printf("  payout: 1000 payments in %zu transfers\n", txs.size());
}

// Many small coins: consolidation when sixteen coins do not cover a transfer.
void test_consolidation() {
  World w(1, 1, coins_of(40, 1));
  const auto id = w.propose(0, {pay_to(1, 30)});
  check(w.status(id) == ms::Status::executing, "consolidate: executing");
  const auto txs = w.settle_all();
  check(w.status(id) == ms::Status::executed, "consolidate: executed");
  const auto paid = paid_out(txs, w.mda);
  check(paid.size() == 1 && paid.begin()->second == 30, "consolidate: paid 30");
  check(w.asset().free == 10 && w.asset().change == 0, "consolidate: 10 left");
  check(txs.size() >= 3, "consolidate: consolidated first");
}

void test_reports() {
  World w(3, 2, coins_of(1, 100));
  check(w.deposit(25).ok, "deposit: credited");
  check(w.asset().free == 125, "deposit: balance");
  // The same commit reported twice is taken in once.
  tier::codec::TransferBody body;
  body.network_id = w.pay.version.network_id;
  body.committee_hash = tier::codec::committee_version_hash(w.pay.version);
  tier::codec::InputRef in;
  in.coin_id = filled(0xEE);
  body.inputs.push_back(in);
  body.outputs.push_back(tier::codec::Output{
      tier::codec::Owner{tier::codec::kOwnerKindModule, w.mda}, 0, 5});
  check(w.report(body).ok, "report: first");
  check(!w.report(body).ok, "report: repeat refused");
  check(w.asset().free == 130, "report: credited once");
  // A transfer that neither pays nor spends the multisig is refused.
  body.outputs[0].owner = pay_to(1, 1).owner;
  body.memo_hash = filled(0x01);
  check(!w.report(body).ok, "report: unrelated refused");
  // A certificate from another committee is refused.
  PaymentCommittee rogue(4);
  body.outputs[0].owner = tier::codec::Owner{tier::codec::kOwnerKindModule, w.mda};
  body.memo_hash = filled(0x02);
  const auto b = tier::codec::encode_transfer_body(body);
  const auto c = rogue.certify(body);
  check(!w.raw(ms::encode_committed(ByteSpan(b.data(), b.size()), ByteSpan(c.data(), c.size())))
             .ok,
        "report: foreign certificate refused");
  // Without a committee no report is taken.
  ms::MultisigModule bare;
  const auto cfg = ms::encode_config(w.signers, w.salt, w.pay.version.network_id, {});
  tier::state::Instance inst(bare, ByteSpan(cfg.data(), cfg.size()));
  const auto good = w.pay.certify(body);
  const auto bare_req = ms::encode_committed(ByteSpan(b.data(), b.size()),
                                             ByteSpan(good.data(), good.size()));
  check(!inst.submit(ByteSpan(bare_req.data(), bare_req.size())).ok,
        "report: refused without a committee");
}

// What a validator submits: the authorized transfer with its input proofs, and
// the authority check the payment layer runs.
void test_build_transfer() {
  World w(1, 1, coins_of(1, 100));
  w.propose(0, {pay_to(1, 10)});
  const auto in_flight = ms::read_txs(w.state(), Digest256{}, 10);
  check(in_flight.size() == 1, "transfer: one in flight");
  const Digest256 tx = in_flight.front().tx_hash;
  check(ms::authorizes(w.state(), tx), "transfer: authorized");
  const auto t = ms::build_transfer(w.state(), tx);
  check(t && tier::codec::transfer_tx_hash(t->body) == tx && t->input_proofs.empty() &&
            t->witnesses.size() == t->body.inputs.size(),
        "transfer: genesis input needs no proof");
  bool locked = true;
  for (const auto& k : ms::read_coins(w.state(), Digest256{}, 10)) {
    locked = locked && k.locked;
  }
  check(locked, "transfer: its coin is locked");
  w.settle_all();
  check(!ms::authorizes(w.state(), tx), "transfer: settled, no longer authorized");

  // The change coin came from a transaction: the next spend carries its proof.
  w.propose(0, {pay_to(2, 10)});
  const auto next = ms::read_txs(w.state(), Digest256{}, 10);
  check(next.size() == 1, "transfer: second in flight");
  const auto t2 = ms::build_transfer(w.state(), next.front().tx_hash);
  check(t2 && t2->input_proofs.size() == 1 &&
            tier::codec::transfer_tx_hash(t2->input_proofs[0].parent) == tx,
        "transfer: input proof is the parent commit");
}

void test_queries() {
  World w(3, 2, coins_of(1, 100));
  const auto id = w.propose(0, {pay_to(1, 5), pay_to(2, 6)});
  auto ask = [&](const std::vector<Byte>& q) -> std::optional<std::vector<Byte>> {
    return ms::answer_query(w.state(), ByteSpan(q.data(), q.size()));
  };
  const auto cfg = ask(ms::query_config());
  const auto cv = cfg ? ms::decode_config_view(ByteSpan(cfg->data(), cfg->size()))
                      : std::nullopt;
  check(cv && cv->mda == w.mda && cv->signers.members == w.signers.members,
        "query: config");
  const auto pr = ask(ms::query_proposal(id));
  const auto pv = pr ? ms::decode_proposal_view(ByteSpan(pr->data(), pr->size()))
                     : std::nullopt;
  check(pv && *pv && (*pv)->id == id && (*pv)->total == 11 && (*pv)->yes.size() == 1,
        "query: proposal");
  const auto missing = ask(ms::query_proposal(999));
  const auto mv = missing ? ms::decode_proposal_view(ByteSpan(missing->data(), missing->size()))
                          : std::nullopt;
  check(mv && !*mv, "query: missing proposal");
  const auto outs = ask(ms::query_outputs(id, 1, 10));
  const auto ov = outs ? ms::decode_outputs_view(ByteSpan(outs->data(), outs->size()))
                       : std::nullopt;
  check(ov && ov->size() == 1 && (*ov)[0].amount == 6, "query: outputs page");
  const auto list = ask(ms::query_proposals(1, 10, true));
  const auto lv = list ? ms::decode_proposals_view(ByteSpan(list->data(), list->size()))
                       : std::nullopt;
  check(lv && lv->size() == 1, "query: open proposals");
  const auto as = ask(ms::query_assets());
  const auto av = as ? ms::decode_assets_view(ByteSpan(as->data(), as->size())) : std::nullopt;
  check(av && av->size() == 1 && (*av)[0].free == 100, "query: assets");
  const auto mem = ask(ms::query_member(0, 0));
  const auto memv = mem ? ms::decode_member_view(ByteSpan(mem->data(), mem->size()))
                        : std::nullopt;
  check(memv && memv->open == 1 && memv->nonce_floor == 1, "query: member");
  const std::vector<Byte> junk{0xFF, 1, 2};
  check(!ask(junk), "query: unknown kind refused");
  check(!ask(std::vector<Byte>{}), "query: empty refused");
}

}  // namespace

int main() {
  test_init();
  test_ten_of_twenty();
  test_reject_rule();
  test_withdraw();
  test_stale_after_rotation();
  test_nonces_and_signatures();
  test_invalid_outputs();
  test_quota();
  test_large_payout();
  test_consolidation();
  test_reports();
  test_build_transfer();
  test_queries();
  if (g_failures == 0) {
    std::puts("all multisig module tests passed");
  }
  return g_failures == 0 ? 0 : 1;
}
