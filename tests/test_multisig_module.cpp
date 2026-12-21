// M1: the foundation multisig module (libs/modules/multisig) in isolation, as a
// pure transition over the libs/state fold - no consensus. Covers threshold
// collection, the authorize-spend output, duplicate/unknown/bad-signature
// rejects, the replay guard on an already-authorized spend, independent
// concurrent proposals, 1-of-1, and malformed config.
#include <array>
#include <cstdint>
#include <cstdio>
#include <utility>
#include <vector>

#include "tier/codec/defs.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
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
using tier::state::Instance;
namespace ms = tier::modules::multisig;

Digest256 tx_filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

// A fixed, arbitrary creation salt (the MDA seed). Its value is irrelevant to
// the module's logic - it only needs to be present and exact in the config.
Digest256 a_salt() { return tx_filled(0x5A); }

std::vector<Byte> cfg(std::uint16_t threshold,
                      const std::vector<Ed25519PublicKey>& members) {
  return tier::modules::multisig::encode_config(threshold, members, a_salt());
}

struct Signers {
  std::vector<NodeIdentity> ids;
  std::vector<Ed25519PublicKey> pubs;
};

Signers make_signers(std::size_t n) {
  Signers s;
  for (std::size_t i = 0; i < n; ++i) {
    s.ids.push_back(NodeIdentity::generate());
    s.pubs.push_back(s.ids.back().public_key());
  }
  return s;
}

// An approve request where member `signer_idx` signs tx but it is submitted
// under `claim_idx` (usually equal; differ to forge a bad signature).
std::vector<Byte> approve_req(const Signers& s, const Digest256& tx,
                              std::uint16_t signer_idx,
                              std::uint16_t claim_idx) {
  const std::vector<Byte> sig =
      s.ids[signer_idx].signer().sign(ByteSpan(tx.data(), tx.size()));
  return ms::encode_spend_approve(tx, claim_idx,
                            ByteSpan(sig.data(), sig.size()));
}

std::vector<Byte> approve_req(const Signers& s, const Digest256& tx,
                              std::uint16_t idx) {
  return approve_req(s, tx, idx, idx);
}

void test_two_of_three() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, s.pubs));
  const Digest256 tx = tx_filled(0xAB);

  ApplyResult a0 = inst.submit(approve_req(s, tx, 0));
  check(a0.ok && a0.outputs.empty(), "first approval accepted, no output");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 1 && st->pending[0].approvers.size() == 1,
          "one pending proposal with one approver");
    check(st && st->authorized.empty(), "nothing authorized yet");
  }

  ApplyResult dup = inst.submit(approve_req(s, tx, 0));
  check(!dup.ok, "duplicate approval by same member rejected");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 1 && st->pending[0].approvers.size() == 1,
          "duplicate left state unchanged");
  }

  ApplyResult a1 = inst.submit(approve_req(s, tx, 1));
  check(a1.ok && a1.outputs.size() == 1, "threshold reached emits one output");
  check(a1.outputs[0].type == ms::kOutputAuthorizeSpend, "output is authorize-spend");
  {
    auto got = ms::decode_authorize_spend(
        ByteSpan(a1.outputs[0].payload.data(), a1.outputs[0].payload.size()));
    check(got && *got == tx, "output payload carries the authorized tx_hash");
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.empty(), "proposal cleared after authorization");
    check(st && st->authorized.size() == 1 && st->authorized[0] == tx,
          "tx recorded as authorized");
  }

  ApplyResult replay = inst.submit(approve_req(s, tx, 2));
  check(!replay.ok, "approval of an already-authorized spend rejected");
}

void test_bad_and_unknown() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, s.pubs));
  const Digest256 tx = tx_filled(0x11);

  // member 1 signs, but the request claims member 0 -> signature check fails.
  ApplyResult forged = inst.submit(approve_req(s, tx, 1, 0));
  check(!forged.ok, "signature by the wrong member rejected");

  // member index past the member list.
  ApplyResult unknown = inst.submit(approve_req(s, tx, 0, 7));
  check(!unknown.ok, "unknown member index rejected");

  auto st = ms::decode_state(inst.state());
  check(st && st->pending.empty() && st->authorized.empty(),
        "no proposal opened by a rejected approval");
}

void test_concurrent_proposals() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, s.pubs));
  const Digest256 ta = tx_filled(0x01);
  const Digest256 tb = tx_filled(0x02);

  check(inst.submit(approve_req(s, ta, 0)).ok, "ta approval 0");
  check(inst.submit(approve_req(s, tb, 1)).ok, "tb approval 1");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 2, "two independent proposals open");
  }
  ApplyResult fa = inst.submit(approve_req(s, ta, 2));
  check(fa.ok && fa.outputs.size() == 1, "ta reaches threshold independently");
  ApplyResult fb = inst.submit(approve_req(s, tb, 0));
  check(fb.ok && fb.outputs.size() == 1, "tb reaches threshold independently");
  auto st = ms::decode_state(inst.state());
  check(st && st->pending.empty() && st->authorized.size() == 2,
        "both authorized, none pending");
}

void test_one_of_one() {
  Signers s = make_signers(1);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(1, s.pubs));
  const Digest256 tx = tx_filled(0x42);
  ApplyResult a = inst.submit(approve_req(s, tx, 0));
  check(a.ok && a.outputs.size() == 1, "1-of-1 authorizes on first approval");
}

void test_bad_config() {
  Signers s = make_signers(2);
  ms::MultisigModule mod;
  auto throws = [&](std::uint16_t t, const std::vector<Ed25519PublicKey>& m) {
    try {
      (void)Instance::create(mod, cfg(t, m));
      return false;
    } catch (const tier::codec::CodecError&) {
      return true;
    }
  };
  check(throws(0, s.pubs), "threshold 0 rejected");
  check(throws(3, s.pubs), "threshold > n rejected");
  check(throws(1, {}), "empty member set rejected");
}

// A set-config approve where member `idx` signs the payload digest.
std::vector<Byte> setcfg_req(const Signers& s, ByteSpan payload,
                             std::uint16_t idx) {
  const Digest256 digest = ms::set_config_digest(payload);
  const std::vector<Byte> sig =
      s.ids[idx].signer().sign(ByteSpan(digest.data(), digest.size()));
  return ms::encode_set_config_approve(payload, idx, ByteSpan(sig.data(),
                                                              sig.size()));
}

// Owner rotation (the Gnosis model): the current threshold of current members
// approves a set-config that swaps a member out and the address stays put.
void test_set_config_rotation() {
  Signers s = make_signers(4);  // A,B,C,D
  const std::vector<Ed25519PublicKey> start = {s.pubs[0], s.pubs[1], s.pubs[2]};
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, start));

  // Rotate {A,B,C} -> {A,B,D}, keep threshold 2. epoch must be the current 0.
  const std::vector<Ed25519PublicKey> next = {s.pubs[0], s.pubs[1], s.pubs[3]};
  const std::vector<Byte> payload =
      ms::encode_set_config_payload(/*epoch=*/0, /*threshold=*/2, next);

  ApplyResult c0 = inst.submit(setcfg_req(s, ByteSpan(payload.data(),
                                                      payload.size()), 0));
  check(c0.ok && c0.outputs.empty(), "first set-config approval, no output");
  ApplyResult c1 = inst.submit(setcfg_req(s, ByteSpan(payload.data(),
                                                      payload.size()), 1));
  check(c1.ok && c1.outputs.empty(), "set-config at threshold, no spend output");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->config_epoch == 1, "config_epoch bumped");
    check(st && st->members.size() == 3 && st->members[2] == s.pubs[3],
          "member C replaced by D");
    check(st && st->pending.empty(), "pending cleared after rotation");
  }

  // The new member D can now approve a spend. After rotation the member list is
  // {A(0), B(1), D(2)}, so D is signer s.ids[3] claiming member index 2.
  const Digest256 tx = tx_filled(0x77);
  check(inst.submit(approve_req(s, tx, 0)).ok, "A approves spend post-rotation");
  ApplyResult byD = inst.submit(approve_req(s, tx, /*signer=*/3, /*claim=*/2));
  check(byD.ok && byD.outputs.size() == 1, "D (new member) completes the spend");

  // Replaying the stale epoch-0 set-config is rejected (epoch is now 1).
  ApplyResult stale = inst.submit(setcfg_req(s, ByteSpan(payload.data(),
                                                         payload.size()), 0));
  check(!stale.ok, "stale-epoch set-config rejected (replay guard)");
}

// A spend approval can carry the transfer body (plus recipient key hints): the
// module accepts it only if the body hashes to the tx_hash, keeps it in the
// proposal for the other signers, and a later approval need not repeat it.
void test_spend_with_body() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, s.pubs));
  const std::vector<Byte> body = {0x01, 0x02, 0x03, 0x04, 0x05};
  const Digest256 tx = tier::codec::tagged_hash(
      tier::codec::kTransferDomain, ByteSpan(body.data(), body.size()));
  const Ed25519PublicKey hint = s.pubs[2];
  const auto payload =
      ms::encode_spend_payload(ByteSpan(body.data(), body.size()), {hint});

  const auto decoded = ms::decode_spend_payload(ByteSpan(payload.data(), payload.size()));
  check(decoded && decoded->hints.size() == 1 && decoded->hints[0] == hint &&
            std::vector<Byte>(decoded->body.begin(), decoded->body.end()) == body,
        "spend payload round-trips");

  auto with_payload = [&](std::uint16_t idx, const Digest256& digest,
                          const std::vector<Byte>& p) {
    const std::vector<Byte> sig =
        s.ids[idx].signer().sign(ByteSpan(digest.data(), digest.size()));
    return ms::encode_spend_approve_with_body(digest, idx,
                                              ByteSpan(sig.data(), sig.size()),
                                              ByteSpan(p.data(), p.size()));
  };

  // A body that does not hash to the signed tx is refused.
  const Digest256 other = tx_filled(0x77);
  check(!inst.submit(with_payload(0, other, payload)).ok,
        "body not matching the tx_hash is rejected");
  // A malformed payload is refused.
  const std::vector<Byte> junk = {0x00, 0x09, 0x01};
  check(!inst.submit(with_payload(0, tx, junk)).ok, "malformed payload rejected");

  check(inst.submit(with_payload(0, tx, payload)).ok, "approval with body");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 1 && st->pending[0].payload == payload,
          "proposal keeps the payload");
  }
  ApplyResult fin = inst.submit(approve_req(s, tx, 1));  // no body this time
  check(fin.ok && fin.outputs.size() == 1, "plain approval completes it");
  auto st = ms::decode_state(inst.state());
  check(st && st->pending.empty() && st->authorized.size() == 1,
        "authorized after threshold");

  // A proposal opened without a body takes the body from a later approval.
  Instance inst2 = Instance::create(mod, cfg(3, s.pubs));
  check(inst2.submit(approve_req(s, tx, 0)).ok, "bodiless first approval");
  check(inst2.submit(with_payload(1, tx, payload)).ok, "second brings the body");
  auto st2 = ms::decode_state(inst2.state());
  check(st2 && st2->pending.size() == 1 && st2->pending[0].payload == payload,
        "body attached by a later approval");
}

// An encoded transfer body spending `coins` (genesis inputs), `amount` to a
// fixed key owner.
std::vector<Byte> body_spending(const std::vector<Digest256>& coins,
                                std::uint64_t amount) {
  tier::codec::TransferBody b;
  for (std::size_t i = 0; i < coins.size(); ++i) {
    tier::codec::InputRef in;
    in.coin_id = coins[i];
    in.source = tier::codec::InputSource::genesis;
    in.genesis_index = static_cast<std::uint16_t>(i);
    b.inputs.push_back(in);
  }
  tier::codec::Output o;
  o.owner = tier::codec::Owner{1, tx_filled(0x11)};
  o.amount = amount;
  b.outputs.push_back(o);
  return tier::codec::encode_transfer_body(b);
}

// One authorized spend per coin: two proposals naming the same coin may both
// open, but authorizing one drops the other and refuses any later spend of
// that coin, so two different spends of one coin never reach the committee.
void test_one_spend_per_coin() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, s.pubs));
  const Digest256 coin_a = tx_filled(0xA1);
  const Digest256 coin_b = tx_filled(0xB2);

  auto spend = [&](const std::vector<Digest256>& coins, std::uint64_t amount) {
    const auto body = body_spending(coins, amount);
    const Digest256 tx = tier::codec::tagged_hash(
        tier::codec::kTransferDomain, ByteSpan(body.data(), body.size()));
    return std::make_pair(
        tx, ms::encode_spend_payload(ByteSpan(body.data(), body.size()), {}));
  };
  auto approve = [&](std::uint16_t idx, const Digest256& tx,
                     const std::vector<Byte>& payload) {
    const std::vector<Byte> sig =
        s.ids[idx].signer().sign(ByteSpan(tx.data(), tx.size()));
    return ms::encode_spend_approve_with_body(
        tx, idx, ByteSpan(sig.data(), sig.size()),
        ByteSpan(payload.data(), payload.size()));
  };

  const auto [tx1, p1] = spend({coin_a}, 100);
  const auto [tx2, p2] = spend({coin_a}, 200);          // same coin, other spend
  const auto [tx3, p3] = spend({coin_b}, 300);          // unrelated coin
  const auto [tx4, p4] = spend({coin_b, coin_a}, 400);  // shares coin_a

  const auto ins = ms::spend_payload_inputs(ByteSpan(p4.data(), p4.size()));
  check(ins && ins->size() == 2 && (*ins)[0] == coin_b && (*ins)[1] == coin_a,
        "spend_payload_inputs lists the body's coins");
  check(!ms::spend_payload_inputs(ByteSpan()), "empty payload has no inputs");

  check(inst.submit(approve(0, tx1, p1)).ok, "spend 1 of coin A opens");
  check(inst.submit(approve(1, tx2, p2)).ok, "competing spend 2 of coin A opens");
  check(inst.submit(approve(0, tx3, p3)).ok, "spend 3 of coin B opens");
  check(inst.submit(approve(2, tx4, p4)).ok, "spend 4 of coins B+A opens");

  const ApplyResult fin = inst.submit(approve(1, tx1, p1));
  check(fin.ok && fin.outputs.size() == 1, "spend 1 reaches threshold");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->authorized.size() == 1 && st->authorized[0] == tx1,
          "spend 1 authorized");
    check(st && st->spends.size() == 1 && st->spends[0].tx == tx1 &&
              ms::consumed_coins(*st) == std::vector<Digest256>{coin_a},
          "coin A recorded as consumed by spend 1");
    check(st && st->pending.size() == 1 && st->pending[0].digest == tx3,
          "spends 2 and 4 (coin A) dropped, spend 3 (coin B) kept");
  }
  check(!inst.submit(approve(0, tx2, p2)).ok, "a new spend of coin A is refused");
  check(!inst.submit(approve(2, tx2, p2)).ok, "also from another signer");

  check(inst.submit(approve(1, tx3, p3)).ok, "spend 3 of coin B completes");
  auto st = ms::decode_state(inst.state());
  check(st && st->authorized.size() == 2 && ms::consumed_coins(*st).size() == 2 &&
            st->pending.empty(),
        "coin B consumed too, nothing pending");

  // The spends section round-trips through the state encoding, and a state
  // without it (all earlier states) still decodes.
  Instance fresh = Instance::create(mod, cfg(2, s.pubs));
  auto empty = ms::decode_state(fresh.state());
  check(empty && empty->spends.empty(), "state without the section decodes");
}

std::vector<Byte> settle_req(const Signers& s, std::uint16_t idx,
                             std::uint64_t epoch,
                             const std::vector<Digest256>& txs) {
  const auto payload = ms::encode_settle_payload(epoch, txs);
  const auto d = ms::settle_digest(ByteSpan(payload.data(), payload.size()));
  const std::vector<Byte> sig = s.ids[idx].signer().sign(ByteSpan(d.data(), d.size()));
  return ms::encode_settle(ByteSpan(payload.data(), payload.size()), idx,
                           ByteSpan(sig.data(), sig.size()));
}

// Settling: signers at the threshold reporting an authorized spend committed
// take it out of the state, so the state - and every apply() on it - stays
// the same size however many spends the multisig makes. Reports are member-
// signed, bound to the config epoch, counted once per member, and only for
// spends that are authorized.
void test_settle() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, cfg(2, s.pubs));
  const std::size_t base = inst.state().size();

  auto spend = [&](std::uint32_t n) {
    std::vector<Byte> raw(4);
    for (int i = 0; i < 4; ++i) {
      raw[static_cast<std::size_t>(i)] = static_cast<Byte>(n >> (8 * i));
    }
    const Digest256 coin = tier::crypto::sha256(ByteSpan(raw.data(), raw.size()));
    const auto body = body_spending({coin}, 1 + n);
    const Digest256 tx = tier::codec::tagged_hash(
        tier::codec::kTransferDomain, ByteSpan(body.data(), body.size()));
    return std::make_pair(
        tx, ms::encode_spend_payload(ByteSpan(body.data(), body.size()), {}));
  };
  auto approve = [&](std::uint16_t idx, const Digest256& tx,
                     const std::vector<Byte>& payload) {
    const std::vector<Byte> sig =
        s.ids[idx].signer().sign(ByteSpan(tx.data(), tx.size()));
    return ms::encode_spend_approve_with_body(
        tx, idx, ByteSpan(sig.data(), sig.size()),
        ByteSpan(payload.data(), payload.size()));
  };

  // Far past the old lifetime bounds (a few thousand spends at the 60 KiB
  // state reply): authorize, settle, and the state is back to its base size.
  constexpr std::uint32_t kRounds = 3000;
  bool flat = true;
  bool all_ok = true;
  for (std::uint32_t n = 0; n < kRounds; ++n) {
    const auto [tx, p] = spend(n);
    all_ok = all_ok && inst.submit(approve(0, tx, p)).ok &&
             inst.submit(approve(1, tx, p)).ok &&
             inst.submit(settle_req(s, 2, 0, {tx})).ok &&
             inst.submit(settle_req(s, 0, 0, {tx})).ok;
    flat = flat && inst.state().size() == base;
  }
  check(all_ok, "every spend authorizes and settles");
  check(flat, "state returns to its base size after each settled spend");

  // Guards, on one authorized spend.
  const auto [tx, p] = spend(kRounds);
  check(inst.submit(approve(0, tx, p)).ok && inst.submit(approve(1, tx, p)).ok,
        "spend authorized");
  check(!inst.submit(settle_req(s, 0, 1, {tx})).ok, "settle at a wrong epoch refused");
  check(!inst.submit(settle_req(s, 0, 0, {tx_filled(0x5E)})).ok,
        "settle of a spend that is not authorized changes nothing: refused");
  {
    auto forged = settle_req(s, 0, 0, {tx});
    forged[3 + 32] ^= 0x01;  // inside the signature
    check(!inst.submit(forged).ok, "settle with a bad signature refused");
  }
  check(inst.submit(settle_req(s, 0, 0, {tx})).ok, "first report counted");
  check(!inst.submit(settle_req(s, 0, 0, {tx})).ok,
        "the same member reporting again is refused");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->authorized.size() == 1 && st->spends.size() == 1 &&
              st->spends[0].settled_by == std::vector<std::uint16_t>{0},
          "one report below threshold keeps the spend");
  }
  check(inst.submit(settle_req(s, 1, 0, {tx})).ok, "second report settles");
  check(inst.state().size() == base, "settled: state back to base size");
  // A settled coin is no longer held by the module; another spend of it may
  // be authorized (the ledger itself refuses it - the coin is spent).
  const auto body2 = body_spending(
      {ms::spend_payload_inputs(ByteSpan(p.data(), p.size()))->at(0)}, 9);
  const Digest256 tx2 = tier::codec::tagged_hash(
      tier::codec::kTransferDomain, ByteSpan(body2.data(), body2.size()));
  const auto p2 = ms::encode_spend_payload(ByteSpan(body2.data(), body2.size()), {});
  check(inst.submit(approve(0, tx2, p2)).ok, "settled coin no longer blocks proposals");
}

}  // namespace

int main() {
  test_two_of_three();
  test_bad_and_unknown();
  test_concurrent_proposals();
  test_one_of_one();
  test_bad_config();
  test_set_config_rotation();
  test_spend_with_body();
  test_one_spend_per_coin();
  test_settle();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d check(s) failed\n", g_failures);
    return 1;
  }
  std::printf("all multisig module (M1) tests passed\n");
  return 0;
}
