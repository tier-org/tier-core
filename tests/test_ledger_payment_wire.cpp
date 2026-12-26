// Payment control-plane framing (libs/ledger phase, slice 1): each message is a
// ControlType tag byte plus the canonical codec payload. Round-trip every
// message, confirm peek_control_type demultiplexes the tag, and confirm the
// decoders reject the wrong tag and truncated input.
#include <algorithm>
#include <cstdio>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"
#include "tier/core/control.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/payment_wire.hpp"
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
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;

Digest256 filled(tier::crypto::Byte b) {
  Digest256 d{};
  d.fill(b);
  return d;
}

// Four identities, sorted by public key (the committee codec requires members
// strictly ascending by node_key).
std::vector<NodeIdentity> make_ids() {
  std::vector<NodeIdentity> ids;
  ids.reserve(4);
  for (int i = 0; i < 4; ++i) {
    ids.push_back(NodeIdentity::generate());
  }
  std::sort(ids.begin(), ids.end(), [](const NodeIdentity& a, const NodeIdentity& b) {
    return a.public_key() < b.public_key();
  });
  return ids;
}

tier::codec::CommitteeVersion make_version(const std::vector<NodeIdentity>& ids) {
  tier::codec::CommitteeVersion v;
  v.network_id = filled(0x11);
  v.number = 2;
  v.prev_hash = filled(0x00);
  for (const auto& id : ids) {
    v.members.push_back({id.public_key(), 1});
  }
  return v;
}

// A genesis-funded transfer: the simplest well-formed Transfer (no parent
// proofs), enough to exercise the wire codec.
tier::ledger::Transfer make_transfer(const tier::codec::CommitteeVersion& ver,
                                     const NodeIdentity& from, const NodeIdentity& to) {
  tier::ledger::Transfer t;
  t.body.network_id = ver.network_id;
  t.body.committee_hash = tier::codec::committee_version_hash(ver);
  tier::codec::InputRef in;
  in.coin_id = tier::codec::compute_coin_id(ver.network_id, 3);
  in.owner_pub = from.public_key();
  in.source = tier::codec::InputSource::genesis;
  in.genesis_index = 3;
  t.body.inputs = {in};
  t.body.outputs = {Output{Owner{1, tier::crypto::sha256(to.public_key())}, tier::codec::kByteAsset, 500}};
  t.body.fee = 0;
  const Digest256 h = tier::codec::transfer_tx_hash(t.body);
  tier::codec::Signature w{};
  const auto raw = from.signer().sign(h);
  std::copy(raw.begin(), raw.end(), w.begin());
  t.witnesses = {w};
  return t;
}

bool peek_is(tier::crypto::ByteSpan bytes, tier::core::ControlType want) {
  const auto t = tier::core::peek_control_type(bytes);
  return t.has_value() && *t == want;
}

void test_submit_round_trip() {
  const auto ids = make_ids();
  const auto ver = make_version(ids);
  const auto t = make_transfer(ver, ids[0], ids[1]);

  const auto wire = tier::ledger::encode_transfer_submit(t);
  check(peek_is(wire, tier::core::ControlType::transfer_submit),
        "submit peeks as transfer_submit");
  const auto back = tier::ledger::decode_transfer_submit(wire);
  check(back.has_value(), "submit round-trips");
  if (back) {
    check(tier::ledger::encode_transfer(*back) == tier::ledger::encode_transfer(t),
          "submit decodes to the same transfer");
  }
  // Wrong tag: a vote decoder must reject submit bytes.
  check(!tier::ledger::decode_transfer_vote(wire).has_value(),
        "vote decoder rejects submit bytes");
  // Truncated.
  check(!tier::ledger::decode_transfer_submit(tier::crypto::ByteSpan(wire).subspan(0, 1))
             .has_value(),
        "truncated submit rejected");
  check(!tier::ledger::decode_transfer_submit({}).has_value(), "empty submit rejected");
}

void test_vote_round_trip() {
  const auto ids = make_ids();
  const auto ver = make_version(ids);
  const auto tx = filled(0x42);
  const auto vote = tier::ledger::make_vote(ids[0].signer(), ver, tx);

  const auto wire = tier::ledger::encode_transfer_vote(vote);
  check(peek_is(wire, tier::core::ControlType::transfer_vote),
        "vote peeks as transfer_vote");
  const auto back = tier::ledger::decode_transfer_vote(wire);
  check(back.has_value(), "vote round-trips");
  if (back) {
    check(tier::codec::encode_vote(*back) == tier::codec::encode_vote(vote),
          "vote decodes to the same vote");
  }
  check(!tier::ledger::decode_transfer_submit(wire).has_value(),
        "submit decoder rejects vote bytes");
}

void test_refusal_round_trip() {
  const auto ids = make_ids();
  tier::ledger::TransferRefusal r;
  r.tx_hash = filled(0x42);
  r.member_key = ids[0].public_key();
  r.reason = tier::ledger::VoteRefusal::conflict;
  r.conflict_tx = filled(0x17);
  const auto wire = tier::ledger::encode_transfer_refusal(r);
  check(peek_is(wire, tier::core::ControlType::transfer_vote),
        "refusal travels as transfer_vote");
  check(!tier::ledger::decode_transfer_vote(wire).has_value(),
        "a vote decoder (older node) does not take a refusal for a vote");
  const auto back = tier::ledger::decode_transfer_refusal(wire);
  check(back && back->tx_hash == r.tx_hash && back->member_key == r.member_key &&
            back->reason == r.reason && back->conflict_tx == r.conflict_tx,
        "refusal round-trips");
  const auto vote = tier::ledger::encode_transfer_vote(
      tier::ledger::make_vote(ids[0].signer(), make_version(ids), r.tx_hash));
  check(!tier::ledger::decode_transfer_refusal(vote).has_value(),
        "a vote is not a refusal");
  auto bad = wire;
  bad[2 + 32 + 32] = 9;  // unknown reason
  check(!tier::ledger::decode_transfer_refusal(bad).has_value(),
        "unknown reason rejected");
  check(!tier::ledger::decode_transfer_refusal(
             tier::crypto::ByteSpan(wire).subspan(0, wire.size() - 1))
             .has_value(),
        "short refusal rejected");
}

void test_commit_round_trip() {
  const auto ids = make_ids();
  const auto ver = make_version(ids);
  const auto t = make_transfer(ver, ids[0], ids[1]);
  const auto tx = tier::ledger::transfer_hash(t);

  std::vector<tier::codec::Vote> votes;
  votes.reserve(3);
  for (int i = 0; i < 3; ++i) {  // 3/4 quorum
    votes.push_back(tier::ledger::make_vote(ids[static_cast<std::size_t>(i)].signer(),
                                            ver, tx));
  }
  const auto cert = tier::ledger::assemble_certificate(votes, ver, tx);
  check(cert.has_value(), "test certificate assembles");
  if (!cert) {
    return;
  }

  const auto wire = tier::ledger::encode_transfer_commit(t, *cert);
  check(peek_is(wire, tier::core::ControlType::transfer_commit),
        "commit peeks as transfer_commit");
  const auto back = tier::ledger::decode_transfer_commit(wire);
  check(back.has_value(), "commit round-trips");
  if (back) {
    check(tier::ledger::encode_transfer(back->transfer) == tier::ledger::encode_transfer(t),
          "commit decodes the same transfer");
    check(tier::codec::encode_certificate(back->cert) == tier::codec::encode_certificate(*cert),
          "commit decodes the same certificate");
  }
  // Too short / wrong tag / tampered length.
  check(!tier::ledger::decode_transfer_commit(tier::crypto::ByteSpan(wire).subspan(0, 4))
             .has_value(),
        "short commit rejected");
  check(!tier::ledger::decode_transfer_vote(wire).has_value(),
        "vote decoder rejects commit bytes");
  auto tampered = wire;
  tampered[1] = 0xFF;  // absurd transfer length
  check(!tier::ledger::decode_transfer_commit(tampered).has_value(),
        "commit with bad length prefix rejected");
}

}  // namespace

int main() {
  test_submit_round_trip();
  test_vote_round_trip();
  test_refusal_round_trip();
  test_commit_round_trip();
  if (g_failures == 0) {
    std::puts("ledger_payment_wire: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
