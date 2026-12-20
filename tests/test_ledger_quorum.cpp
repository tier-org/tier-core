// Quorum logic for the owned-object payment layer (libs/ledger slice 1):
// vote creation/verification and >2/3 certificate assembly/verification over a
// committee version. Uses the real codec objects and strict Ed25519.
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/vote.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/quorum.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;

Digest256 filled(tier::crypto::Byte b) {
  Digest256 d{};
  d.fill(b);
  return d;
}

// A committee of equally-weighted members built from fresh identities, kept
// sorted ascending by key (as the codec requires), plus the signers.
struct TestCommittee {
  std::vector<NodeIdentity> identities;  // index-aligned with members after sort
  tier::codec::CommitteeVersion version;
};

TestCommittee make_committee(std::size_t n, std::uint32_t weight) {
  TestCommittee tc;
  for (std::size_t i = 0; i < n; ++i) {
    tc.identities.push_back(NodeIdentity::generate());
  }
  // Sort identities by public key so members are strictly ascending.
  std::sort(tc.identities.begin(), tc.identities.end(),
            [](const NodeIdentity& a, const NodeIdentity& b) {
              return a.public_key() < b.public_key();
            });
  tc.version.network_id = filled(0x11);
  tc.version.number = 5;
  tc.version.prev_hash = filled(0x22);
  for (const auto& id : tc.identities) {
    tc.version.members.push_back({id.public_key(), weight});
  }
  return tc;
}

void test_vote_round_trip() {
  const auto tc = make_committee(4, 1);
  const Digest256 tx = filled(0xAB);

  const auto vote = tier::ledger::make_vote(tc.identities[0].signer(),
                                            tc.version, tx);
  check(vote.member_key == tc.identities[0].public_key(), "vote carries member key");
  check(tier::ledger::verify_vote(vote, tc.version, tx), "genuine vote verifies");

  // Wrong tx_hash: signature is over a different input.
  check(!tier::ledger::verify_vote(vote, tc.version, filled(0xCD)),
        "vote rejected for wrong tx_hash");

  // Non-member: a vote from an identity outside the committee.
  const auto outsider = NodeIdentity::generate();
  const auto bad = tier::ledger::make_vote(outsider.signer(), tc.version, tx);
  check(!tier::ledger::verify_vote(bad, tc.version, tx), "non-member vote rejected");

  // Tampered signature.
  auto tampered = vote;
  tampered.signature[0] = static_cast<tier::codec::Byte>(tampered.signature[0] ^ 0x01);
  check(!tier::ledger::verify_vote(tampered, tc.version, tx),
        "tampered vote rejected");
}

void test_quorum_threshold() {
  check(tier::ledger::is_quorum(3, 4), "3 of 4 is quorum");
  check(!tier::ledger::is_quorum(2, 4), "2 of 4 is not quorum");
  check(!tier::ledger::is_quorum(2, 3), "2 of 3 is exactly 2/3, not a quorum");
  check(tier::ledger::is_quorum(3, 3), "unanimous is quorum");
  check(tier::ledger::committee_total_weight(make_committee(4, 1).version) == 4,
        "total weight sums members");
}

void test_certificate_assembly_and_verify() {
  const auto tc = make_committee(4, 1);  // total 4, quorum needs >=3
  const Digest256 tx = filled(0x7E);

  std::vector<tier::codec::Vote> votes;
  for (std::size_t i = 0; i < 3; ++i) {
    votes.push_back(tier::ledger::make_vote(tc.identities[i].signer(), tc.version, tx));
  }

  const auto cert = tier::ledger::assemble_certificate(votes, tc.version, tx);
  check(cert.has_value(), "3/4 votes assemble a certificate");
  if (cert) {
    check(cert->signatures.size() == 3, "certificate has 3 signatures");
    check(cert->tx_hash == tx, "certificate carries tx_hash");
    check(cert->committee_number == tc.version.number, "certificate carries committee number");
    check(tier::ledger::verify_certificate(*cert, tc.version), "certificate verifies");

    // Round-trip through the codec, then verify again.
    const auto enc = tier::codec::encode_certificate(*cert);
    const auto dec = tier::codec::decode_certificate(enc);
    check(dec.has_value(), "certificate re-decodes");
    if (dec) {
      check(tier::ledger::verify_certificate(*dec, tc.version),
            "decoded certificate verifies");
    }

    // Wrong version number -> reject.
    auto bad_num = *cert;
    bad_num.committee_number = 6;
    check(!tier::ledger::verify_certificate(bad_num, tc.version),
          "certificate with wrong committee number rejected");

    // Wrong committee hash -> reject.
    auto bad_hash = *cert;
    bad_hash.committee_hash = filled(0x00);
    check(!tier::ledger::verify_certificate(bad_hash, tc.version),
          "certificate with wrong committee hash rejected");

    // Flip a signature -> reject.
    auto bad_sig = *cert;
    bad_sig.signatures[0][0] = static_cast<tier::codec::Byte>(bad_sig.signatures[0][0] ^ 0x01);
    check(!tier::ledger::verify_certificate(bad_sig, tc.version),
          "certificate with a flipped signature rejected");
  }

  // Only 2 votes -> below quorum -> no certificate.
  std::vector<tier::codec::Vote> two(votes.begin(), votes.begin() + 2);
  check(!tier::ledger::assemble_certificate(two, tc.version, tx).has_value(),
        "2/4 votes do not reach quorum");

  // Duplicate votes from the same member count once (still only 2 distinct).
  std::vector<tier::codec::Vote> dup = {votes[0], votes[0], votes[1]};
  check(!tier::ledger::assemble_certificate(dup, tc.version, tx).has_value(),
        "duplicate member votes are counted once");

  // A non-member vote mixed in is ignored; the 3 real ones still make quorum.
  const auto outsider = NodeIdentity::generate();
  std::vector<tier::codec::Vote> mixed = votes;
  mixed.push_back(tier::ledger::make_vote(outsider.signer(), tc.version, tx));
  const auto cert2 = tier::ledger::assemble_certificate(mixed, tc.version, tx);
  check(cert2.has_value() && cert2->signatures.size() == 3,
        "non-member vote ignored, quorum still reached");
}

void test_weighted_quorum() {
  auto tc = make_committee(3, 1);
  tc.version.members[0].weight = 3;  // total 5, quorum needs >=4 (3*w>2*5 -> w>=4)
  const Digest256 tx = filled(0x33);

  // The heavy member (index 0) alone: weight 3, not quorum.
  std::vector<tier::codec::Vote> one = {
      tier::ledger::make_vote(tc.identities[0].signer(), tc.version, tx)};
  check(!tier::ledger::assemble_certificate(one, tc.version, tx).has_value(),
        "weight 3 of 5 is not quorum");

  // Heavy member + one light member: 3 + 1 = 4 of 5 -> quorum.
  std::vector<tier::codec::Vote> two = {
      tier::ledger::make_vote(tc.identities[0].signer(), tc.version, tx),
      tier::ledger::make_vote(tc.identities[1].signer(), tc.version, tx)};
  check(tier::ledger::assemble_certificate(two, tc.version, tx).has_value(),
        "weight 4 of 5 is quorum");
}

}  // namespace

int main() {
  test_vote_round_trip();
  test_quorum_threshold();
  test_certificate_assembly_and_verify();
  test_weighted_quorum();
  if (g_failures == 0) {
    std::puts("ledger_quorum: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
