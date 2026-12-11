// Per-network bootstrap file (libs/ledger slice 2b): committee version 0 plus
// the genesis coin set. Round-trip it, confirm VectorGenesisCoins resolves
// outputs by index (and refuses out-of-range), and confirm the decoder rejects a
// wrong format byte, a non-genesis committee, a zero amount, truncation, and
// trailing bytes. The spend path over these coins is covered by
// test_ledger_integration.
#include <algorithm>
#include <cstdio>
#include <vector>

#include "tier/codec/coin.hpp"       // Owner
#include "tier/codec/committee.hpp"  // CommitteeVersion
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/genesis.hpp"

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

Digest256 filled(tier::crypto::Byte b) {
  Digest256 d{};
  d.fill(b);
  return d;
}

bool same_output(const Output& a, const Output& b) {
  return a.owner.kind == b.owner.kind && a.owner.id == b.owner.id &&
         a.asset_id == b.asset_id && a.amount == b.amount;
}

CommitteeVersion genesis_committee(const Digest256& network_id) {
  CommitteeVersion cv;
  cv.network_id = network_id;
  cv.number = 0;
  // Three members, strictly ascending by node_key (the codec requires it).
  std::vector<tier::crypto::Ed25519PublicKey> keys;
  keys.reserve(3);
  for (int i = 0; i < 3; ++i) {
    keys.push_back(tier::crypto::NodeIdentity::generate().public_key());
  }
  std::sort(keys.begin(), keys.end());
  for (const auto& k : keys) {
    cv.members.push_back(CommitteeMember{k, 1});
  }
  return cv;
}

tier::ledger::GenesisFile sample() {
  tier::ledger::GenesisFile g;
  const auto network_id = filled(0x7a);
  g.committee = genesis_committee(network_id);
  // A single-key owner (kind 1): id = sha256(pub), the real spend binding.
  const auto id = tier::crypto::NodeIdentity::generate();
  g.outputs.push_back(
      Output{Owner{1, tier::crypto::sha256(id.public_key())}, 0, 1000});
  // A reserved multisig owner (kind 2) with a different asset.
  g.outputs.push_back(Output{Owner{2, filled(0x11)}, 7, 42});
  g.outputs.push_back(Output{Owner{1, filled(0x22)}, 0, 1});
  return g;
}

bool same_committee(const CommitteeVersion& a, const CommitteeVersion& b) {
  return tier::codec::encode_committee_version(a) ==
         tier::codec::encode_committee_version(b);
}

void test_round_trip() {
  const auto g = sample();
  const auto wire = tier::ledger::encode_genesis(g);
  const auto back = tier::ledger::decode_genesis(wire);
  check(back.has_value(), "genesis round-trips");
  if (!back) {
    return;
  }
  check(same_committee(back->committee, g.committee), "committee preserved");
  check(back->outputs.size() == g.outputs.size(), "output count preserved");
  if (back->outputs.size() == g.outputs.size()) {
    for (std::size_t i = 0; i < g.outputs.size(); ++i) {
      check(same_output(back->outputs[i], g.outputs[i]), "output preserved");
    }
  }
  // Re-encoding the decoded value is byte-identical (one-encoding rule).
  check(tier::ledger::encode_genesis(*back) == wire, "re-encode is identical");
}

void test_empty_coins() {
  tier::ledger::GenesisFile g;
  g.committee = genesis_committee(filled(0x01));
  const auto back = tier::ledger::decode_genesis(tier::ledger::encode_genesis(g));
  check(back.has_value() && back->outputs.empty(),
        "genesis with no coins round-trips");
}

void test_accessor() {
  const auto g = sample();
  const auto back = tier::ledger::decode_genesis(tier::ledger::encode_genesis(g));
  check(back.has_value(), "decode for accessor");
  if (!back) {
    return;
  }
  tier::ledger::VectorGenesisCoins coins(back->outputs);
  const auto at0 = coins.output(0);
  check(at0.has_value() && same_output(*at0, g.outputs[0]), "index 0 resolves");
  const auto at2 = coins.output(2);
  check(at2.has_value() && same_output(*at2, g.outputs[2]), "index 2 resolves");
  check(!coins.output(3).has_value(), "out-of-range index refused");
  check(!coins.output(65535).has_value(), "max index refused");

  // VectorCommitteeSet resolves v0 only on an exact (number, hash) match.
  std::vector<CommitteeVersion> versions;
  versions.push_back(back->committee);
  tier::ledger::VectorCommitteeSet committees(std::move(versions));
  const auto hash = tier::codec::committee_version_hash(g.committee);
  check(committees.find(0, hash) != nullptr, "committee v0 resolves");
  check(committees.find(1, hash) == nullptr, "wrong number refused");
  check(committees.find(0, filled(0x00)) == nullptr, "wrong hash refused");
}

void test_rejections() {
  const auto g = sample();
  auto wire = tier::ledger::encode_genesis(g);

  auto bad_format = wire;
  bad_format[0] = 0x02;
  check(!tier::ledger::decode_genesis(bad_format).has_value(),
        "wrong format byte rejected");

  check(!tier::ledger::decode_genesis(tier::crypto::ByteSpan(wire).subspan(0, wire.size() - 1))
             .has_value(),
        "truncated input rejected");

  auto trailing = wire;
  trailing.push_back(0x00);
  check(!tier::ledger::decode_genesis(trailing).has_value(),
        "trailing byte rejected");

  // Zero the amount of the last output (its 8 trailing bytes): must be rejected.
  auto zero_amount = wire;
  for (std::size_t i = 0; i < 8; ++i) {
    zero_amount[zero_amount.size() - 1 - i] = 0x00;
  }
  check(!tier::ledger::decode_genesis(zero_amount).has_value(),
        "zero output amount rejected");

  // A committee with number != 0 is not a genesis committee.
  auto g_bad = sample();
  g_bad.committee.number = 1;
  bool threw = false;
  try {
    (void)tier::ledger::encode_genesis(g_bad);
  } catch (const tier::codec::CodecError&) {
    threw = true;
  }
  check(threw, "non-genesis committee refused on encode");
}

}  // namespace

int main() {
  test_round_trip();
  test_empty_coins();
  test_accessor();
  test_rejections();
  if (g_failures == 0) {
    std::puts("ledger_genesis: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
