// Per-network genesis (libs/ledger): the human-readable JSON bootstrap
// (committee version 0 + genesis coins) loaded by load_genesis_json. Confirm a
// valid document loads with the owner/amount fields preserved and network_id
// DERIVED from the content (compute_network_id), that the identity changes when
// any content changes, that VectorGenesisCoins/VectorCommitteeSet resolve the
// parsed result, and that malformed, out-of-range, mismatched-network and
// non-canonical documents are rejected. The spend path over these coins is
// covered by test_ledger_integration.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "tier/codec/asset.hpp"      // kTierAsset, kByteAsset
#include "tier/codec/coin.hpp"       // compute_coin_id, Owner
#include "tier/codec/committee.hpp"  // committee_version_hash
#include "tier/crypto/hash.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/asset_name.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/genesis_json.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::codec::Output;
using tier::crypto::ByteSpan;
using tier::crypto::Digest256;

// Decode 64 hex chars into a 32-byte array (for the module-coin MDA check).
Digest256 parse_hex32(const char* hex) {
  Digest256 out{};
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
  };
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<tier::crypto::Byte>((nib(hex[2 * i]) << 4) |
                                             nib(hex[2 * i + 1]));
  }
  return out;
}

// Three committee keys and a payer/owner key, all fixed hex so the test is
// deterministic and the derived network_id is stable across runs.
constexpr const char* kKeyA =
    "0000000000000000000000000000000000000000000000000000000000000001";
constexpr const char* kKeyB =
    "0000000000000000000000000000000000000000000000000000000000000002";
constexpr const char* kKeyC =
    "0000000000000000000000000000000000000000000000000000000000000003";
constexpr const char* kOwner =
    "00000000000000000000000000000000000000000000000000000000000000aa";

std::string sample_json() {
  return std::string(R"({
    "network": "localnet",
    "committee": [
      { "key": ")") +
         kKeyB + R"(", "weight": 1 },
      { "key": ")" +
         kKeyA + R"(", "weight": 2 },
      { "key": ")" +
         kKeyC + R"(", "weight": 1 }
    ],
    "coins": [
      { "owner": ")" +
         kOwner + R"(", "asset": "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg", "amount": 1000 },
      { "owner": ")" +
         kOwner + R"(", "asset": "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzdllem", "amount": 42 }
    ]
  })";
}

bool load_ok(const std::string& json, const char* network) {
  std::string err;
  return tier::ledger::load_genesis_json(json, network, &err).has_value();
}

void test_valid() {
  std::string err;
  const auto g = tier::ledger::load_genesis_json(sample_json(), "localnet", &err);
  check(g.has_value(), "sample genesis loads");
  if (!g) {
    std::fprintf(stderr, "  (error: %s)\n", err.c_str());
    return;
  }
  check(g->committee.number == 0, "committee is version 0");
  check(g->committee.members.size() == 3, "three committee members");
  // The loader sorts members strictly ascending by node_key regardless of the
  // order in the file.
  bool ascending = true;
  for (std::size_t i = 1; i < g->committee.members.size(); ++i) {
    if (!(g->committee.members[i - 1].node_key < g->committee.members[i].node_key)) {
      ascending = false;
    }
  }
  check(ascending, "members sorted ascending by key");
  check(g->outputs.size() == 2, "two genesis coins");
  check(g->outputs[0].amount == 1000 && g->outputs[0].asset_id == tier::codec::kTierAsset,
        "coin 0 fields preserved");
  check(g->outputs[1].amount == 42 && g->outputs[1].asset_id == tier::codec::kByteAsset,
        "coin 1 fields preserved");
  // Owner kind 1, id = sha256(owner pubkey).
  check(g->outputs[0].owner.kind == 1, "owner kind is single-key");

  // network_id is derived from the content: recomputing it from the parsed
  // committee + coins reproduces the stored value.
  const auto derived = tier::ledger::compute_network_id(
      "localnet", g->committee.members, g->outputs, g->modules);
  check(derived == g->committee.network_id, "network_id derived from content");
}

void test_identity_binds_content() {
  std::string err;
  const auto base =
      tier::ledger::load_genesis_json(sample_json(), "localnet", &err);
  check(base.has_value(), "base loads");
  if (!base) {
    return;
  }
  // Same committee and coins but a different network name -> different identity.
  std::string other_net = sample_json();
  const auto pos = other_net.find("localnet");
  other_net.replace(pos, 8, "testnetx");
  const auto g2 =
      tier::ledger::load_genesis_json(other_net, "testnetx", &err);
  check(g2.has_value() &&
            g2->committee.network_id != base->committee.network_id,
        "different network name changes network_id");

  // Same network but a changed allocation -> different identity.
  std::string more_coins = sample_json();
  const auto cpos = more_coins.find("1000");
  more_coins.replace(cpos, 4, "9999");
  const auto g3 =
      tier::ledger::load_genesis_json(more_coins, "localnet", &err);
  check(g3.has_value() &&
            g3->committee.network_id != base->committee.network_id,
        "changed allocation changes network_id");
}

void test_accessors() {
  std::string err;
  const auto g = tier::ledger::load_genesis_json(sample_json(), "localnet", &err);
  if (!g) {
    check(false, "load for accessors");
    return;
  }
  tier::ledger::VectorGenesisCoins coins(g->outputs);
  check(coins.output(0).has_value() && coins.output(0)->amount == 1000,
        "index 0 resolves");
  check(coins.output(1).has_value() && coins.output(1)->amount == 42,
        "index 1 resolves");
  check(!coins.output(2).has_value(), "out-of-range index refused");

  std::vector<tier::codec::CommitteeVersion> versions;
  versions.push_back(g->committee);
  tier::ledger::VectorCommitteeSet committees(std::move(versions));
  const auto hash = tier::codec::committee_version_hash(g->committee);
  check(committees.find(0, hash) != nullptr, "committee v0 resolves");
  check(committees.find(1, hash) == nullptr, "wrong number refused");
  Digest256 zero{};
  check(committees.find(0, zero) == nullptr, "wrong hash refused");
}

// A module/MDA-owned genesis coin (the foundation emission): kind 3, owner used
// verbatim as the 32-byte MDA (not hashed).
void test_module_coin() {
  const std::string json = std::string(R"({
    "network": "localnet",
    "committee": [ { "key": ")") +
                         kKeyA + R"(", "weight": 1 } ],
    "coins": [
      { "owner": ")" +
                         kOwner + R"(", "asset": "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg", "amount": 1000000000000000000, "kind": 3 }
    ]
  })";
  std::string err;
  const auto g = tier::ledger::load_genesis_json(json, "localnet", &err);
  check(g.has_value(), "module-coin genesis loads");
  if (!g) {
    std::fprintf(stderr, "  (error: %s)\n", err.c_str());
    return;
  }
  check(g->outputs.size() == 1, "one module coin");
  check(g->outputs[0].owner.kind == tier::codec::kOwnerKindModule,
        "owner kind is module");
  // The MDA is the owner hex verbatim, NOT sha256(owner).
  const auto raw = parse_hex32(kOwner);
  check(g->outputs[0].owner.id == raw, "module owner id is the MDA verbatim");
  check(g->outputs[0].owner.id != tier::crypto::sha256(
                                      ByteSpan(raw.data(), raw.size())),
        "module owner id is not sha256(owner)");
  check(g->outputs[0].amount == 1000000000000000000ULL, "full supply amount");
}

// A declared module instance + a coin that references it by index: the loader
// derives the MDA from the salt and sets the coin owner to it.
void test_module_instance() {
  constexpr const char* kSalt =
      "00000000000000000000000000000000000000000000000000000000000000ff";
  const std::string json = std::string(R"({
    "network": "localnet",
    "committee": [ { "key": ")") +
                         kKeyA + R"(", "weight": 1 } ],
    "modules": [
      { "type": 1, "salt": ")" +
                         kSalt + R"(", "threshold": 2,
        "members": [ ")" +
                         kKeyA + R"(", ")" + kKeyB + R"(", ")" + kKeyC + R"(" ] }
    ],
    "coins": [
      { "module": 0, "asset": "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg", "amount": 1000000000000000000 }
    ]
  })";
  std::string err;
  const auto g = tier::ledger::load_genesis_json(json, "localnet", &err);
  check(g.has_value(), "module-instance genesis loads");
  if (!g) {
    std::fprintf(stderr, "  (error: %s)\n", err.c_str());
    return;
  }
  check(g->modules.size() == 1, "one module instance");
  check(g->modules[0].type == 1 && g->modules[0].threshold == 2 &&
            g->modules[0].members.size() == 3,
        "module fields parsed");
  const auto salt = parse_hex32(kSalt);
  const auto mda = tier::codec::compute_module_address(
      1, ByteSpan(salt.data(), salt.size()));
  check(g->modules[0].mda == mda, "mda derived from salt alone");
  check(g->outputs.size() == 1 &&
            g->outputs[0].owner.kind == tier::codec::kOwnerKindModule &&
            g->outputs[0].owner.id == mda,
        "coin owner is the referenced instance's MDA");

  // Rejections specific to the module path.
  const std::string both = std::string(R"({"network":"n","committee":[{"key":")") +
      kKeyA + R"(","weight":1}],"modules":[{"type":1,"salt":")" + kSalt +
      R"(","threshold":1,"members":[")" + kKeyA +
      R"("]}],"coins":[{"module":0,"owner":")" + kOwner +
      R"(","asset":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg","amount":1}]})";
  check(!load_ok(both, "n"), "coin with both module and owner rejected");
  const std::string bad_idx =
      std::string(R"({"network":"n","committee":[{"key":")") + kKeyA +
      R"(","weight":1}],"coins":[{"module":0,"asset":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg","amount":1}]})";
  check(!load_ok(bad_idx, "n"), "coin module index out of range rejected");
}

void test_rejections() {
  check(!load_ok("not json", "localnet"), "non-JSON rejected");
  check(!load_ok("[]", "localnet"), "non-object root rejected");
  check(!load_ok(R"({"network":"localnet","coins":[]})", "localnet"),
        "missing committee rejected");
  check(!load_ok(R"({"network":"localnet","committee":[],"coins":[]})",
                 "localnet"),
        "empty committee rejected");
  // network field does not match the requested network.
  check(!load_ok(sample_json(), "mainnet"), "network mismatch rejected");
  // Bad hex key.
  check(!load_ok(R"({"network":"n","committee":[{"key":"zz","weight":1}],)"
                 R"("coins":[]})",
                 "n"),
        "short/bad key rejected");
  // Zero weight.
  {
    std::string j = sample_json();
    const auto p = j.find("\"weight\": 1");
    j.replace(p, 11, "\"weight\": 0");
    check(!load_ok(j, "localnet"), "zero weight rejected");
  }
  // Zero amount.
  {
    std::string j = sample_json();
    const auto p = j.find("\"amount\": 1000");
    j.replace(p, 14, "\"amount\": 0000");
    check(!load_ok(j, "localnet"), "zero amount rejected");
  }
  // Duplicate committee key.
  {
    std::string j = std::string(R"({"network":"n","committee":[)") +
                    R"({"key":")" + kKeyA + R"(","weight":1},)" + R"({"key":")" +
                    kKeyA + R"(","weight":1}],"coins":[]})";
    check(!load_ok(j, "n"), "duplicate committee key rejected");
  }
  // Trailing bytes after the object.
  check(!load_ok(sample_json() + " x", "localnet"), "trailing bytes rejected");
  // Reserved/unknown owner kinds are refused (only 1 and 3 are accepted).
  {
    std::string j = std::string(R"({"network":"n","committee":[{"key":")") +
                    kKeyA + R"(","weight":1}],"coins":[{"owner":")" + kOwner +
                    R"(","asset":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg","amount":1,"kind":2}]})";
    check(!load_ok(j, "n"), "reserved owner kind 2 rejected");
  }
  {
    std::string j = std::string(R"({"network":"n","committee":[{"key":")") +
                    kKeyA + R"(","weight":1}],"coins":[{"owner":")" + kOwner +
                    R"(","asset":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg","amount":1,"kind":9}]})";
    check(!load_ok(j, "n"), "unknown owner kind rejected");
  }
  // "asset" is an asset address: a number, a key address or a typo is refused.
  for (const std::string& bad : {std::string("0"), std::string(R"("0")"),
                                std::string(R"("qh9x9j807gxfdfjtxurzqqyqdlage5rtrpte3kujkd0alazaj38snd9pcx")"),
                                std::string(R"("qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vq")")}) {
    std::string j = std::string(R"({"network":"n","committee":[{"key":")") +
                    kKeyA + R"(","weight":1}],"coins":[{"owner":")" + kOwner +
                    R"(","asset":)" + bad + R"(,"amount":1}]})";
    check(!load_ok(j, "n"), "asset that is not an asset address rejected");
  }
}

}  // namespace

std::string hex_of(const tier::crypto::Digest256& d) {
  static const char* const k = "0123456789abcdef";
  std::string out;
  for (const auto b : d) {
    out.push_back(k[b >> 4]);
    out.push_back(k[b & 0x0f]);
  }
  return out;
}

// The committed mainnet genesis (genesis/mainnet.json, shipped in the .deb).
// Pinned: any edit changes network_id and with it every coin id - a new
// network. If this fails after a deliberate change, the change IS a relaunch.
void test_mainnet_pinned() {
  std::ifstream in(TIER_SOURCE_DIR "/genesis/mainnet.json");
  check(in.good(), "mainnet: genesis/mainnet.json readable");
  std::stringstream ss;
  ss << in.rdbuf();
  std::string err;
  const auto g = tier::ledger::load_genesis_json(ss.str(), "mainnet", &err);
  check(g.has_value(), "mainnet: genesis parses");
  if (!g) {
    std::fprintf(stderr, "  %s\n", err.c_str());
    return;
  }
  check(g->committee.members.size() == 4, "mainnet: 4 committee members");
  check(hex_of(tier::codec::committee_version_hash(g->committee)) ==
            "f5215e13973578d8c6d881261427863a6f2a47dcc4d8e80f6160fc3fc52a62a4",
        "mainnet: committee_hash pinned");
  check(hex_of(g->committee.network_id) ==
            "9feaa34c052443fcf15f4f7ca0078e8d099886c5c422eb8ed050f943f8d08a2b",
        "mainnet: network_id pinned");
  check(g->modules.size() == 1 && g->modules[0].threshold == 2 &&
            g->modules[0].members.size() == 4 &&
            hex_of(g->modules[0].mda) ==
                "886e876798b3105b0f0879442929182d9b696f608fba437fad69e42fa5e42ae1",
        "mainnet: foundation multisig 2-of-4, MDA pinned");
  check(g->outputs.size() == 1 &&
            g->outputs[0].amount == 1000000000000000000ULL &&
            g->outputs[0].asset_id == tier::codec::kTierAsset &&
            g->outputs[0].owner.id == g->modules[0].mda,
        "mainnet: single 1e18 emission coin owned by the multisig");
}

// The built-in assets by name, any other by its asset address.
void test_asset_name() {
  using tier::codec::kByteAsset;
  using tier::codec::kTierAsset;
  using tier::ledger::asset_name;
  using tier::ledger::parse_asset_name;
  const std::string tier_addr = "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vg";
  check(asset_name(kByteAsset) == "BYTE" && asset_name(kTierAsset) == "TIER",
        "asset name: built-ins by name");
  check(parse_asset_name("BYTE") == kByteAsset && parse_asset_name("TIER") == kTierAsset,
        "asset name: built-in names parse");
  check(parse_asset_name(tier_addr) == kTierAsset &&
            parse_asset_name("tiera1" + tier_addr) == kTierAsset,
        "asset name: TIER's address (both forms) parses");
  tier::codec::AssetId other{};
  other.fill(0x5A);
  check(asset_name(other).size() == 58 && parse_asset_name(asset_name(other)) == other,
        "asset name: another asset by its address, round trip");
  check(!parse_asset_name("tier") && !parse_asset_name("0") && !parse_asset_name("") &&
            !parse_asset_name("qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqshvh8vq"),
        "asset name: junk, a number, lower case and a bad checksum refused");
}

int main() {
  test_valid();
  test_identity_binds_content();
  test_accessors();
  test_module_coin();
  test_module_instance();
  test_rejections();
  test_mainnet_pinned();
  test_asset_name();
  if (g_failures == 0) {
    std::puts("ledger_genesis: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
