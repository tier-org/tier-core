// The asset registry (libs/modules/assets) folded by the system
// registry module (libs/modules/system), and its asset rules in the ledger's
// validate_transfer: BYTE and TIER built in; create with its rules (the id is
// the hash of creator and seed); metadata, mint and
// authority changes under key and multisig authorities; mint delivery through
// a registry marker; freeze, pause and seizure; the burn address; queries;
// multisig ops still routed. See stateful-modules-shards-design.md 7.1.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "tier/codec/asset.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/codec/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/assets/assets.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/modules/system/system.hpp"
#include "tier/state/instance.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

namespace assets = tier::modules::assets;
namespace ms = tier::modules::multisig;
namespace sys = tier::modules::system;
using tier::codec::AssetId;
using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::InputRef;
using tier::codec::InputSource;
using tier::codec::Output;
using tier::codec::Owner;
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;
using Bytes = std::vector<Byte>;

ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

// A query answer of the system shard; empty when it refuses the query.
Bytes answer(const tier::state::StateView& s, const Bytes& query) {
  return tier::modules::system::answer_query(s, span(query)).value_or(Bytes{});
}

Digest256 filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

const Digest256& net() {
  static const Digest256 n = filled(0x4E);
  return n;
}

assets::Signature sign_raw(const NodeIdentity& id, const Digest256& d) {
  const auto s = id.signer().sign(ByteSpan(d.data(), d.size()));
  assets::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

// A module (asset / multisig) signature: over network_bound(network, d).
assets::Signature sign_on(const Digest256& network, const NodeIdentity& id, const Digest256& d) {
  return sign_raw(id, tier::codec::network_bound(network, d));
}

assets::Signature sign(const NodeIdentity& id, const Digest256& d) { return sign_on(net(), id, d); }

assets::Authority key_of(const NodeIdentity& id) {
  return assets::Authority{assets::kAuthorityKey, id.public_key()};
}

Owner owner_of(const NodeIdentity& id) {
  const auto& pub = id.public_key();
  return Owner{tier::codec::kOwnerKindSingleKey, tier::crypto::sha256(ByteSpan(pub.data(), pub.size()))};
}

// An authority op signed by a key.
Bytes by_key(const Bytes& signed_bytes, const NodeIdentity& id) {
  assets::AuthProof p;
  p.sig = sign(id, assets::op_digest(span(signed_bytes)));
  return assets::with_proof(signed_bytes, key_of(id), p);
}

class NoCommittee final : public tier::ledger::CommitteeSet {
 public:
  const tier::codec::CommitteeVersion* find(std::uint64_t, const Digest256&) const override {
    return nullptr;
  }
};

class MapGenesis final : public tier::ledger::GenesisCoins {
 public:
  void set(std::uint16_t idx, const Output& out) { items_[idx] = out; }
  std::optional<Output> output(std::uint16_t idx) const override {
    const auto it = items_.find(idx);
    if (it == items_.end()) {
      return std::nullopt;
    }
    return it->second;
  }

 private:
  std::map<std::uint16_t, Output> items_;
};

// The system shard state in memory, with one genesis multisig (2 of 3), and
// the ledger authority over it.
struct World {
  NodeIdentity creator = NodeIdentity::generate();
  NodeIdentity minter = NodeIdentity::generate();
  NodeIdentity freezer = NodeIdentity::generate();
  NodeIdentity updater = NodeIdentity::generate();
  NodeIdentity alice = NodeIdentity::generate();
  NodeIdentity bob = NodeIdentity::generate();
  std::vector<NodeIdentity> members = make_members();
  Digest256 msig = filled(0x6D);
  sys::SystemModule module{net()};
  Bytes config;
  tier::state::Instance inst;
  sys::SystemAuthority authority;
  NoCommittee committees;
  MapGenesis genesis;

  static std::vector<NodeIdentity> make_members() {
    std::vector<NodeIdentity> m;
    for (int k = 0; k < 3; ++k) {
      m.push_back(NodeIdentity::generate());
    }
    return m;
  }
  static Bytes make_config(const Digest256& mda, const std::vector<NodeIdentity>& m) {
    ms::SignerConfig sc;
    sc.threshold = 2;
    for (const auto& id : m) {
      sc.members.push_back(id.public_key());
    }
    return ms::encode_registry_config({ms::GenesisInstance{mda, sc}});
  }

  World()
      : config(make_config(msig, members)),
        inst(module, span(config)),
        authority(net(), [this]() -> const tier::state::StateView& { return inst.state(); },
                  [](const Digest256&) -> std::optional<Digest256> { return std::nullopt; }) {}
  World(const World&) = delete;
  World& operator=(const World&) = delete;
  World(World&&) = delete;
  World& operator=(World&&) = delete;
  ~World() = default;

  const tier::state::StateView& state() const { return inst.state(); }
  bool submit(const Bytes& req) { return inst.submit(span(req)).ok; }

  assets::CreateParams params(Byte seed) const {
    assets::CreateParams p;
    p.creator = creator.public_key();
    p.seed = filled(seed);
    p.decimals = 6;
    p.meta.ticker = "USDX";
    p.meta.name = "Dollar X";
    p.meta.uri = "https://example.org/usdx.json";
    p.mint_authority = key_of(minter);
    p.update_authority = key_of(updater);
    return p;
  }
  Bytes create(const assets::CreateParams& p) const {
    return assets::encode_create(p, sign(creator, assets::create_digest(span(assets::create_signed(p)))));
  }
  // The id of the asset params(seed) creates.
  AssetId id(Byte seed) const { return assets::compute_asset_id(creator.public_key(), filled(seed)); }
  std::uint64_t nonce(const AssetId& id) const {
    const auto i = assets::read_asset(state(), id);
    return i ? i->nonce : 0;
  }
  // Mint `outs` of asset `id` signed by `who`; the marker of the mint.
  std::optional<Digest256> mint(const AssetId& id, const std::vector<Output>& outs,
                                const NodeIdentity& who) {
    const std::uint64_t n = nonce(id);
    if (!submit(by_key(assets::mint_signed(id, n, outs), who))) {
      return std::nullopt;
    }
    return assets::mint_marker(id, n);
  }
  tier::ledger::ValidateResult validate(const tier::ledger::Transfer& t) const {
    return tier::ledger::validate_transfer(t, committees, genesis, tier::codec::kByteAsset, net(), &authority);
  }
};

Output out(const Owner& o, const AssetId& asset, std::uint64_t amount) {
  return Output{o, asset, amount};
}

// The transfer delivering a recorded mint.
tier::ledger::Transfer mint_transfer(const Digest256& marker, const std::vector<Output>& outs) {
  tier::ledger::Transfer t;
  InputRef in;
  in.source = InputSource::marker;
  in.module_id = assets::assets_id();
  in.marker = marker;
  in.coin_id = tier::codec::compute_marker_coin_id(in.module_id, marker);
  t.body.network_id = net();
  t.body.committee_hash = filled(0xC0);
  t.body.inputs = {in};
  t.body.outputs = outs;
  t.witnesses = {tier::codec::Signature{}};
  t.module_auths = {tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_mint_auth()}};
  return t;
}

// A transfer spending genesis coin `index` (owned by `from`, signed by it
// unless `seize`) to `outs`.
tier::ledger::Transfer genesis_spend(const NodeIdentity& from, std::uint16_t index,
                                     const std::vector<Output>& outs, bool seize = false) {
  tier::ledger::Transfer t;
  InputRef in;
  in.source = InputSource::genesis;
  in.genesis_index = index;
  in.coin_id = tier::codec::compute_coin_id(net(), index);
  if (!seize) {
    in.owner_pub = from.public_key();
  }
  t.body.network_id = net();
  t.body.committee_hash = filled(0xC0);
  t.body.inputs = {in};
  t.body.outputs = outs;
  t.witnesses = {tier::codec::Signature{}};
  if (!seize) {
    t.witnesses[0] = sign_raw(from, tier::codec::transfer_tx_hash(t.body));  // coin witness
  }
  return t;
}

// ---- BYTE and TIER ----

void test_builtin() {
  World w;
  check(assets::kByteAsset == AssetId{} && assets::kTierAsset[31] == 1 &&
            std::all_of(assets::kTierAsset.begin(), assets::kTierAsset.end() - 1,
                        [](Byte b) { return b == 0; }),
        "builtin: BYTE is 00..00, TIER is 00..01");
  check(assets::is_builtin(assets::kByteAsset) && assets::is_builtin(assets::kTierAsset) &&
            !assets::is_builtin(w.id(1)),
        "builtin: only the two reserved ids");
  const auto b = assets::read_asset(w.state(), assets::kByteAsset);
  check(b.has_value() && b->asset_id == assets::kByteAsset && b->decimals == 0 && b->minted == 0 &&
            !b->max_supply && b->meta.ticker == "BYTE" && !b->mint_authority &&
            !b->freeze_authority && !b->update_authority && b->caps == 0,
        "byte: built in, decimals 0, nothing issued, no cap, no authority");
  const auto t = assets::read_asset(w.state(), assets::kTierAsset);
  check(t.has_value() && t->asset_id == assets::kTierAsset && t->decimals == 9 &&
            t->minted == 1000000000000000000ULL && t->max_supply == 1000000000000000000ULL &&
            t->meta.ticker == "TIER" && !t->mint_authority && !t->freeze_authority &&
            !t->update_authority && t->caps == 0,
        "tier: built in, decimals 9, 1e18 issued, no authority");
  // No authority op can touch either.
  for (const AssetId& a : {assets::kByteAsset, assets::kTierAsset}) {
    check(!w.submit(by_key(assets::mint_signed(a, 0, {out(owner_of(w.alice), a, 1)}), w.minter)),
          "builtin: mint refused");
    check(!w.submit(by_key(assets::update_meta_signed(a, 0, assets::Metadata{"X", "", "", {}}),
                           w.updater)),
          "builtin: update refused");
    check(!w.submit(by_key(assets::pause_signed(assets::kOpPause, a, 0), w.freezer)),
          "builtin: pause refused");
  }
  check(!assets::read_asset(w.state(), w.id(1)).has_value(), "no created asset yet");
}

// ---- Create ----

void test_create() {
  World w;
  const auto p = w.params(1);
  const AssetId a1 = w.id(1);
  const AssetId a2 = w.id(2);
  check(w.submit(w.create(p)), "create: accepted");
  const auto i = assets::read_asset(w.state(), a1);
  check(i.has_value() && i->asset_id == a1 && i->decimals == 6 && i->minted == 0 &&
            i->meta == p.meta && i->mint_authority == p.mint_authority && i->nonce == 0,
        "create: the asset under hash(creator, seed) with its params");
  check(a1 != a2 && a1 != assets::compute_asset_id(w.alice.public_key(), p.seed) &&
            !assets::is_builtin(a1),
        "create: the id binds creator and seed");

  check(!w.submit(w.create(p)), "create: same creator and seed refused");
  check(w.submit(w.create(w.params(2))), "create: another seed -> another asset");
  check(assets::read_asset(w.state(), a2).has_value(), "create: second asset exists");

  // A record must sit under its own id: one claiming another id is corrupt.
  {
    auto forged = *i;
    forged.asset_id = a2;
    check(!assets::decode_asset(span(assets::encode_asset(forged))).has_value(),
          "record: id not hash(creator, seed) refused");
    check(assets::decode_asset(span(assets::encode_asset(assets::byte_asset()))) ==
                  assets::byte_asset(),
          "record: a built-in record (query answer) round-trips");
  }

  // A signature of someone else.
  {
    auto q = w.params(3);
    const Bytes req = assets::encode_create(q, sign(w.alice, assets::create_digest(span(assets::create_signed(q)))));
    check(!w.submit(req), "create: bad creator signature refused");
  }
  // The creator's own signature, made for another network: a replay from there.
  {
    auto q = w.params(3);
    const Digest256 d = assets::create_digest(span(assets::create_signed(q)));
    check(!w.submit(assets::encode_create(q, sign_on(filled(0x11), w.creator, d))),
          "create: signed for another network refused");
    check(!w.submit(assets::encode_create(q, sign_raw(w.creator, d))),
          "create: signed over the bare (network-free) digest refused");
  }
  // The rules.
  const auto refused = [&](const char* what, const std::function<void(assets::CreateParams&)>& f) {
    auto q = w.params(4);
    f(q);
    check(!assets::valid_params(q), what);
    check(!w.submit(w.create(q)), what);
  };
  refused("create: decimals 19 refused", [](assets::CreateParams& q) { q.decimals = 19; });
  refused("create: shielded refused", [](assets::CreateParams& q) { q.caps = assets::kCapShielded; });
  refused("create: unknown cap refused", [](assets::CreateParams& q) { q.caps = 0x10; });
  refused("create: seizable without freezable refused", [&](assets::CreateParams& q) {
    q.caps = assets::kCapSeizable;
    q.freeze_authority = key_of(w.freezer);
  });
  refused("create: freezable without freeze authority refused",
          [](assets::CreateParams& q) { q.caps = assets::kCapFreezable; });
  refused("create: freeze authority without caps refused",
          [&](assets::CreateParams& q) { q.freeze_authority = key_of(w.freezer); });
  refused("create: no mint authority refused",
          [](assets::CreateParams& q) { q.mint_authority.reset(); });
  refused("create: zero max supply refused", [](assets::CreateParams& q) { q.max_supply = 0; });
  refused("create: empty ticker refused", [](assets::CreateParams& q) { q.meta.ticker.clear(); });
  refused("create: ticker with a space refused", [](assets::CreateParams& q) { q.meta.ticker = "A B"; });
  refused("create: ticker over 16 refused",
          [](assets::CreateParams& q) { q.meta.ticker = std::string(17, 'A'); });
  refused("create: name with a control byte refused",
          [](assets::CreateParams& q) { q.meta.name = std::string("a\nb"); });
  refused("create: name with bad UTF-8 refused",
          [](assets::CreateParams& q) { q.meta.name = std::string("\xC3"); });
  check(w.submit(w.create([&] {
          auto q = w.params(5);
          q.meta.name = "Euro \xE2\x82\xAC";  // UTF-8
          return q;
        }())),
        "create: UTF-8 name accepted");
  // A multisig authority must exist.
  {
    auto q = w.params(6);
    q.mint_authority = assets::Authority{assets::kAuthorityMultisig, filled(0x01)};
    check(!w.submit(w.create(q)), "create: unknown multisig authority refused");
  }
}

// ---- Metadata and authorities ----

void test_update_and_authorities() {
  World w;
  const AssetId a1 = w.id(1);
  check(w.submit(w.create(w.params(1))), "setup: an asset");
  const assets::Metadata meta{"USDY", "Dollar Y", "", filled(0xAB)};

  check(!w.submit(by_key(assets::update_meta_signed(a1, 0, meta), w.minter)),
        "update: wrong authority refused");
  check(!w.submit(by_key(assets::update_meta_signed(a1, 5, meta), w.updater)),
        "update: wrong nonce refused");
  const Bytes ok = by_key(assets::update_meta_signed(a1, 0, meta), w.updater);
  check(w.submit(ok), "update: accepted");
  check(!w.submit(ok), "update: replay refused (nonce moved)");
  auto i = assets::read_asset(w.state(), a1);
  check(i && i->meta == meta && i->nonce == 1, "update: metadata changed, nonce 1");

  // Hand the mint authority to alice: the minter can no longer mint.
  check(w.submit(by_key(assets::set_authority_signed(a1, w.nonce(a1), assets::kWhichMint, key_of(w.alice)),
                        w.minter)),
        "set authority: mint -> alice");
  check(!w.mint(a1, {out(owner_of(w.bob), a1, 5)}, w.minter), "set authority: old minter refused");
  check(w.mint(a1, {out(owner_of(w.bob), a1, 5)}, w.alice).has_value(), "set authority: alice mints");
  // Renounce: nobody mints again, and none stays none.
  check(w.submit(by_key(assets::set_authority_signed(a1, w.nonce(a1), assets::kWhichMint, std::nullopt),
                        w.alice)),
        "set authority: mint renounced");
  check(!w.mint(a1, {out(owner_of(w.bob), a1, 5)}, w.alice), "renounced: no mint");
  check(!w.submit(by_key(assets::set_authority_signed(a1, w.nonce(a1), assets::kWhichMint, key_of(w.alice)),
                         w.alice)),
        "renounced: cannot be set back");
  check(!w.submit(by_key(assets::set_authority_signed(a1, w.nonce(a1), 9, key_of(w.alice)), w.updater)),
        "set authority: unknown field refused");
}

void test_multisig_authority() {
  World w;
  const AssetId a1 = w.id(1);
  auto p = w.params(1);
  p.mint_authority = assets::Authority{assets::kAuthorityMultisig, w.msig};
  check(w.submit(w.create(p)), "multisig: asset with a multisig minter");
  const std::vector<Output> outs{out(owner_of(w.alice), a1, 100)};
  const Bytes signed_bytes = assets::mint_signed(a1, 0, outs);
  const Digest256 subject = ms::approve_digest(w.msig, 0, assets::op_digest(span(signed_bytes)));
  assets::AuthProof one;
  one.epoch = 0;
  one.approvals = {ms::Approval{0, sign(w.members[0], subject)}};
  check(!w.submit(assets::with_proof(signed_bytes, *p.mint_authority, one)),
        "multisig: one of 2 approvals refused");
  assets::AuthProof wrong_epoch = one;
  wrong_epoch.epoch = 1;
  wrong_epoch.approvals.push_back(ms::Approval{2, sign(w.members[2], subject)});
  check(!w.submit(assets::with_proof(signed_bytes, *p.mint_authority, wrong_epoch)),
        "multisig: another epoch refused");
  assets::AuthProof two = one;
  two.approvals.push_back(ms::Approval{2, sign(w.members[2], subject)});
  check(w.submit(assets::with_proof(signed_bytes, *p.mint_authority, two)),
        "multisig: 2 of 3 approvals mint");
  const auto i = assets::read_asset(w.state(), a1);
  check(i && i->minted == 100, "multisig: minted 100");
}

// ---- Mint and its delivery ----

void test_mint() {
  World w;
  const AssetId a1 = w.id(1);
  auto p = w.params(1);
  p.max_supply = 1000;
  check(w.submit(w.create(p)), "setup: capped asset");
  const std::vector<Output> outs{out(owner_of(w.alice), a1, 600), out(owner_of(w.bob), a1, 300)};
  const auto marker = w.mint(a1, outs, w.minter);
  check(marker.has_value(), "mint: accepted");
  check(assets::read_asset(w.state(), a1)->minted == 900, "mint: minted 900");
  check(!w.mint(a1, {out(owner_of(w.bob), a1, 101)}, w.minter), "mint: over the cap refused");
  check(!w.mint(a1, {out(Owner{7, filled(1)}, a1, 1)}, w.minter), "mint: unknown owner kind refused");

  const auto rec = assets::read_mint(w.state(), *marker);
  check(rec && rec->asset_id == a1 && rec->outputs.size() == 2 && rec->outputs[0].amount == 600,
        "mint: record kept");
  const auto v = assets::issued(w.state(), assets::assets_id(), *marker);
  check(v && v->asset_id == a1 && v->amount == 900, "mint: marker issues 900");
  check(!assets::issued(w.state(), w.msig, *marker), "mint: another module's marker issues nothing");
  const auto ans = assets::decode_mint_answer(span(answer(w.state(), assets::query_mint(*marker))));
  check(ans && *ans && (*ans)->outputs.size() == 2, "query mint: record");

  // Delivery through validate_transfer.
  const auto t = mint_transfer(*marker, outs);
  const auto r = w.validate(t);
  check(r.ok, "deliver: the mint transfer validates");
  if (!r.ok) {
    std::fprintf(stderr, "  reason: %s\n", r.reason);
  }
  check(!tier::ledger::validate_transfer(t, w.committees, w.genesis, tier::codec::kByteAsset, net(), nullptr).ok,
        "deliver: without the registry the value is missing");
  {
    auto bad = outs;
    bad[1].owner = owner_of(w.alice);
    check(!w.validate(mint_transfer(*marker, bad)).ok, "deliver: another recipient refused");
  }
  {
    auto bad = outs;
    bad[0].amount = 601;
    check(!w.validate(mint_transfer(*marker, bad)).ok, "deliver: another amount refused");
  }
  {
    auto bad = mint_transfer(*marker, outs);
    bad.body.fee = 1;
    check(!w.validate(bad).ok, "deliver: a fee refused");
  }
  check(!w.validate(mint_transfer(assets::mint_marker(a1, 77), outs)).ok,
        "deliver: an unrecorded marker refused");
  // M4: a mint to this module itself is never delivered (the coin would have
  // no owner); one to another module is.
  {
    const std::vector<Output> to_self{out(Owner{tier::codec::kOwnerKindModule, assets::assets_id()}, a1, 5)};
    const auto m = w.mint(a1, to_self, w.minter);
    check(m.has_value(), "setup: a recorded mint to the assets module");
    check(m && !w.validate(mint_transfer(*m, to_self)).ok,
          "deliver: a mint to the assets module itself is refused");
    const std::vector<Output> to_msig{out(Owner{tier::codec::kOwnerKindModule, w.msig}, a1, 5)};
    const auto m2 = w.mint(a1, to_msig, w.minter);
    check(m2 && w.validate(mint_transfer(*m2, to_msig)).ok,
          "deliver: a mint to another module is delivered");
  }
}

// ---- Freeze, pause, seize, burn ----

void test_freeze_pause_seize() {
  World w;
  const AssetId a1 = w.id(1);
  const AssetId a2 = w.id(2);
  auto p = w.params(1);
  p.caps = assets::kCapFreezable | assets::kCapSeizable | assets::kCapPausable;
  p.freeze_authority = key_of(w.freezer);
  check(w.submit(w.create(p)), "setup: freezable asset");
  check(w.submit(w.create(w.params(2))), "setup: a plain asset");
  w.genesis.set(0, out(owner_of(w.alice), a1, 50));
  const std::vector<Output> to_bob{out(owner_of(w.bob), a1, 50)};

  check(w.validate(genesis_spend(w.alice, 0, to_bob)).ok, "free: alice spends");

  // Freeze alice.
  check(!w.submit(by_key(assets::freeze_signed(assets::kOpFreeze, a1, w.nonce(a1), owner_of(w.alice)),
                         w.minter)),
        "freeze: wrong authority refused");
  check(w.submit(by_key(assets::freeze_signed(assets::kOpFreeze, a1, w.nonce(a1), owner_of(w.alice)),
                        w.freezer)),
        "freeze: alice frozen");
  check(!w.submit(by_key(assets::freeze_signed(assets::kOpFreeze, a1, w.nonce(a1), owner_of(w.alice)),
                         w.freezer)),
        "freeze: twice refused");
  check(!w.submit(by_key(assets::freeze_signed(assets::kOpFreeze, a2, w.nonce(a2), owner_of(w.alice)),
                         w.freezer)),
        "freeze: a non-freezable asset refused");
  check(assets::is_frozen(w.state(), a1, owner_of(w.alice)), "freeze: recorded");
  const auto fq = assets::decode_frozen_answer(
      span(answer(w.state(), assets::query_frozen(a1, owner_of(w.alice)))));
  check(fq && *fq, "query frozen: true");

  const auto frozen = w.validate(genesis_spend(w.alice, 0, to_bob));
  check(!frozen.ok && std::string(frozen.reason) == "owner frozen", "frozen: alice cannot spend");
  // Nobody can pay a frozen owner, and a mint to her is refused.
  w.genesis.set(1, out(owner_of(w.bob), a1, 10));
  const auto pay = w.validate(genesis_spend(w.bob, 1, {out(owner_of(w.alice), a1, 10)}));
  check(!pay.ok && std::string(pay.reason) == "recipient frozen", "frozen: cannot receive");
  check(!w.mint(a1, {out(owner_of(w.alice), a1, 1)}, w.minter), "frozen: no mint to her");

  // Seize: the freeze authority moves alice's coin without her key.
  {
    auto t = genesis_spend(w.alice, 0, {out(owner_of(w.bob), a1, 50)}, true);
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    assets::AuthProof proof;
    proof.sig = sign(w.freezer, assets::seize_digest(a1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_seize_auth(a1, key_of(w.freezer), proof)}};
    const auto r = w.validate(t);
    check(r.ok, "seize: the freeze authority seizes a frozen coin");
    if (!r.ok) {
      std::fprintf(stderr, "  reason: %s\n", r.reason);
    }
    assets::AuthProof forged;
    forged.sig = sign(w.alice, assets::seize_digest(a1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_seize_auth(a1, key_of(w.freezer), forged)}};
    check(!w.validate(t).ok, "seize: another signer refused");
  }
  // A seizure of an owner that is not frozen.
  {
    auto t = genesis_spend(w.bob, 1, {out(owner_of(w.alice), a1, 10)}, true);
    t.body.outputs = {out(owner_of(w.freezer), a1, 10)};
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    assets::AuthProof proof;
    proof.sig = sign(w.freezer, assets::seize_digest(a1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_seize_auth(a1, key_of(w.freezer), proof)}};
    const auto r = w.validate(t);
    check(!r.ok && std::string(r.reason) == "seizure not allowed", "seize: not frozen refused");
  }
  // A seizure may not carry a recorded mint along (its value would follow).
  {
    const auto marker = w.mint(a1, {out(owner_of(w.bob), a1, 7)}, w.minter);
    check(marker.has_value(), "seize+mint: a mint recorded");
    auto t = genesis_spend(w.alice, 0, {out(owner_of(w.freezer), a1, 57)}, true);
    InputRef m;
    m.source = InputSource::marker;
    m.module_id = assets::assets_id();
    m.marker = marker.value_or(Digest256{});
    m.coin_id = tier::codec::compute_marker_coin_id(m.module_id, m.marker);
    t.body.inputs.push_back(m);
    t.witnesses.push_back(tier::codec::Signature{});
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    assets::AuthProof proof;
    proof.sig = sign(w.freezer, assets::seize_digest(a1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_seize_auth(a1, key_of(w.freezer), proof)}};
    check(!w.validate(t).ok, "seize+mint: a seizure spending a mint marker refused");
  }
  // A seizure without the registry's authorization.
  check(!w.validate(genesis_spend(w.alice, 0, to_bob, true)).ok, "seize: no auth refused");
  // A coin held by the assets module itself (paid to it before the rule): the
  // holder of any seizable asset must not take it with a seizure of their own
  // asset, whatever the coin's asset. And nothing is paid to the module now.
  {
    const Owner module_owner{tier::codec::kOwnerKindModule, assets::assets_id()};
    w.genesis.set(5, out(module_owner, a2, 100));
    tier::ledger::Transfer t;
    InputRef in;
    in.source = InputSource::genesis;
    in.genesis_index = 5;
    in.coin_id = tier::codec::compute_coin_id(net(), 5);
    t.body.network_id = net();
    t.body.committee_hash = filled(0xC0);
    t.body.inputs = {in};
    t.body.outputs = {out(owner_of(w.freezer), a2, 100)};
    t.witnesses = {tier::codec::Signature{}};
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    assets::AuthProof proof;
    proof.sig = sign(w.freezer, assets::seize_digest(a1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{assets::assets_id(), assets::encode_seize_auth(a1, key_of(w.freezer), proof)}};
    const auto r = w.validate(t);
    check(!r.ok && std::string(r.reason) == "a coin held by the assets module cannot be spent",
          "module coin: a seizure of another asset cannot take it");
    w.genesis.set(6, out(owner_of(w.bob), a2, 3));
    const auto paid = w.validate(genesis_spend(w.bob, 6, {out(module_owner, a2, 3)}));
    check(!paid.ok && std::string(paid.reason) == "the assets module cannot be paid",
          "module coin: a transfer cannot pay the assets module");
  }

  // Thaw.
  check(w.submit(by_key(assets::freeze_signed(assets::kOpThaw, a1, w.nonce(a1), owner_of(w.alice)),
                        w.freezer)),
        "thaw: accepted");
  check(w.validate(genesis_spend(w.alice, 0, to_bob)).ok, "thaw: alice spends again");

  // Pause.
  check(w.submit(by_key(assets::pause_signed(assets::kOpPause, a1, w.nonce(a1)), w.freezer)), "pause: on");
  check(!w.submit(by_key(assets::pause_signed(assets::kOpPause, a1, w.nonce(a1)), w.freezer)),
        "pause: twice refused");
  const auto paused = w.validate(genesis_spend(w.alice, 0, to_bob));
  check(!paused.ok && std::string(paused.reason) == "asset paused", "paused: no transfer");
  check(w.mint(a1, {out(owner_of(w.bob), a1, 1)}, w.minter).has_value(), "paused: mint still records");
  check(w.submit(by_key(assets::pause_signed(assets::kOpUnpause, a1, w.nonce(a1)), w.freezer)), "pause: off");
  check(w.validate(genesis_spend(w.alice, 0, to_bob)).ok, "unpaused: transfer again");
  check(!w.submit(by_key(assets::pause_signed(assets::kOpPause, a2, w.nonce(a2)), w.freezer)),
        "pause: a non-pausable asset refused");

  // Burn: coins at the burn address can never move.
  w.genesis.set(2, out(assets::burn_owner(), a1, 5));
  {
    auto t = genesis_spend(w.alice, 2, {out(owner_of(w.alice), a1, 5)}, true);
    t.module_auths = {tier::ledger::ModuleAuth{assets::burn_address(), Bytes{1}}};
    check(!w.validate(t).ok, "burn: a burned coin cannot be spent");
  }
  check(w.validate(genesis_spend(w.alice, 0, {out(assets::burn_owner(), a1, 50)})).ok,
        "burn: anyone can burn");
}

// ---- Queries and routing ----

void test_queries() {
  World w;
  const AssetId a1 = w.id(1);
  const AssetId a2 = w.id(2);
  for (Byte s = 1; s <= 3; ++s) {
    check(w.submit(w.create(w.params(s))), "setup: three assets");
  }
  const auto one = assets::decode_asset_answer(span(answer(w.state(), assets::query_asset(a2))));
  check(one && *one && (*one)->asset_id == a2, "query: an asset by id");
  const auto miss = assets::decode_asset_answer(span(answer(w.state(), assets::query_asset(w.id(9)))));
  check(miss && !*miss, "query: unknown asset");
  const auto tier = assets::decode_asset_answer(span(answer(w.state(), assets::query_asset(assets::kTierAsset))));
  check(tier && *tier && (*tier)->meta.ticker == "TIER", "query: TIER");
  const auto byte = assets::decode_asset_answer(span(answer(w.state(), assets::query_asset(assets::kByteAsset))));
  check(byte && *byte && (*byte)->meta.ticker == "BYTE", "query: BYTE");
  // 0x42, the retired (creator, seed) lookup, is refused.
  Bytes lookup{0x42};
  lookup.resize(1 + 64, 0x01);
  check(!sys::answer_query(w.state(), span(lookup)).has_value(), "query: retired lookup refused");

  check(!sys::answer_query(w.state(), Bytes{assets::kQueryAsset, 1}).has_value(),
        "query: truncated refused");
  check(!sys::answer_query(w.state(), Bytes{0x4F}).has_value(), "query: unknown kind refused");

  // The multisig registry still answers through the system module.
  const auto cfg = ms::decode_config_view(span(answer(w.state(), ms::query_config(w.msig))));
  check(cfg && *cfg && (*cfg)->signers.threshold == 2, "routing: multisig config query");
  // And takes its ops: a runtime registration.
  ms::SignerConfig sc;
  sc.threshold = 1;
  sc.members.push_back(w.alice.public_key());
  check(w.submit(ms::encode_register(filled(0x55), sc)), "routing: multisig register");
  check(ms::read_config(w.state(), ms::address_of(filled(0x55), sc)).has_value(),
        "routing: registered multisig readable");

  // Records round-trip.
  const auto i = assets::read_asset(w.state(), a1);
  check(i && assets::decode_asset(span(assets::encode_asset(*i))) == i, "record round-trip");
  check(!assets::decode_asset(Bytes{1, 2, 3}).has_value(), "record: junk refused");
  // Junk requests are clean rejects.
  check(!w.submit(Bytes{assets::kOpCreate}), "request: truncated create refused");
  check(!w.submit(Bytes{assets::kOpMint, 0, 0, 0, 1}), "request: truncated mint refused");
}

// ---- An op's signed part, read back (what a multisig's members approve) ----

void test_decode_op() {
  const auto alice = NodeIdentity::generate();
  const Owner o = owner_of(alice);
  const AssetId a4 = filled(0x44);
  assets::Metadata m;
  m.ticker = "USDX";
  m.name = "Dollar";
  const auto meta = assets::decode_op_signed(span(assets::update_meta_signed(a4, 9, m)));
  check(meta && meta->op == assets::kOpUpdateMeta && meta->asset_id == a4 && meta->nonce == 9 &&
            meta->meta == m,
        "decode op: update meta");
  const auto mint = assets::decode_op_signed(span(assets::mint_signed(a4, 1, {out(o, a4, 7)})));
  check(mint && mint->outputs.size() == 1 && mint->outputs[0].amount == 7 &&
            mint->outputs[0].asset_id == a4 && mint->outputs[0].owner.id == o.id,
        "decode op: mint");
  const assets::Authority k{assets::kAuthorityKey, alice.public_key()};
  const auto set = assets::decode_op_signed(span(assets::set_authority_signed(a4, 2, assets::kWhichFreeze, k)));
  check(set && set->which == assets::kWhichFreeze && set->next == k, "decode op: set authority");
  const auto none =
      assets::decode_op_signed(span(assets::set_authority_signed(a4, 2, assets::kWhichMint, std::nullopt)));
  check(none && !none->next, "decode op: renounce");
  const auto fr = assets::decode_op_signed(span(assets::freeze_signed(assets::kOpThaw, a4, 3, o)));
  check(fr && fr->op == assets::kOpThaw && fr->owner.id == o.id, "decode op: thaw");
  check(assets::decode_op_signed(span(assets::pause_signed(assets::kOpUnpause, a4, 5))).has_value(),
        "decode op: unpause");
  auto extra = assets::pause_signed(assets::kOpPause, a4, 5);
  extra.push_back(0);
  check(!assets::decode_op_signed(span(extra)), "decode op: trailing byte refused");
  check(!assets::decode_op_signed(span(assets::set_authority_signed(a4, 2, 9, k))),
        "decode op: unknown authority refused");
  check(!assets::decode_op_signed(span(Bytes{assets::kOpCreate, 0, 0, 0, 1})), "decode op: create refused");
  check(!assets::decode_op_signed(span(Bytes{})), "decode op: empty refused");
}

}  // namespace

// ---- List ----

void test_list() {
  World w;
  std::vector<AssetId> ids;
  for (Byte k = 1; k <= 3; ++k) {
    check(w.submit(w.create(w.params(k))), "list: create");
    ids.push_back(w.id(k));
  }
  std::sort(ids.begin(), ids.end());
  const auto ids_of = [](const assets::AssetPage& p) {
    std::vector<AssetId> v;
    for (const auto& a : p.assets) {
      v.push_back(a.asset_id);
    }
    return v;
  };
  const auto all = assets::list_assets(w.state(), std::nullopt, 100);
  check(ids_of(all) == std::vector<AssetId>{assets::kByteAsset, assets::kTierAsset, ids[0], ids[1],
                                            ids[2]} &&
            !all.more,
        "list: built-ins first, then by id");
  check(all.assets.size() == 5 && all.assets[1].meta.ticker == "TIER" &&
            all.assets[2] == *assets::read_asset(w.state(), ids[0]),
        "list: the records as read_asset gives them");
  const auto p1 = assets::list_assets(w.state(), std::nullopt, 2);
  check(ids_of(p1) == std::vector<AssetId>{assets::kByteAsset, assets::kTierAsset} && p1.more,
        "list: a page of the built-ins, more");
  const auto p2 = assets::list_assets(w.state(), assets::kTierAsset, 2);
  check(ids_of(p2) == std::vector<AssetId>{ids[0], ids[1]} && p2.more,
        "list: after TIER, the stored ones");
  const auto p3 = assets::list_assets(w.state(), ids[1], 2);
  check(ids_of(p3) == std::vector<AssetId>{ids[2]} && !p3.more, "list: the last page");
  const auto p4 = assets::list_assets(w.state(), ids[2], 2);
  check(p4.assets.empty() && !p4.more, "list: after the last, nothing");
  const auto p5 = assets::list_assets(w.state(), assets::kByteAsset, 1);
  check(ids_of(p5) == std::vector<AssetId>{assets::kTierAsset} && p5.more,
        "list: after BYTE, TIER");
  const auto p6 = assets::list_assets(w.state(), std::nullopt, 0);
  check(p6.assets.empty() && !p6.more, "list: limit 0");
}

int main() {
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  const std::vector<std::pair<const char*, void (*)()>> tests{
      {"builtin", test_builtin},
      {"create", test_create},
      {"update and authorities", test_update_and_authorities},
      {"multisig authority", test_multisig_authority},
      {"mint", test_mint},
      {"freeze, pause, seize, burn", test_freeze_pause_seize},
      {"queries", test_queries},
      {"list", test_list},
      {"decode op", test_decode_op},
  };
  for (std::size_t k = 0; k < tests.size(); ++k) {
    const int before = g_failures;
    tests[k].second();
    std::printf("assets [%zu/%zu] %s: %s\n", k + 1, tests.size(), tests[k].first,
                g_failures == before ? "ok" : "FAILED");
  }
  if (g_failures == 0) {
    std::puts("assets: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
