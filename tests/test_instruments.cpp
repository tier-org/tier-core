// The instrument registry (libs/modules/instruments) folded by the system
// registry module (libs/modules/system), and its asset rules in the ledger's
// validate_transfer: TIER built in; create with its rules; metadata, mint and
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

#include "tier/codec/coin.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/instruments/instruments.hpp"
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

namespace ins = tier::modules::instruments;
namespace ms = tier::modules::multisig;
namespace sys = tier::modules::system;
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

ins::Signature sign(const NodeIdentity& id, const Digest256& d) {
  const auto s = id.signer().sign(ByteSpan(d.data(), d.size()));
  ins::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

ins::Authority key_of(const NodeIdentity& id) {
  return ins::Authority{ins::kAuthorityKey, id.public_key()};
}

Owner owner_of(const NodeIdentity& id) {
  const auto& pub = id.public_key();
  return Owner{tier::codec::kOwnerKindSingleKey, tier::crypto::sha256(ByteSpan(pub.data(), pub.size()))};
}

// An authority op signed by a key.
Bytes by_key(const Bytes& signed_bytes, const NodeIdentity& id) {
  ins::AuthProof p;
  p.sig = sign(id, ins::op_digest(span(signed_bytes)));
  return ins::with_proof(signed_bytes, key_of(id), p);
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
  sys::SystemModule module;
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
        authority([this]() -> const tier::state::StateView& { return inst.state(); },
                  [](const Digest256&) -> std::optional<Digest256> { return std::nullopt; }) {}
  World(const World&) = delete;
  World& operator=(const World&) = delete;
  World(World&&) = delete;
  World& operator=(World&&) = delete;
  ~World() = default;

  const tier::state::StateView& state() const { return inst.state(); }
  bool submit(const Bytes& req) { return inst.submit(span(req)).ok; }

  ins::CreateParams params(Byte seed) const {
    ins::CreateParams p;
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
  Bytes create(const ins::CreateParams& p) const {
    return ins::encode_create(p, sign(creator, ins::create_digest(span(ins::create_signed(p)))));
  }
  std::uint64_t nonce(std::uint32_t id) const {
    const auto i = ins::read_instrument(state(), id);
    return i ? i->nonce : 0;
  }
  // Mint `outs` of asset `id` signed by `who`; the marker of the mint.
  std::optional<Digest256> mint(std::uint32_t id, const std::vector<Output>& outs,
                                const NodeIdentity& who) {
    const std::uint64_t n = nonce(id);
    if (!submit(by_key(ins::mint_signed(id, n, outs), who))) {
      return std::nullopt;
    }
    return ins::mint_marker(id, n);
  }
  tier::ledger::ValidateResult validate(const tier::ledger::Transfer& t) const {
    return tier::ledger::validate_transfer(t, committees, genesis, 0, net(), &authority);
  }
};

Output out(const Owner& o, std::uint32_t asset, std::uint64_t amount) {
  return Output{o, asset, amount};
}

// The transfer delivering a recorded mint.
tier::ledger::Transfer mint_transfer(const Digest256& marker, const std::vector<Output>& outs) {
  tier::ledger::Transfer t;
  InputRef in;
  in.source = InputSource::marker;
  in.module_id = ins::instruments_id();
  in.marker = marker;
  in.coin_id = tier::codec::compute_marker_coin_id(in.module_id, marker);
  t.body.network_id = net();
  t.body.committee_hash = filled(0xC0);
  t.body.inputs = {in};
  t.body.outputs = outs;
  t.witnesses = {tier::codec::Signature{}};
  t.module_auths = {tier::ledger::ModuleAuth{ins::instruments_id(), ins::encode_mint_auth()}};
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
    t.witnesses[0] = sign(from, tier::codec::transfer_tx_hash(t.body));
  }
  return t;
}

// ---- TIER ----

void test_tier() {
  World w;
  const auto t = ins::read_instrument(w.state(), ins::kTierAsset);
  check(t.has_value() && t->decimals == 9 && t->minted == 1000000000000000000ULL &&
            t->max_supply == 1000000000000000000ULL && t->meta.ticker == "TIER" &&
            !t->mint_authority && !t->freeze_authority && !t->update_authority && t->caps == 0,
        "tier: built in, decimals 9, 1e18 issued, no authority");
  check(ins::instrument_address(*t)[3] == 0 && ins::instrument_address(*t)[0] == 0,
        "tier: address starts with asset id 0");
  // No authority op can touch it.
  check(!w.submit(by_key(ins::mint_signed(0, 0, {out(owner_of(w.alice), 0, 1)}), w.minter)),
        "tier: mint refused");
  check(!w.submit(by_key(ins::update_meta_signed(0, 0, ins::Metadata{"X", "", "", {}}), w.updater)),
        "tier: update refused");
  check(!ins::read_instrument(w.state(), 1).has_value(), "no asset 1 yet");
}

// ---- Create ----

void test_create() {
  World w;
  const auto p = w.params(1);
  check(w.submit(w.create(p)), "create: accepted");
  const auto i = ins::read_instrument(w.state(), 1);
  check(i.has_value() && i->asset_id == 1 && i->decimals == 6 && i->minted == 0 &&
            i->meta == p.meta && i->mint_authority == p.mint_authority && i->nonce == 0,
        "create: asset 1 with its params");
  const Digest256 addr = ins::instrument_address(*i);
  check(addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 1,
        "create: address carries the asset id");
  check(addr != ins::instrument_address(2, p.creator, p.seed), "create: address binds the id");

  check(!w.submit(w.create(p)), "create: same creator and seed refused");
  check(w.submit(w.create(w.params(2))), "create: another seed -> asset 2");
  check(ins::read_instrument(w.state(), 2).has_value(), "create: asset 2 exists");

  const auto look = ins::decode_lookup_answer(
      span(answer(w.state(), ins::query_lookup(p.creator, p.seed))));
  check(look && *look && **look == 1, "lookup: creator+seed -> 1");
  const auto none = ins::decode_lookup_answer(
      span(answer(w.state(), ins::query_lookup(p.creator, filled(9)))));
  check(none && !*none, "lookup: unknown -> none");

  // A signature of someone else.
  {
    auto q = w.params(3);
    const Bytes req = ins::encode_create(q, sign(w.alice, ins::create_digest(span(ins::create_signed(q)))));
    check(!w.submit(req), "create: bad creator signature refused");
  }
  // The rules.
  const auto refused = [&](const char* what, const std::function<void(ins::CreateParams&)>& f) {
    auto q = w.params(4);
    f(q);
    check(!ins::valid_params(q), what);
    check(!w.submit(w.create(q)), what);
  };
  refused("create: decimals 19 refused", [](ins::CreateParams& q) { q.decimals = 19; });
  refused("create: shielded refused", [](ins::CreateParams& q) { q.caps = ins::kCapShielded; });
  refused("create: unknown cap refused", [](ins::CreateParams& q) { q.caps = 0x10; });
  refused("create: seizable without freezable refused", [&](ins::CreateParams& q) {
    q.caps = ins::kCapSeizable;
    q.freeze_authority = key_of(w.freezer);
  });
  refused("create: freezable without freeze authority refused",
          [](ins::CreateParams& q) { q.caps = ins::kCapFreezable; });
  refused("create: freeze authority without caps refused",
          [&](ins::CreateParams& q) { q.freeze_authority = key_of(w.freezer); });
  refused("create: no mint authority refused",
          [](ins::CreateParams& q) { q.mint_authority.reset(); });
  refused("create: zero max supply refused", [](ins::CreateParams& q) { q.max_supply = 0; });
  refused("create: empty ticker refused", [](ins::CreateParams& q) { q.meta.ticker.clear(); });
  refused("create: ticker with a space refused", [](ins::CreateParams& q) { q.meta.ticker = "A B"; });
  refused("create: ticker over 16 refused",
          [](ins::CreateParams& q) { q.meta.ticker = std::string(17, 'A'); });
  refused("create: name with a control byte refused",
          [](ins::CreateParams& q) { q.meta.name = std::string("a\nb"); });
  refused("create: name with bad UTF-8 refused",
          [](ins::CreateParams& q) { q.meta.name = std::string("\xC3"); });
  check(w.submit(w.create([&] {
          auto q = w.params(5);
          q.meta.name = "Euro \xE2\x82\xAC";  // UTF-8
          return q;
        }())),
        "create: UTF-8 name accepted");
  // A multisig authority must exist.
  {
    auto q = w.params(6);
    q.mint_authority = ins::Authority{ins::kAuthorityMultisig, filled(0x01)};
    check(!w.submit(w.create(q)), "create: unknown multisig authority refused");
  }
}

// ---- Metadata and authorities ----

void test_update_and_authorities() {
  World w;
  check(w.submit(w.create(w.params(1))), "setup: asset 1");
  const ins::Metadata meta{"USDY", "Dollar Y", "", filled(0xAB)};

  check(!w.submit(by_key(ins::update_meta_signed(1, 0, meta), w.minter)),
        "update: wrong authority refused");
  check(!w.submit(by_key(ins::update_meta_signed(1, 5, meta), w.updater)),
        "update: wrong nonce refused");
  const Bytes ok = by_key(ins::update_meta_signed(1, 0, meta), w.updater);
  check(w.submit(ok), "update: accepted");
  check(!w.submit(ok), "update: replay refused (nonce moved)");
  auto i = ins::read_instrument(w.state(), 1);
  check(i && i->meta == meta && i->nonce == 1, "update: metadata changed, nonce 1");

  // Hand the mint authority to alice: the minter can no longer mint.
  check(w.submit(by_key(ins::set_authority_signed(1, w.nonce(1), ins::kWhichMint, key_of(w.alice)),
                        w.minter)),
        "set authority: mint -> alice");
  check(!w.mint(1, {out(owner_of(w.bob), 1, 5)}, w.minter), "set authority: old minter refused");
  check(w.mint(1, {out(owner_of(w.bob), 1, 5)}, w.alice).has_value(), "set authority: alice mints");
  // Renounce: nobody mints again, and none stays none.
  check(w.submit(by_key(ins::set_authority_signed(1, w.nonce(1), ins::kWhichMint, std::nullopt),
                        w.alice)),
        "set authority: mint renounced");
  check(!w.mint(1, {out(owner_of(w.bob), 1, 5)}, w.alice), "renounced: no mint");
  check(!w.submit(by_key(ins::set_authority_signed(1, w.nonce(1), ins::kWhichMint, key_of(w.alice)),
                         w.alice)),
        "renounced: cannot be set back");
  check(!w.submit(by_key(ins::set_authority_signed(1, w.nonce(1), 9, key_of(w.alice)), w.updater)),
        "set authority: unknown field refused");
}

void test_multisig_authority() {
  World w;
  auto p = w.params(1);
  p.mint_authority = ins::Authority{ins::kAuthorityMultisig, w.msig};
  check(w.submit(w.create(p)), "multisig: asset with a multisig minter");
  const std::vector<Output> outs{out(owner_of(w.alice), 1, 100)};
  const Bytes signed_bytes = ins::mint_signed(1, 0, outs);
  const Digest256 subject = ms::approve_digest(w.msig, 0, ins::op_digest(span(signed_bytes)));
  ins::AuthProof one;
  one.epoch = 0;
  one.approvals = {ms::Approval{0, sign(w.members[0], subject)}};
  check(!w.submit(ins::with_proof(signed_bytes, *p.mint_authority, one)),
        "multisig: one of 2 approvals refused");
  ins::AuthProof wrong_epoch = one;
  wrong_epoch.epoch = 1;
  wrong_epoch.approvals.push_back(ms::Approval{2, sign(w.members[2], subject)});
  check(!w.submit(ins::with_proof(signed_bytes, *p.mint_authority, wrong_epoch)),
        "multisig: another epoch refused");
  ins::AuthProof two = one;
  two.approvals.push_back(ms::Approval{2, sign(w.members[2], subject)});
  check(w.submit(ins::with_proof(signed_bytes, *p.mint_authority, two)),
        "multisig: 2 of 3 approvals mint");
  const auto i = ins::read_instrument(w.state(), 1);
  check(i && i->minted == 100, "multisig: minted 100");
}

// ---- Mint and its delivery ----

void test_mint() {
  World w;
  auto p = w.params(1);
  p.max_supply = 1000;
  check(w.submit(w.create(p)), "setup: capped asset");
  const std::vector<Output> outs{out(owner_of(w.alice), 1, 600), out(owner_of(w.bob), 1, 300)};
  const auto marker = w.mint(1, outs, w.minter);
  check(marker.has_value(), "mint: accepted");
  check(ins::read_instrument(w.state(), 1)->minted == 900, "mint: minted 900");
  check(!w.mint(1, {out(owner_of(w.bob), 1, 101)}, w.minter), "mint: over the cap refused");
  check(!w.mint(1, {out(Owner{7, filled(1)}, 1, 1)}, w.minter), "mint: unknown owner kind refused");

  const auto rec = ins::read_mint(w.state(), *marker);
  check(rec && rec->asset_id == 1 && rec->outputs.size() == 2 && rec->outputs[0].amount == 600,
        "mint: record kept");
  const auto v = ins::issued(w.state(), ins::instruments_id(), *marker);
  check(v && v->asset_id == 1 && v->amount == 900, "mint: marker issues 900");
  check(!ins::issued(w.state(), w.msig, *marker), "mint: another module's marker issues nothing");
  const auto ans = ins::decode_mint_answer(span(answer(w.state(), ins::query_mint(*marker))));
  check(ans && *ans && (*ans)->outputs.size() == 2, "query mint: record");

  // Delivery through validate_transfer.
  const auto t = mint_transfer(*marker, outs);
  const auto r = w.validate(t);
  check(r.ok, "deliver: the mint transfer validates");
  if (!r.ok) {
    std::fprintf(stderr, "  reason: %s\n", r.reason);
  }
  check(!tier::ledger::validate_transfer(t, w.committees, w.genesis, 0, net(), nullptr).ok,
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
  check(!w.validate(mint_transfer(ins::mint_marker(1, 77), outs)).ok,
        "deliver: an unrecorded marker refused");
}

// ---- Freeze, pause, seize, burn ----

void test_freeze_pause_seize() {
  World w;
  auto p = w.params(1);
  p.caps = ins::kCapFreezable | ins::kCapSeizable | ins::kCapPausable;
  p.freeze_authority = key_of(w.freezer);
  check(w.submit(w.create(p)), "setup: freezable asset");
  check(w.submit(w.create(w.params(2))), "setup: plain asset 2");
  w.genesis.set(0, out(owner_of(w.alice), 1, 50));
  const std::vector<Output> to_bob{out(owner_of(w.bob), 1, 50)};

  check(w.validate(genesis_spend(w.alice, 0, to_bob)).ok, "free: alice spends");

  // Freeze alice.
  check(!w.submit(by_key(ins::freeze_signed(ins::kOpFreeze, 1, w.nonce(1), owner_of(w.alice)),
                         w.minter)),
        "freeze: wrong authority refused");
  check(w.submit(by_key(ins::freeze_signed(ins::kOpFreeze, 1, w.nonce(1), owner_of(w.alice)),
                        w.freezer)),
        "freeze: alice frozen");
  check(!w.submit(by_key(ins::freeze_signed(ins::kOpFreeze, 1, w.nonce(1), owner_of(w.alice)),
                         w.freezer)),
        "freeze: twice refused");
  check(!w.submit(by_key(ins::freeze_signed(ins::kOpFreeze, 2, w.nonce(2), owner_of(w.alice)),
                         w.freezer)),
        "freeze: a non-freezable asset refused");
  check(ins::is_frozen(w.state(), 1, owner_of(w.alice)), "freeze: recorded");
  const auto fq = ins::decode_frozen_answer(
      span(answer(w.state(), ins::query_frozen(1, owner_of(w.alice)))));
  check(fq && *fq, "query frozen: true");

  const auto frozen = w.validate(genesis_spend(w.alice, 0, to_bob));
  check(!frozen.ok && std::string(frozen.reason) == "owner frozen", "frozen: alice cannot spend");
  // Nobody can pay a frozen owner, and a mint to her is refused.
  w.genesis.set(1, out(owner_of(w.bob), 1, 10));
  const auto pay = w.validate(genesis_spend(w.bob, 1, {out(owner_of(w.alice), 1, 10)}));
  check(!pay.ok && std::string(pay.reason) == "recipient frozen", "frozen: cannot receive");
  check(!w.mint(1, {out(owner_of(w.alice), 1, 1)}, w.minter), "frozen: no mint to her");

  // Seize: the freeze authority moves alice's coin without her key.
  {
    auto t = genesis_spend(w.alice, 0, {out(owner_of(w.bob), 1, 50)}, true);
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    ins::AuthProof proof;
    proof.sig = sign(w.freezer, ins::seize_digest(1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{ins::instruments_id(), ins::encode_seize_auth(1, key_of(w.freezer), proof)}};
    const auto r = w.validate(t);
    check(r.ok, "seize: the freeze authority seizes a frozen coin");
    if (!r.ok) {
      std::fprintf(stderr, "  reason: %s\n", r.reason);
    }
    ins::AuthProof forged;
    forged.sig = sign(w.alice, ins::seize_digest(1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{ins::instruments_id(), ins::encode_seize_auth(1, key_of(w.freezer), forged)}};
    check(!w.validate(t).ok, "seize: another signer refused");
  }
  // A seizure of an owner that is not frozen.
  {
    auto t = genesis_spend(w.bob, 1, {out(owner_of(w.alice), 1, 10)}, true);
    t.body.outputs = {out(owner_of(w.freezer), 1, 10)};
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    ins::AuthProof proof;
    proof.sig = sign(w.freezer, ins::seize_digest(1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{ins::instruments_id(), ins::encode_seize_auth(1, key_of(w.freezer), proof)}};
    const auto r = w.validate(t);
    check(!r.ok && std::string(r.reason) == "seizure not allowed", "seize: not frozen refused");
  }
  // A seizure may not carry a recorded mint along (its value would follow).
  {
    const auto marker = w.mint(1, {out(owner_of(w.bob), 1, 7)}, w.minter);
    check(marker.has_value(), "seize+mint: a mint recorded");
    auto t = genesis_spend(w.alice, 0, {out(owner_of(w.freezer), 1, 57)}, true);
    InputRef m;
    m.source = InputSource::marker;
    m.module_id = ins::instruments_id();
    m.marker = marker.value_or(Digest256{});
    m.coin_id = tier::codec::compute_marker_coin_id(m.module_id, m.marker);
    t.body.inputs.push_back(m);
    t.witnesses.push_back(tier::codec::Signature{});
    const Digest256 tx = tier::codec::transfer_tx_hash(t.body);
    ins::AuthProof proof;
    proof.sig = sign(w.freezer, ins::seize_digest(1, tx));
    t.module_auths = {
        tier::ledger::ModuleAuth{ins::instruments_id(), ins::encode_seize_auth(1, key_of(w.freezer), proof)}};
    check(!w.validate(t).ok, "seize+mint: a seizure spending a mint marker refused");
  }
  // A seizure without the registry's authorization.
  check(!w.validate(genesis_spend(w.alice, 0, to_bob, true)).ok, "seize: no auth refused");

  // Thaw.
  check(w.submit(by_key(ins::freeze_signed(ins::kOpThaw, 1, w.nonce(1), owner_of(w.alice)),
                        w.freezer)),
        "thaw: accepted");
  check(w.validate(genesis_spend(w.alice, 0, to_bob)).ok, "thaw: alice spends again");

  // Pause.
  check(w.submit(by_key(ins::pause_signed(ins::kOpPause, 1, w.nonce(1)), w.freezer)), "pause: on");
  check(!w.submit(by_key(ins::pause_signed(ins::kOpPause, 1, w.nonce(1)), w.freezer)),
        "pause: twice refused");
  const auto paused = w.validate(genesis_spend(w.alice, 0, to_bob));
  check(!paused.ok && std::string(paused.reason) == "asset paused", "paused: no transfer");
  check(w.mint(1, {out(owner_of(w.bob), 1, 1)}, w.minter).has_value(), "paused: mint still records");
  check(w.submit(by_key(ins::pause_signed(ins::kOpUnpause, 1, w.nonce(1)), w.freezer)), "pause: off");
  check(w.validate(genesis_spend(w.alice, 0, to_bob)).ok, "unpaused: transfer again");
  check(!w.submit(by_key(ins::pause_signed(ins::kOpPause, 2, w.nonce(2)), w.freezer)),
        "pause: a non-pausable asset refused");

  // Burn: coins at the burn address can never move.
  w.genesis.set(2, out(ins::burn_owner(), 1, 5));
  {
    auto t = genesis_spend(w.alice, 2, {out(owner_of(w.alice), 1, 5)}, true);
    t.module_auths = {tier::ledger::ModuleAuth{ins::burn_address(), Bytes{1}}};
    check(!w.validate(t).ok, "burn: a burned coin cannot be spent");
  }
  check(w.validate(genesis_spend(w.alice, 0, {out(ins::burn_owner(), 1, 50)})).ok,
        "burn: anyone can burn");
}

// ---- Queries and routing ----

void test_queries() {
  World w;
  for (Byte s = 1; s <= 3; ++s) {
    check(w.submit(w.create(w.params(s))), "setup: assets 1..3");
  }
  const auto one = ins::decode_instrument_answer(span(answer(w.state(), ins::query_instrument(2))));
  check(one && *one && (*one)->asset_id == 2, "query: asset 2");
  const auto miss = ins::decode_instrument_answer(span(answer(w.state(), ins::query_instrument(9))));
  check(miss && !*miss, "query: unknown asset");
  const auto tier = ins::decode_instrument_answer(span(answer(w.state(), ins::query_instrument(0))));
  check(tier && *tier && (*tier)->meta.ticker == "TIER", "query: TIER");

  check(!sys::answer_query(w.state(), Bytes{ins::kQueryInstrument, 1}).has_value(),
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
  const auto i = ins::read_instrument(w.state(), 1);
  check(i && ins::decode_instrument(span(ins::encode_instrument(*i))) == i, "record round-trip");
  check(!ins::decode_instrument(Bytes{1, 2, 3}).has_value(), "record: junk refused");
  // Junk requests are clean rejects.
  check(!w.submit(Bytes{ins::kOpCreate}), "request: truncated create refused");
  check(!w.submit(Bytes{ins::kOpMint, 0, 0, 0, 1}), "request: truncated mint refused");
}

// ---- An op's signed part, read back (what a multisig's members approve) ----

void test_decode_op() {
  const auto alice = NodeIdentity::generate();
  const Owner o = owner_of(alice);
  ins::Metadata m;
  m.ticker = "USDX";
  m.name = "Dollar";
  const auto meta = ins::decode_op_signed(span(ins::update_meta_signed(4, 9, m)));
  check(meta && meta->op == ins::kOpUpdateMeta && meta->asset_id == 4 && meta->nonce == 9 &&
            meta->meta == m,
        "decode op: update meta");
  const auto mint = ins::decode_op_signed(span(ins::mint_signed(4, 1, {out(o, 4, 7)})));
  check(mint && mint->outputs.size() == 1 && mint->outputs[0].amount == 7 &&
            mint->outputs[0].asset_id == 4 && mint->outputs[0].owner.id == o.id,
        "decode op: mint");
  const ins::Authority k{ins::kAuthorityKey, alice.public_key()};
  const auto set = ins::decode_op_signed(span(ins::set_authority_signed(4, 2, ins::kWhichFreeze, k)));
  check(set && set->which == ins::kWhichFreeze && set->next == k, "decode op: set authority");
  const auto none =
      ins::decode_op_signed(span(ins::set_authority_signed(4, 2, ins::kWhichMint, std::nullopt)));
  check(none && !none->next, "decode op: renounce");
  const auto fr = ins::decode_op_signed(span(ins::freeze_signed(ins::kOpThaw, 4, 3, o)));
  check(fr && fr->op == ins::kOpThaw && fr->owner.id == o.id, "decode op: thaw");
  check(ins::decode_op_signed(span(ins::pause_signed(ins::kOpUnpause, 4, 5))).has_value(),
        "decode op: unpause");
  auto extra = ins::pause_signed(ins::kOpPause, 4, 5);
  extra.push_back(0);
  check(!ins::decode_op_signed(span(extra)), "decode op: trailing byte refused");
  check(!ins::decode_op_signed(span(ins::set_authority_signed(4, 2, 9, k))),
        "decode op: unknown authority refused");
  check(!ins::decode_op_signed(span(Bytes{ins::kOpCreate, 0, 0, 0, 1})), "decode op: create refused");
  check(!ins::decode_op_signed(span(Bytes{})), "decode op: empty refused");
}

}  // namespace

int main() {
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  const std::vector<std::pair<const char*, void (*)()>> tests{
      {"tier", test_tier},
      {"create", test_create},
      {"update and authorities", test_update_and_authorities},
      {"multisig authority", test_multisig_authority},
      {"mint", test_mint},
      {"freeze, pause, seize, burn", test_freeze_pause_seize},
      {"queries", test_queries},
      {"decode op", test_decode_op},
  };
  for (std::size_t k = 0; k < tests.size(); ++k) {
    const int before = g_failures;
    tests[k].second();
    std::printf("instruments [%zu/%zu] %s: %s\n", k + 1, tests.size(), tests[k].first,
                g_failures == before ? "ok" : "FAILED");
  }
  if (g_failures == 0) {
    std::puts("instruments: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
