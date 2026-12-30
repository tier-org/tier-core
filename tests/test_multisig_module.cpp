// The multisig (libs/modules/multisig): the registry as a pure transition over
// the libs/state fold (register, rotate, claim / release / assign the
// executor, queries), intents and their Merkle parts, the spend authorization
// checked through the real ledger validation (anchor, later parts with the
// lock-table anchor check, consolidation, markers as one-time coins, the
// executor and approval rules), and the members' coordination parcels. See
// docs-internal/multisig-v2-design.md.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <utility>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/consensus/pbft_messages.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/net/framing.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/codec/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/spend.hpp"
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
using tier::codec::Output;
using tier::codec::Owner;
using tier::crypto::Digest256;
using tier::crypto::NodeIdentity;
namespace ms = tier::modules::multisig;

Digest256 filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

// The network the tests run on: module signatures are bound to it.
Digest256 net() { return filled(0x4E); }

// A member's signature as the module checks it: over network_bound(net(), d).
ms::Signature sign_on(const Digest256& network, const NodeIdentity& id, const Digest256& digest) {
  const auto d = tier::codec::network_bound(network, digest);
  const auto s = id.signer().sign(ByteSpan(d.data(), d.size()));
  ms::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

ms::Signature sign(const NodeIdentity& id, const Digest256& d) { return sign_on(net(), id, d); }

Owner key_owner(Byte b) {
  const Digest256 k = filled(b);
  return Owner{tier::codec::kOwnerKindSingleKey, tier::crypto::sha256(ByteSpan(k.data(), k.size()))};
}

struct Signers {
  std::vector<NodeIdentity> ids;
  ms::SignerConfig cfg;
  Signers(std::size_t n, std::uint16_t t) {
    for (std::size_t i = 0; i < n; ++i) {
      ids.push_back(NodeIdentity::generate());
      cfg.members.push_back(ids.back().public_key());
    }
    cfg.threshold = t;
  }
  [[nodiscard]] std::vector<ms::Approval> approve(const Digest256& d,
                                                  const std::vector<std::uint16_t>& who) const {
    std::vector<ms::Approval> out;
    for (const auto m : who) {
      out.push_back(ms::Approval{m, sign(ids[m], d)});
    }
    return out;
  }
};

// ---- Registry ----

void test_registry() {
  Signers g(3, 2);
  const Digest256 genesis_mda = filled(0x6D);
  ms::RegistryModule module{net()};
  const auto config = ms::encode_registry_config({ms::GenesisInstance{genesis_mda, g.cfg}});
  tier::state::Instance inst(module, ByteSpan(config.data(), config.size()));

  auto c = ms::read_config(inst.state(), genesis_mda);
  check(c && c->epoch == 0 && c->lease == 0 && !c->executor && c->signers.threshold == 2 &&
            c->signers.members == g.cfg.members,
        "genesis multisig is in the registry");

  // Register a new one: its address commits to the salt and initial signers.
  Signers n(4, 3);
  const Digest256 salt = filled(0x51);
  const Digest256 mda = ms::address_of(salt, n.cfg);
  const auto reg = ms::encode_register(salt, n.cfg);
  check(inst.submit(ByteSpan(reg.data(), reg.size())).ok, "register accepted");
  check(!inst.submit(ByteSpan(reg.data(), reg.size())).ok, "register twice refused");
  check(ms::address_of(salt, g.cfg) != mda, "another signer set gives another address");
  const ms::SignerConfig bad{5, n.cfg.members};
  const auto bad_reg = ms::encode_register(filled(0x52), bad);
  check(!inst.submit(ByteSpan(bad_reg.data(), bad_reg.size())).ok,
        "register with threshold above members refused");

  // Claim: a member, when nobody is the executor, at the current lease.
  const auto claim = [&](std::uint16_t m, std::uint64_t lease, const NodeIdentity& as) {
    const auto req =
        ms::encode_claim(mda, 0, lease, m, sign(as, ms::claim_digest(mda, 0, lease, m)));
    return inst.submit(ByteSpan(req.data(), req.size())).ok;
  };
  check(!claim(1, 0, n.ids[2]), "claim signed by another member refused");
  {
    // The same member's claim signed for another network: a replay from there.
    const auto other_net = ms::encode_claim(
        mda, 0, 0, 1, sign_on(filled(0x11), n.ids[1], ms::claim_digest(mda, 0, 0, 1)));
    check(!inst.submit(ByteSpan(other_net.data(), other_net.size())).ok,
          "claim signed for another network refused");
    const auto raw = ms::claim_digest(mda, 0, 0, 1);
    const auto rs = n.ids[1].signer().sign(ByteSpan(raw.data(), raw.size()));
    ms::Signature bare{};
    std::copy_n(rs.begin(), bare.size(), bare.begin());
    const auto unbound = ms::encode_claim(mda, 0, 0, 1, bare);
    check(!inst.submit(ByteSpan(unbound.data(), unbound.size())).ok,
          "claim signed over the bare (network-free) digest refused");
  }
  check(claim(1, 0, n.ids[1]), "member 1 claims the executor");
  c = ms::read_config(inst.state(), mda);
  check(c && c->executor == std::optional<std::uint16_t>(1) && c->lease == 1,
        "executor set, lease bumped");
  check(!claim(2, 1, n.ids[2]), "a second claim while one holds it refused");

  // Release by the executor only.
  const auto rel_bad =
      ms::encode_release(mda, 0, 1, sign(n.ids[2], ms::release_digest(mda, 0, 1)));
  check(!inst.submit(ByteSpan(rel_bad.data(), rel_bad.size())).ok,
        "release by a non-executor refused");
  const auto rel = ms::encode_release(mda, 0, 1, sign(n.ids[1], ms::release_digest(mda, 0, 1)));
  check(inst.submit(ByteSpan(rel.data(), rel.size())).ok, "executor releases");
  check(!inst.submit(ByteSpan(rel.data(), rel.size())).ok, "release replay refused (lease moved)");

  // Assign needs the threshold.
  const auto assign = [&](std::optional<std::uint16_t> e, std::uint64_t lease,
                          const std::vector<std::uint16_t>& who) {
    const auto d = ms::assign_digest(mda, 0, lease, e);
    const auto req = ms::encode_assign(mda, 0, lease, e, n.approve(d, who));
    return inst.submit(ByteSpan(req.data(), req.size())).ok;
  };
  check(!assign(3, 2, {0, 1}), "assign with 2 of 3 approvals refused");
  check(!assign(3, 2, {0, 0, 1}), "assign with a duplicated approval refused");
  check(assign(3, 2, {0, 1, 2}), "assign with 3 approvals");
  c = ms::read_config(inst.state(), mda);
  check(c && c->executor == std::optional<std::uint16_t>(3), "member 3 is the executor");

  // Rotate: new signers, the executor keeps its key's place, address unchanged.
  const Signers next(2, 2);
  ms::SignerConfig rot = next.cfg;
  rot.members.push_back(n.cfg.members[3]);  // the executor stays, now index 2
  const auto rd = ms::rotate_digest(mda, 0, rot);
  const auto rot_req = ms::encode_rotate(mda, 0, rot, n.approve(rd, {0, 1, 2}));
  check(inst.submit(ByteSpan(rot_req.data(), rot_req.size())).ok, "rotation with 3 approvals");
  c = ms::read_config(inst.state(), mda);
  check(c && c->epoch == 1 && c->signers.members == rot.members &&
            c->executor == std::optional<std::uint16_t>(2),
        "rotated: epoch 1, executor follows its key");
  check(!inst.submit(ByteSpan(rot_req.data(), rot_req.size())).ok, "rotation replay refused");
  const std::uint64_t lease_now = c ? c->lease : 0;
  const auto old_claim = ms::encode_claim(
      mda, 0, lease_now, 0, sign(n.ids[0], ms::claim_digest(mda, 0, lease_now, 0)));
  check(!inst.submit(ByteSpan(old_claim.data(), old_claim.size())).ok,
        "an old-epoch request refused");

  // Queries.
  const auto ans = ms::answer_query(inst.state(), ms::query_config(mda));
  const auto view =
      ans ? ms::decode_config_view(ByteSpan(ans->data(), ans->size())) : std::nullopt;
  check(view && *view && (*view)->epoch == 1 && (*view)->mda == mda, "query_config answers");
  const auto none = ms::answer_query(inst.state(), ms::query_config(filled(0x01)));
  const auto none_view =
      none ? ms::decode_config_view(ByteSpan(none->data(), none->size())) : std::nullopt;
  check(none_view && !*none_view, "query for an unknown multisig: not found");
  check(!ms::answer_query(inst.state(), std::vector<Byte>{9}).has_value(), "bad query refused");

  const std::vector<Byte> junk{0x02, 0x01};
  check(!inst.submit(ByteSpan(junk.data(), junk.size())).ok, "malformed request refused");
}

// ---- Intents ----

void test_intents() {
  std::vector<Output> outs;
  for (Byte i = 1; i <= 40; ++i) {
    outs.push_back(Output{key_owner(i), tier::codec::kByteAsset, i});
  }
  const auto parts = ms::split_parts(outs, 15);
  check(parts.size() == 3 && parts[0].size() == 15 && parts[2].size() == 10,
        "40 payments in 3 parts");
  check(ms::split_parts({}, 15).size() == 1, "no payments: one empty part (a cancel)");
  std::vector<Digest256> leaves;
  for (std::uint32_t i = 0; i < parts.size(); ++i) {
    leaves.push_back(ms::part_leaf(i, 3, parts[i]));
  }
  const auto root = ms::merkle_root(leaves);
  bool all = true;
  for (std::size_t i = 0; i < leaves.size(); ++i) {
    all = all && ms::merkle_verify(leaves[i], i, leaves.size(), ms::merkle_path(leaves, i), root);
  }
  check(all, "every part verifies at the root");
  check(!ms::merkle_verify(leaves[0], 1, leaves.size(), ms::merkle_path(leaves, 0), root),
        "a part at the wrong index does not verify");
  std::vector<Digest256> many;
  for (Byte i = 0; i < 77; ++i) {
    many.push_back(filled(i));
  }
  const auto mroot = ms::merkle_root(many);
  bool ok = true;
  for (std::size_t i = 0; i < many.size(); ++i) {
    ok = ok && ms::merkle_verify(many[i], i, many.size(), ms::merkle_path(many, i), mroot);
  }
  check(ok, "77-leaf tree: every leaf verifies");
  const auto a = ms::make_intent(filled(1), 7, parts);
  const auto b = ms::make_intent(filled(1), 8, parts);
  check(a.root == root && a.parts == 3 && ms::intent_id(a) != ms::intent_id(b),
        "the intent binds the slot");
  check(ms::slot_marker(7) != ms::slot_marker(8) &&
            ms::part_marker(ms::intent_id(a), 1) != ms::part_marker(ms::intent_id(b), 1),
        "markers are per slot and per intent");
}

// ---- Spend authorization through the ledger ----

struct Committee {
  std::vector<NodeIdentity> ids;
  tier::codec::CommitteeVersion version;
  Committee() {
    std::vector<NodeIdentity> raw;
    for (int i = 0; i < 4; ++i) {
      raw.push_back(NodeIdentity::generate());
    }
    std::sort(raw.begin(), raw.end(), [](const NodeIdentity& x, const NodeIdentity& y) {
      return x.public_key() < y.public_key();
    });
    version.network_id = filled(0x4E);
    for (const auto& id : raw) {
      version.members.push_back(tier::codec::CommitteeMember{id.public_key(), 1});
      ids.push_back(id);
    }
  }
};

struct Authority final : tier::ledger::ModuleAuthority {
  const tier::state::StateView* state = nullptr;
  ms::LockLookup locks;
  [[nodiscard]] bool authorizes(const Digest256& module_id, const tier::codec::TransferBody& body,
                                const Digest256& tx_hash, ByteSpan auth) const override {
    return ms::verify_spend(net(), *state, locks, module_id, body, tx_hash, auth);
  }
};

struct SpendWorld {
  Committee committee;
  Signers s{3, 2};
  Digest256 mda = filled(0x6D);
  ms::RegistryModule module{net()};
  std::optional<tier::state::Instance> inst;
  std::vector<Output> genesis;
  std::optional<tier::ledger::VectorCommitteeSet> committees;
  std::optional<tier::ledger::VectorGenesisCoins> coins;
  std::map<Digest256, Digest256> lock_table;  // coin -> tx it is bound to
  Authority authority;

  SpendWorld() {
    const auto config = ms::encode_registry_config({ms::GenesisInstance{mda, s.cfg}});
    inst.emplace(module, ByteSpan(config.data(), config.size()));
    const Owner self{tier::codec::kOwnerKindModule, mda};
    genesis = {Output{self, tier::codec::kByteAsset, 1000}, Output{self, tier::codec::kByteAsset, 500}, Output{self, tier::codec::kByteAsset, 30},
               Output{self, tier::codec::kByteAsset, 20}};
    committees.emplace(std::vector<tier::codec::CommitteeVersion>{committee.version});
    coins.emplace(genesis);
    authority.state = &inst->state();
    authority.locks = [this](const Digest256& c) -> std::optional<Digest256> {
      const auto it = lock_table.find(c);
      return it == lock_table.end() ? std::nullopt : std::optional<Digest256>(it->second);
    };
    // Member 0 claims the executor.
    const auto req =
        ms::encode_claim(mda, 0, 0, 0, sign(s.ids[0], ms::claim_digest(mda, 0, 0, 0)));
    (void)inst->submit(ByteSpan(req.data(), req.size()));
  }
  SpendWorld(const SpendWorld&) = delete;
  SpendWorld& operator=(const SpendWorld&) = delete;
  SpendWorld(SpendWorld&&) = delete;
  SpendWorld& operator=(SpendWorld&&) = delete;
  ~SpendWorld() = default;

  [[nodiscard]] tier::codec::InputRef genesis_input(std::uint16_t i) const {
    tier::codec::InputRef in;
    in.source = tier::codec::InputSource::genesis;
    in.genesis_index = i;
    in.coin_id = tier::codec::compute_coin_id(committee.version.network_id, i);
    return in;
  }
  [[nodiscard]] tier::codec::InputRef marker_input(const Digest256& marker) const {
    tier::codec::InputRef in;
    in.source = tier::codec::InputSource::marker;
    in.module_id = mda;
    in.marker = marker;
    in.coin_id = tier::codec::compute_marker_coin_id(mda, marker);
    return in;
  }

  [[nodiscard]] tier::ledger::Transfer transfer(std::vector<tier::codec::InputRef> inputs,
                                                std::vector<Output> outputs, const Digest256& memo,
                                                ms::SpendAuth a, const NodeIdentity& executor) const {
    tier::ledger::Transfer t;
    t.body.network_id = committee.version.network_id;
    t.body.committee_hash = tier::codec::committee_version_hash(committee.version);
    t.body.inputs = std::move(inputs);
    t.body.outputs = std::move(outputs);
    t.body.memo_hash = memo;
    t.witnesses.assign(t.body.inputs.size(), tier::codec::Signature{});
    a.executor_sig = sign(executor, ms::executor_digest(tier::codec::transfer_tx_hash(t.body)));
    t.module_auths.push_back(tier::ledger::ModuleAuth{mda, ms::encode_spend_auth(a)});
    return t;
  }

  [[nodiscard]] bool valid(const tier::ledger::Transfer& t) const {
    return tier::ledger::validate_transfer(t, *committees, *coins, tier::codec::kByteAsset,
                                           committee.version.network_id, &authority)
        .ok;
  }
};

void test_spend() {
  SpendWorld w;
  const Owner self{tier::codec::kOwnerKindModule, w.mda};
  // A payout of 20 payments of 10 in two parts (15 + 5).
  std::vector<Output> pays;
  for (Byte i = 1; i <= 20; ++i) {
    pays.push_back(Output{key_owner(i), tier::codec::kByteAsset, 10});
  }
  const auto parts = ms::split_parts(pays, 15);
  const auto intent = ms::make_intent(w.mda, 42, parts);
  const auto iid = ms::intent_id(intent);
  std::vector<Digest256> leaves;
  for (std::uint32_t i = 0; i < parts.size(); ++i) {
    leaves.push_back(ms::part_leaf(i, intent.parts, parts[i]));
  }
  const auto approvals = w.s.approve(ms::approve_digest(w.mda, 0, iid), {1, 2});

  ms::SpendAuth anchor_auth;
  anchor_auth.kind = ms::kAuthAnchor;
  anchor_auth.slot = 42;
  anchor_auth.root = intent.root;
  anchor_auth.parts = intent.parts;
  anchor_auth.paid = 15;
  anchor_auth.path = ms::merkle_path(leaves, 0);
  anchor_auth.approvals = approvals;
  std::vector<Output> anchor_outs = parts[0];
  anchor_outs.push_back(Output{self, tier::codec::kByteAsset, 1000 - 150});
  const auto slot_in = w.marker_input(ms::slot_marker(42));
  const auto anchor = w.transfer({slot_in, w.genesis_input(0)}, anchor_outs, ms::anchor_memo(iid),
                                 anchor_auth, w.s.ids[0]);
  check(w.valid(anchor), "anchor validates");

  check(!w.valid(w.transfer({slot_in, w.genesis_input(0)}, anchor_outs, ms::anchor_memo(iid),
                            anchor_auth, w.s.ids[1])),
        "anchor signed by a non-executor refused");
  {
    auto a = anchor_auth;
    a.approvals = w.s.approve(ms::approve_digest(w.mda, 0, iid), {1});
    check(!w.valid(w.transfer({slot_in, w.genesis_input(0)}, anchor_outs, ms::anchor_memo(iid), a,
                              w.s.ids[0])),
          "anchor below the threshold refused");
  }
  check(!w.valid(w.transfer({w.marker_input(ms::slot_marker(43)), w.genesis_input(0)},
                            anchor_outs, ms::anchor_memo(iid), anchor_auth, w.s.ids[0])),
        "anchor spending another slot's marker refused");
  check(!w.valid(w.transfer({w.genesis_input(0)}, anchor_outs, ms::anchor_memo(iid), anchor_auth,
                            w.s.ids[0])),
        "anchor without its marker refused");
  {
    auto stolen = anchor_outs;
    stolen.back().owner = key_owner(0x99);
    check(!w.valid(w.transfer({slot_in, w.genesis_input(0)}, stolen, ms::anchor_memo(iid),
                              anchor_auth, w.s.ids[0])),
          "change not back to the multisig refused");
    auto changed = anchor_outs;
    changed[0].amount = 11;
    changed.back().amount -= 1;
    check(!w.valid(w.transfer({slot_in, w.genesis_input(0)}, changed, ms::anchor_memo(iid),
                              anchor_auth, w.s.ids[0])),
          "a payment not in the approved part refused");
  }
  check(!w.valid(w.transfer({slot_in, w.genesis_input(0)}, anchor_outs, Digest256{}, anchor_auth,
                            w.s.ids[0])),
        "anchor without the intent's memo refused");
  {
    auto t = anchor;
    t.module_auths.clear();
    check(!w.valid(t), "marker spend without the module's authorization refused");
  }

  // The anchor commits: validators bind the slot marker to it.
  const auto anchor_tx = tier::ledger::transfer_hash(anchor);
  const auto slot_coin = tier::codec::compute_marker_coin_id(w.mda, ms::slot_marker(42));
  w.lock_table[slot_coin] = anchor_tx;
  const auto anchor_body = tier::codec::encode_transfer_body(anchor.body);

  ms::SpendAuth part_auth = anchor_auth;
  part_auth.kind = ms::kAuthPart;
  part_auth.part = 1;
  part_auth.paid = 5;
  part_auth.path = ms::merkle_path(leaves, 1);
  part_auth.anchor_body = anchor_body;
  std::vector<Output> part_outs = parts[1];
  part_outs.push_back(Output{self, tier::codec::kByteAsset, 500 - 50});
  const auto part = w.transfer({w.marker_input(ms::part_marker(iid, 1)), w.genesis_input(1)},
                               part_outs, Digest256{}, part_auth, w.s.ids[0]);
  check(w.valid(part), "part 1 validates against its committed anchor");
  w.lock_table[slot_coin] = filled(0x77);
  check(!w.valid(part), "part refused when the slot went to another transfer");
  w.lock_table.clear();
  check(!w.valid(part), "part refused before its anchor is known");
  w.lock_table[slot_coin] = anchor_tx;
  check(!w.valid(w.transfer({w.marker_input(ms::part_marker(iid, 0)), w.genesis_input(1)},
                            part_outs, Digest256{}, part_auth, w.s.ids[0])),
        "part spending the wrong part marker refused");

  // A rotation stops the rest: the epoch moved, the approvals are stale.
  {
    SpendWorld w2;
    const auto rd = ms::rotate_digest(w2.mda, 0, w2.s.cfg);
    const auto req = ms::encode_rotate(w2.mda, 0, w2.s.cfg, w2.s.approve(rd, {0, 1}));
    check(w2.inst->submit(ByteSpan(req.data(), req.size())).ok, "rotation (same signers)");
    auto a = anchor_auth;
    a.approvals = w2.s.approve(ms::approve_digest(w2.mda, 0, iid), {1, 2});
    a.epoch = 0;
    check(!w2.valid(w2.transfer({w2.marker_input(ms::slot_marker(42)), w2.genesis_input(0)},
                                anchor_outs, ms::anchor_memo(iid), a, w2.s.ids[0])),
          "approvals of an old epoch refused after a rotation");
  }

  // Consolidation: executor only, everything back to the multisig, no markers.
  ms::SpendAuth cons;
  cons.kind = ms::kAuthConsolidate;
  check(w.valid(w.transfer({w.genesis_input(2), w.genesis_input(3)}, {Output{self, tier::codec::kByteAsset, 50}},
                           Digest256{}, cons, w.s.ids[0])),
        "consolidation validates");
  check(!w.valid(w.transfer({w.genesis_input(2), w.genesis_input(3)},
                            {Output{self, tier::codec::kByteAsset, 40}, Output{key_owner(5), tier::codec::kByteAsset, 10}}, Digest256{}, cons,
                            w.s.ids[0])),
        "consolidation paying out refused");
  check(!w.valid(w.transfer({w.genesis_input(2), w.genesis_input(3),
                             w.marker_input(ms::slot_marker(9))},
                            {Output{self, tier::codec::kByteAsset, 50}}, Digest256{}, cons, w.s.ids[0])),
        "consolidation spending a marker refused");
  check(!w.valid(w.transfer({w.genesis_input(2), w.genesis_input(3)}, {Output{self, tier::codec::kByteAsset, 50}},
                            Digest256{}, cons, w.s.ids[2])),
        "consolidation by a non-executor refused");

  const auto enc = ms::encode_spend_auth(part_auth);
  const auto dec = ms::decode_spend_auth(ByteSpan(enc.data(), enc.size()));
  check(dec && dec->kind == ms::kAuthPart && dec->part == 1 && dec->anchor_body == anchor_body &&
            dec->approvals.size() == 2 && dec->path == part_auth.path,
        "spend auth round-trips");
  auto trunc = enc;
  trunc.pop_back();
  check(!ms::decode_spend_auth(ByteSpan(trunc.data(), trunc.size())), "truncated auth refused");
}

// ---- Coordination ----

void test_coordination() {
  const Signers s(3, 2);
  const Digest256 mda = filled(0x6D);
  std::vector<ms::Payment> pays;
  for (Byte i = 1; i <= 30; ++i) {
    pays.push_back(ms::Payment{Output{key_owner(i), tier::codec::kByteAsset, 5}, std::nullopt});
  }
  ms::Proposal p;
  p.kind = ms::kKindPay;
  p.mda = mda;
  p.creator = s.ids[0].public_key();
  p.created = 1000;
  p.memo = "salaries";
  p.slot = 99;
  p.part_size = 15;
  p.payments = 30;
  std::vector<Output> outs;
  outs.reserve(pays.size());
  for (const auto& x : pays) {
    outs.push_back(x.output);
  }
  const auto intent = ms::make_intent(mda, p.slot, ms::split_parts(outs, p.part_size));
  p.root = intent.root;
  p.parts = intent.parts;
  p.sig = sign(s.ids[0], ms::proposal_digest(p));
  const auto enc = ms::encode_proposal(p);
  const auto dec = ms::decode_proposal(net(), ByteSpan(enc.data(), enc.size()));
  check(dec && dec->memo == "salaries" && dec->parts == 2 && ms::payments_match(*dec, pays),
        "proposal round-trips and its payments match");
  auto forged = enc;
  forged[forged.size() - 70] ^= 1;
  check(!ms::decode_proposal(net(), ByteSpan(forged.data(), forged.size())), "tampered proposal refused");
  auto other = pays;
  other[3].output.amount = 6;
  check(!ms::payments_match(p, other), "other payments do not match the root");

  ms::Chunk c{ms::proposal_subject(p), 0, pays, s.ids[0].public_key(), {}};
  c.sig = sign(s.ids[0], ms::chunk_digest(c));
  const auto cenc = ms::encode_chunk(c);
  const auto cdec = ms::decode_chunk(net(), ByteSpan(cenc.data(), cenc.size()));
  check(cdec && cdec->payments.size() == 30 && cdec->subject == c.subject &&
            cdec->creator == c.creator,
        "chunk round-trips with its creator's signature");
  auto ctampered = cenc;
  ctampered[40] ^= 1;  // inside the payments
  check(!ms::decode_chunk(net(), ByteSpan(ctampered.data(), ctampered.size())),
        "tampered chunk refused");
  check(!ms::decode_chunk(filled(0x11), ByteSpan(cenc.data(), cenc.size())),
        "chunk checked for another network refused");
  ms::Chunk c2 = c;
  c2.index = 1;  // the signature covers the index
  const auto c2enc = ms::encode_chunk(c2);
  check(!ms::decode_chunk(net(), ByteSpan(c2enc.data(), c2enc.size())),
        "chunk with a changed index refused");

  const auto subject = ms::proposal_subject(p);
  check(subject == ms::approve_digest(mda, 0, ms::intent_id(intent)),
        "a payout's subject is what approvals sign");
  const ms::Vote v{subject, 1, true, sign(s.ids[1], subject)};
  const auto venc = ms::encode_vote(v);
  const auto vdec = ms::decode_vote(ByteSpan(venc.data(), venc.size()));
  check(vdec && ms::vote_valid(net(), *vdec, s.cfg), "vote round-trips and verifies");
  const ms::Vote r{subject, 2, false, sign(s.ids[2], ms::reject_digest(subject))};
  check(ms::vote_valid(net(), r, s.cfg), "rejection verifies");
  const ms::Vote wrong{subject, 2, true, sign(s.ids[1], subject)};
  check(!ms::vote_valid(net(), wrong, s.cfg), "vote signed by another member refused");
  check(!ms::vote_valid(filled(0x11), v, s.cfg), "vote checked for another network refused");
  check(!ms::decode_proposal(filled(0x11), ByteSpan(enc.data(), enc.size())),
        "proposal checked for another network refused");

  const ms::Withdraw x{subject, s.ids[0].public_key(),
                       sign(s.ids[0], ms::withdraw_digest(subject))};
  const auto xenc = ms::encode_withdraw(x);
  check(ms::decode_withdraw(net(), ByteSpan(xenc.data(), xenc.size())).has_value(),
        "withdraw round-trips");

  ms::Proposal rot;
  rot.kind = ms::kKindRotate;
  rot.mda = mda;
  rot.creator = s.ids[1].public_key();
  rot.next = s.cfg;
  rot.sig = sign(s.ids[1], ms::proposal_digest(rot));
  const auto renc = ms::encode_proposal(rot);
  const auto rdec = ms::decode_proposal(net(), ByteSpan(renc.data(), renc.size()));
  check(rdec && ms::proposal_subject(*rdec) == ms::rotate_digest(mda, 0, s.cfg),
        "rotation proposal: its subject is the registry's rotate digest");

  // The payment count bounds what a member's wallet allocates for the list: a
  // signed proposal claiming more than kMaxPayments is refused on decode.
  const auto with_count = [&](std::uint32_t n) {
    ms::Proposal big = p;
    big.payments = n;
    big.parts = static_cast<std::uint32_t>((std::uint64_t{n} + big.part_size - 1) / big.part_size);
    big.sig = sign(s.ids[0], ms::proposal_digest(big));
    const auto b = ms::encode_proposal(big);
    return ms::decode_proposal(net(), ByteSpan(b.data(), b.size())).has_value();
  };
  check(with_count(static_cast<std::uint32_t>(ms::kMaxPayments)),
        "proposal with kMaxPayments payments decodes");
  check(!with_count(static_cast<std::uint32_t>(ms::kMaxPayments + 1)),
        "proposal with more than kMaxPayments payments refused");
  check(!with_count(0xFFFFFFFFU), "proposal claiming 2^32-1 payments refused");
  // kMaxPayments is derived from the smallest full chunk: check that size.
  std::vector<ms::Payment> smallest(ms::kChunkPayments,
                                    ms::Payment{Output{key_owner(1), tier::codec::kByteAsset, 1},
                                                std::nullopt});
  ms::Chunk full{ms::proposal_subject(p), 0, smallest, s.ids[0].public_key(), {}};
  full.sig = sign(s.ids[0], ms::chunk_digest(full));
  check(ms::encode_chunk(full).size() == ms::kMinChunkBytes,
        "kMinChunkBytes is the encoded size of a full chunk of the smallest payments");
}

// What a multisig at the limits puts on the wire: kMaxMembers signers and a
// threshold of all of them. Each request must fit one frame (and a registry
// request the shard's request bound), or the multisig could be created but
// never changed or spent. Prints the sizes it measures.
void test_sizes_at_limits() {
  constexpr std::size_t kFrame = tier::net::framing::kMaxFrameLen;
  const std::size_t n = ms::kMaxMembers;
  ms::SignerConfig cfg;
  cfg.threshold = static_cast<std::uint16_t>(n);
  for (std::size_t i = 0; i < n; ++i) {
    tier::crypto::Ed25519PublicKey k{};
    k[0] = static_cast<Byte>(i & 0xFF);
    k[1] = static_cast<Byte>(i >> 8);
    cfg.members.push_back(k);
  }
  check(ms::valid_config(cfg), "limits: kMaxMembers signers, threshold all, is valid");
  std::vector<ms::Approval> approvals(n);
  for (std::size_t i = 0; i < n; ++i) {
    approvals[i].member = static_cast<std::uint16_t>(i);
  }
  Digest256 mda{};
  mda.fill(0x77);

  // Registry requests: a rotation to another full set, an executor change.
  const auto rotate = ms::encode_rotate(mda, 0, cfg, approvals);
  const auto assign = ms::encode_assign(mda, 0, 0, std::uint16_t{0}, approvals);
  std::printf("limits: rotate %zu bytes, assign %zu bytes (request bound %zu)\n",
              rotate.size(), assign.size(), tier::consensus::kMaxRequestBytes);
  check(rotate.size() + 2 <= tier::consensus::kMaxRequestBytes && rotate.size() + 2 <= kFrame,
        "limits: a rotation between full sets with all approvals fits a request");
  check(assign.size() + 2 <= tier::consensus::kMaxRequestBytes,
        "limits: an executor change with all approvals fits a request");

  // A payout part at the worst: 16 inputs (the marker and 15 coins), 16
  // outputs, every coin from a transaction whose body is as large as a body
  // gets, certified by a committee of `committee` members, and the part
  // carrying the anchor's body, a full Merkle path and all approvals.
  const auto full_body = [] {
    tier::codec::TransferBody b;
    for (std::size_t i = 0; i < tier::codec::kMaxTransferInputs; ++i) {
      tier::codec::InputRef in;
      in.source = tier::codec::InputSource::transaction;
      in.coin_id[0] = static_cast<Byte>(i + 1);
      b.inputs.push_back(in);
    }
    for (std::size_t i = 0; i < tier::codec::kMaxTransferOutputs; ++i) {
      b.outputs.push_back(tier::codec::Output{tier::codec::Owner{1, {}}, {}, 1});
    }
    return b;
  };
  const auto payout_size = [&](std::size_t committee) {
    tier::ledger::Transfer t;
    t.body = full_body();
    t.witnesses.assign(t.body.inputs.size(), tier::ledger::Signature{});
    for (std::size_t i = 0; i + 1 < tier::codec::kMaxTransferInputs; ++i) {
      tier::ledger::InputProof proof;
      proof.parent = full_body();
      proof.cert.signatures.resize(committee);
      proof.cert.signer_bitmap = committee >= 64 ? ~std::uint64_t{0}
                                                 : (std::uint64_t{1} << committee) - 1;
      t.input_proofs.push_back(proof);
    }
    ms::SpendAuth a;
    a.kind = ms::kAuthPart;
    a.parts = 2;
    a.part = 1;
    a.path.resize(32);
    a.anchor_body = tier::codec::encode_transfer_body(full_body());
    a.approvals = approvals;
    t.module_auths.push_back(tier::ledger::ModuleAuth{mda, ms::encode_spend_auth(a)});
    return tier::ledger::encode_transfer_submit(t).size();
  };
  const std::vector<std::size_t> committees = {4, 16, 64};
  for (const std::size_t c : committees) {
    std::printf("limits: payout part, committee %zu: %zu bytes (frame %zu)\n", c,
                payout_size(c), kFrame);
  }
}

}  // namespace

int main() {
  test_registry();
  test_intents();
  test_spend();
  test_coordination();
  test_sizes_at_limits();
  if (g_failures == 0) {
    std::puts("multisig_module: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
