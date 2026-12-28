#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/assets/assets.hpp"
#include "tier/modules/system/system.hpp"
#include "tier/state/kv.hpp"

namespace {

namespace assets = tier::modules::assets;
using tier::codec::ByteSpan;
using tier::codec::Output;
using tier::codec::Owner;
using tier::crypto::Digest256;
using Bytes = std::vector<std::uint8_t>;

ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

// A fixed authority key (deterministic seed), so the fuzzer reaches the
// handlers past the signature checks: the harness signs what it builds.
const tier::crypto::NodeIdentity& authority() {
  static const tier::crypto::NodeIdentity id = [] {
    const Bytes seed(32, 0x51);
    return tier::crypto::NodeIdentity::from_seed(span(seed));
  }();
  return id;
}

// The network the harness's module and signatures are bound to.
const Digest256& net() {
  static const Digest256 n = [] {
    Digest256 x{};
    x.fill(0x4E);
    return x;
  }();
  return n;
}

const tier::modules::system::SystemModule& module() {
  static const tier::modules::system::SystemModule m{net()};
  return m;
}

assets::Signature sign(const Digest256& digest) {
  const auto d = tier::codec::network_bound(net(), digest);
  const auto s = authority().signer().sign(ByteSpan(d.data(), d.size()));
  assets::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

assets::Authority key() { return assets::Authority{assets::kAuthorityKey, authority().public_key()}; }

Owner holder() {
  Digest256 id{};
  id.fill(0xA1);
  return Owner{tier::codec::kOwnerKindSingleKey, id};
}

Bytes by_key(const Bytes& signed_bytes) {
  assets::AuthProof p;
  p.sig = sign(assets::op_digest(span(signed_bytes)));
  return assets::with_proof(signed_bytes, key(), p);
}

void fold(tier::state::MemStore& st, const Bytes& req) {
  const auto r = module().apply(st, span(req));
  st.apply(r.writes);
}

// The asset the harness creates: the fixed key's, seed zero.
const tier::codec::AssetId& fuzz_asset() {
  static const tier::codec::AssetId id = assets::compute_asset_id(authority().public_key(), Digest256{});
  return id;
}

// The registry with the harness asset (freezable, seizable, pausable; every
// authority the fixed key), one mint recorded and the holder frozen.
const tier::state::MemStore& valid_state() {
  static const tier::state::MemStore s = [] {
    tier::state::MemStore st;
    st.apply(module().init(span(tier::modules::multisig::encode_registry_config({}))));
    assets::CreateParams p;
    p.creator = authority().public_key();
    p.decimals = 6;
    p.caps = assets::kCapFreezable | assets::kCapSeizable | assets::kCapPausable;
    p.meta.ticker = "FUZZ";
    p.mint_authority = key();
    p.freeze_authority = key();
    p.update_authority = key();
    fold(st, assets::encode_create(p, sign(assets::create_digest(span(assets::create_signed(p))))));
    fold(st, by_key(assets::mint_signed(fuzz_asset(), 0, {Output{holder(), fuzz_asset(), 10}})));
    fold(st, by_key(assets::freeze_signed(assets::kOpFreeze, fuzz_asset(), 1, holder())));
    return st;
  }();
  return s;
}

}  // namespace

// The registry decodes client-controlled requests and its own records inside
// apply(), answers client queries, and every validator decodes a client's
// mint or seizure authorization and checks the asset rules of any transfer.
// None may crash, hang or read out of bounds on any input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const ByteSpan in(data, size);
  const Bytes raw(in.begin(), in.end());
  (void)assets::decode_asset(in);
  (void)assets::decode_asset_answer(in);
  (void)assets::decode_frozen_answer(in);
  (void)assets::decode_mint_answer(in);
  (void)assets::decode_op_signed(in);

  // Fuzzed requests and queries against a valid registry; then each authority
  // op with a valid head (the harness asset, its nonce) and a valid key signature over
  // the fuzzed fields, so the checks past the signature are reached.
  const auto& st = valid_state();
  (void)module().apply(st, in);
  (void)tier::modules::system::answer_query(st, in);
  const auto inst = assets::read_asset(st, fuzz_asset());
  if (!inst) {
    return 0;  // the harness state is broken: nothing to reach
  }
  for (std::uint8_t op = assets::kOpUpdateMeta; op <= assets::kOpUnpause; ++op) {
    Bytes signed_bytes{op};
    signed_bytes.insert(signed_bytes.end(), fuzz_asset().begin(), fuzz_asset().end());
    for (int s = 56; s >= 0; s -= 8) {
      signed_bytes.push_back(static_cast<std::uint8_t>(inst->nonce >> s));
    }
    signed_bytes.insert(signed_bytes.end(), raw.begin(), raw.end());
    (void)module().apply(st, span(by_key(signed_bytes)));
  }

  // A fuzzed spend authorization for a fixed mint transfer, and the asset
  // rules over a fuzzed transfer.
  tier::codec::TransferBody body;
  tier::codec::InputRef marker;
  marker.source = tier::codec::InputSource::marker;
  marker.module_id = assets::assets_id();
  marker.marker = assets::mint_marker(fuzz_asset(), 0);
  marker.coin_id = tier::codec::compute_marker_coin_id(marker.module_id, marker.marker);
  body.inputs.push_back(marker);
  body.outputs.push_back(Output{holder(), fuzz_asset(), 10});
  const Digest256 tx = tier::codec::transfer_tx_hash(body);
  (void)assets::verify_spend(net(), st, body, tx, in);
  (void)assets::issued(st, assets::assets_id(), marker.marker);
  if (const auto t = tier::ledger::decode_transfer(in)) {
    std::vector<tier::ledger::SpentInput> inputs;
    bool seized = false;
    for (const auto& o : t->body.outputs) {
      inputs.push_back(tier::ledger::SpentInput{o, seized});
      seized = !seized;
    }
    (void)assets::check_assets(st, *t, inputs);
    (void)assets::verify_spend(net(), st, t->body, tier::codec::transfer_tx_hash(t->body), in);
  }

  // A fuzzed record for the harness asset and a fuzzed mint record; then requests,
  // queries and the rules read them.
  if (size == 0) {
    return 0;
  }
  tier::state::MemStore bad = st;
  tier::state::WriteSet ws;
  Bytes asset_key{'I'};
  asset_key.insert(asset_key.end(), fuzz_asset().begin(), fuzz_asset().end());
  ws[asset_key] = Bytes(in.begin() + 1, in.end());
  Bytes mint_key{'N'};
  mint_key.insert(mint_key.end(), marker.marker.begin(), marker.marker.end());
  ws[mint_key] = Bytes(in.begin() + 1, in.end());
  bad.apply(ws);
  try {
    (void)assets::read_asset(bad, fuzz_asset());
  } catch (const tier::codec::CodecError&) {
    // a corrupt record is reported by throwing: expected here
  }
  (void)module().apply(bad, span(by_key(assets::pause_signed(assets::kOpPause, fuzz_asset(), data[0]))));
  (void)tier::modules::system::answer_query(bad, span(assets::query_asset(fuzz_asset())));
  (void)tier::modules::system::answer_query(bad, span(assets::query_mint(marker.marker)));
  (void)assets::issued(bad, assets::assets_id(), marker.marker);
  (void)assets::verify_spend(net(), bad, body, tx, span(assets::encode_mint_auth()));
  tier::ledger::Transfer t;
  t.body = body;
  (void)assets::check_assets(bad, t, {tier::ledger::SpentInput{Output{holder(), fuzz_asset(), 10}, true}});
  return 0;
}
