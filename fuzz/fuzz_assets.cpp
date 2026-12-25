#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/coin.hpp"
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

const tier::modules::system::SystemModule& module() {
  static const tier::modules::system::SystemModule m;
  return m;
}

assets::Signature sign(const Digest256& d) {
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

// The registry with asset 1 (freezable, seizable, pausable; every authority
// the fixed key), one mint recorded and the holder frozen.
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
    fold(st, by_key(assets::mint_signed(1, 0, {Output{holder(), 1, 10}})));
    fold(st, by_key(assets::freeze_signed(assets::kOpFreeze, 1, 1, holder())));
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
  (void)assets::decode_lookup_answer(in);
  (void)assets::decode_frozen_answer(in);
  (void)assets::decode_mint_answer(in);
  (void)assets::decode_op_signed(in);

  // Fuzzed requests and queries against a valid registry; then each authority
  // op with a valid head (asset 1, its nonce) and a valid key signature over
  // the fuzzed fields, so the checks past the signature are reached.
  const auto& st = valid_state();
  (void)module().apply(st, in);
  (void)tier::modules::system::answer_query(st, in);
  const auto inst = assets::read_asset(st, 1);
  if (!inst) {
    return 0;  // the harness state is broken: nothing to reach
  }
  for (std::uint8_t op = assets::kOpUpdateMeta; op <= assets::kOpUnpause; ++op) {
    Bytes signed_bytes{op};
    const std::uint32_t asset = 1;
    for (int s = 24; s >= 0; s -= 8) {
      signed_bytes.push_back(static_cast<std::uint8_t>(asset >> s));
    }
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
  marker.marker = assets::mint_marker(1, 0);
  marker.coin_id = tier::codec::compute_marker_coin_id(marker.module_id, marker.marker);
  body.inputs.push_back(marker);
  body.outputs.push_back(Output{holder(), 1, 10});
  const Digest256 tx = tier::codec::transfer_tx_hash(body);
  (void)assets::verify_spend(st, body, tx, in);
  (void)assets::issued(st, assets::assets_id(), marker.marker);
  if (const auto t = tier::ledger::decode_transfer(in)) {
    std::vector<tier::ledger::SpentInput> inputs;
    bool seized = false;
    for (const auto& o : t->body.outputs) {
      inputs.push_back(tier::ledger::SpentInput{o, seized});
      seized = !seized;
    }
    (void)assets::check_assets(st, *t, inputs);
    (void)assets::verify_spend(st, t->body, tier::codec::transfer_tx_hash(t->body), in);
  }

  // A fuzzed record for asset 1 and a fuzzed mint record; then requests,
  // queries and the rules read them.
  if (size == 0) {
    return 0;
  }
  tier::state::MemStore bad = st;
  tier::state::WriteSet ws;
  ws[Bytes{'I', 0, 0, 0, 1}] = Bytes(in.begin() + 1, in.end());
  Bytes mint_key{'N'};
  mint_key.insert(mint_key.end(), marker.marker.begin(), marker.marker.end());
  ws[mint_key] = Bytes(in.begin() + 1, in.end());
  bad.apply(ws);
  try {
    (void)assets::read_asset(bad, 1);
  } catch (const tier::codec::CodecError&) {
    // a corrupt record is reported by throwing: expected here
  }
  (void)module().apply(bad, span(by_key(assets::pause_signed(assets::kOpPause, 1, data[0]))));
  (void)tier::modules::system::answer_query(bad, span(assets::query_asset(1)));
  (void)tier::modules::system::answer_query(bad, span(assets::query_mint(marker.marker)));
  (void)assets::issued(bad, assets::assets_id(), marker.marker);
  (void)assets::verify_spend(bad, body, tx, span(assets::encode_mint_auth()));
  tier::ledger::Transfer t;
  t.body = body;
  (void)assets::check_assets(bad, t, {tier::ledger::SpentInput{Output{holder(), 1, 10}, true}});
  return 0;
}
