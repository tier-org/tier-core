#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/kv.hpp"

namespace {

namespace ms = tier::modules::multisig;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;
using Bytes = std::vector<std::uint8_t>;

// A fixed member key (deterministic seed), so the fuzzer reaches the handlers
// past the signature checks: the harness signs what it builds.
const tier::crypto::NodeIdentity& member() {
  static const tier::crypto::NodeIdentity id = [] {
    const Bytes seed(32, 0x42);
    return tier::crypto::NodeIdentity::from_seed(ByteSpan(seed.data(), seed.size()));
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

const ms::RegistryModule& module() {
  static const ms::RegistryModule m{net()};
  return m;
}

const Digest256& mda() {
  static const Digest256 a = [] {
    Digest256 x{};
    x.fill(0x6D);
    return x;
  }();
  return a;
}

ms::Signature sign(const Digest256& digest) {
  const auto d = tier::codec::network_bound(net(), digest);
  const auto s = member().signer().sign(ByteSpan(d.data(), d.size()));
  ms::Signature out{};
  std::copy_n(s.begin(), out.size(), out.begin());
  return out;
}

// The registry with one genesis multisig (1 of 2, member 0 the executor).
const tier::state::MemStore& valid_state() {
  static const tier::state::MemStore s = [] {
    tier::state::MemStore st;
    ms::SignerConfig signers;
    signers.threshold = 1;
    signers.members.push_back(member().public_key());
    signers.members.push_back(tier::crypto::Ed25519PublicKey{});
    const Bytes cfg = ms::encode_registry_config({ms::GenesisInstance{mda(), signers}});
    st.apply(module().init(ByteSpan(cfg.data(), cfg.size())));
    const Bytes claim = ms::encode_claim(mda(), 0, 0, 0, sign(ms::claim_digest(mda(), 0, 0, 0)));
    const auto r = module().apply(st, ByteSpan(claim.data(), claim.size()));
    st.apply(r.writes);
    return st;
  }();
  return s;
}

}  // namespace

// The registry decodes client-controlled requests and its own records inside
// apply(), answers client queries, and verify_spend decodes a client's spend
// authorization (and the anchor body inside it) on every validator. The
// members' wallets decode coordination parcels from anyone. None may crash,
// hang or read out of bounds on any input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const ByteSpan in(data, size);
  (void)ms::decode_signers(in);
  (void)ms::decode_config_view(in);
  (void)ms::decode_spend_auth(in);
  (void)ms::decode_proposal(net(), in);
  (void)ms::decode_chunk(net(), in);
  (void)ms::decode_vote(in);
  (void)ms::decode_withdraw(net(), in);

  // A fuzzed request and query against a valid registry.
  (void)module().apply(valid_state(), in);
  (void)ms::answer_query(valid_state(), in);

  // A fuzzed spend authorization for a fixed transfer of the multisig.
  tier::codec::TransferBody body;
  tier::codec::InputRef marker;
  marker.source = tier::codec::InputSource::marker;
  marker.module_id = mda();
  marker.marker = ms::slot_marker(1);
  marker.coin_id = tier::codec::compute_marker_coin_id(mda(), marker.marker);
  body.inputs.push_back(marker);
  body.outputs.push_back(
      tier::codec::Output{tier::codec::Owner{tier::codec::kOwnerKindModule, mda()}, tier::codec::kByteAsset, 1});
  const Digest256 tx = tier::codec::transfer_tx_hash(body);
  const ms::LockLookup locks = [&](const Digest256&) -> std::optional<Digest256> { return tx; };
  (void)ms::verify_spend(net(), valid_state(), locks, mda(), body, tx, in);
  // The same with a valid executor signature over the fuzzed rest, so the
  // checks past the signature are reached.
  if (auto a = ms::decode_spend_auth(in)) {
    a->executor_sig = sign(ms::executor_digest(tx));
    a->epoch = 0;
    const Bytes enc = ms::encode_spend_auth(*a);
    (void)ms::verify_spend(net(), valid_state(), locks, mda(), body, tx,
                           ByteSpan(enc.data(), enc.size()));
  }
  if (size == 0) {
    return 0;
  }

  // A fuzzed registry record for the multisig; then requests and queries
  // read it.
  tier::state::MemStore st = valid_state();
  tier::state::WriteSet ws;
  Bytes key{'C'};
  key.insert(key.end(), mda().begin(), mda().end());
  ws[key] = Bytes(in.begin() + 1, in.end());
  st.apply(ws);
  const Bytes claim = ms::encode_claim(mda(), 0, data[0], 0, sign(ms::claim_digest(mda(), 0, data[0], 0)));
  (void)module().apply(st, ByteSpan(claim.data(), claim.size()));
  const Bytes release = ms::encode_release(mda(), 0, data[0], sign(ms::release_digest(mda(), 0, data[0])));
  (void)module().apply(st, ByteSpan(release.data(), release.size()));
  const Bytes q = ms::query_config(mda());
  (void)ms::answer_query(st, ByteSpan(q.data(), q.size()));
  (void)ms::read_config(st, mda());
  (void)ms::verify_spend(net(), st, locks, mda(), body, tx, in);
  return 0;
}
