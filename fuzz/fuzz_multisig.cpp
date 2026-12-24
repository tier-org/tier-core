#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/kv.hpp"

namespace {

namespace ms = tier::modules::multisig;
using tier::codec::ByteSpan;
using Bytes = std::vector<std::uint8_t>;

// A fixed member key (deterministic seed), so the fuzzer can reach the op
// handlers past the signature check: the harness signs the fuzzed body.
const tier::crypto::NodeIdentity& member() {
  static const tier::crypto::NodeIdentity id = [] {
    const Bytes seed(32, 0x42);
    return tier::crypto::NodeIdentity::from_seed(ByteSpan(seed.data(), seed.size()));
  }();
  return id;
}

const tier::codec::CommitteeVersion& committee() {
  static const tier::codec::CommitteeVersion cv = [] {
    tier::codec::CommitteeVersion v;
    v.members.push_back(tier::codec::CommitteeMember{member().public_key(), 1});
    return v;
  }();
  return cv;
}

const ms::MultisigModule& module() {
  static const ms::MultisigModule m(committee());
  return m;
}

const tier::crypto::Digest256& salt() {
  static const tier::crypto::Digest256 s{};
  return s;
}

// A valid instance (1-of-1, one genesis coin) with one active proposal (id 1).
const tier::state::MemStore& valid_state() {
  static const tier::state::MemStore s = [] {
    tier::state::MemStore st;
    ms::SignerConfig signers;
    signers.threshold = 1;
    signers.members.push_back(member().public_key());
    signers.members.push_back(tier::crypto::Ed25519PublicKey{});
    const Bytes cfg = ms::encode_config(signers, salt(), committee().network_id,
                                        {ms::GenesisCoin{0, 0, 1000}});
    st.apply(module().init(ByteSpan(cfg.data(), cfg.size())));
    return st;
  }();
  return s;
}

Bytes sign(std::uint8_t op, ByteSpan body) {
  const auto mda =
      tier::codec::compute_module_address(ms::kType, ByteSpan(salt().data(), salt().size()));
  const auto d = ms::request_digest(mda, op, 0, 0, 0, body);
  const auto sig = member().signer().sign(ByteSpan(d.data(), d.size()));
  return ms::encode_signed(op, 0, 0, 0, body, ByteSpan(sig.data(), sig.size()));
}

}  // namespace

// The multisig module decodes client-controlled requests and its own state
// inside apply(), and answers client queries. None may crash, hang or read out
// of bounds on any input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const ByteSpan in(data, size);
  (void)ms::decode_authorize_spend(in);
  (void)ms::decode_config_view(in);
  (void)ms::decode_member_view(in);
  (void)ms::decode_proposal_view(in);
  (void)ms::decode_outputs_view(in);
  (void)ms::decode_proposals_view(in);
  (void)ms::decode_assets_view(in);
  (void)ms::decode_coins_view(in);
  (void)ms::decode_txs_view(in);
  (void)ms::decode_parent_view(in);
  (void)ms::decode_paid_view(in);

  // A fuzzed request, as is (the signature check, Committed decode).
  (void)module().apply(valid_state(), in);
  // A query.
  (void)ms::answer_query(valid_state(), in);
  if (size == 0) {
    return 0;
  }
  // A signed request: first byte the op, the rest its body - reaches the op
  // handlers' decoders with a valid signature.
  const Bytes req = sign(static_cast<std::uint8_t>(data[0] % 8), in.subspan(1));
  (void)module().apply(valid_state(), ByteSpan(req.data(), req.size()));

  // A fuzzed state record: first byte picks the key, the rest is its value;
  // then valid requests and queries read it.
  static const Bytes keys[] = {
      {'C'}, {'H'}, {'P', 0, 0, 0, 0, 0, 0, 0, 1}, {'S', 0, 0, 0, 0}, {'Q', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {'E', 0, 0, 0, 0, 0, 0, 0, 1}, {'O', 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
  };
  const Bytes& key = keys[data[0] % (sizeof(keys) / sizeof(keys[0]))];
  tier::state::MemStore st = valid_state();
  tier::state::WriteSet ws;
  ws[key] = Bytes(in.begin() + 1, in.end());
  st.apply(ws);
  ms::CreateSpend cs;
  ms::PayOutput o;
  o.owner.kind = tier::codec::kOwnerKindModule;
  o.amount = 1;
  cs.outputs.push_back(o);
  cs.open = true;
  const Bytes create = ms::encode_create_spend(cs);
  const Bytes r1 = sign(ms::kOpCreate, ByteSpan(create.data(), create.size()));
  (void)module().apply(st, ByteSpan(r1.data(), r1.size()));
  const Bytes vote = ms::encode_vote(1, true, tier::crypto::Digest256{});
  const Bytes r2 = sign(ms::kOpVote, ByteSpan(vote.data(), vote.size()));
  (void)module().apply(st, ByteSpan(r2.data(), r2.size()));
  for (const Bytes& q : {ms::query_config(), ms::query_proposal(1), ms::query_assets(),
                         ms::query_proposals(0, 100, false), ms::query_outputs(1, 0, 100),
                         ms::query_member(0, 0)}) {
    (void)ms::answer_query(st, ByteSpan(q.data(), q.size()));
  }
  return 0;
}
