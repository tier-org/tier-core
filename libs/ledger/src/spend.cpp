#include "tier/ledger/spend.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <set>

#include "tier/codec/coin.hpp"
#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"

namespace tier::ledger {
namespace {

using tier::codec::InputRef;
using tier::codec::InputSource;

// Generous per-sub-object cap for the wrapper decode (a body or certificate is
// at most a few KiB); guards against a hostile length prefix.
constexpr std::size_t kMaxBlob = std::size_t{1} << 20;
// One module authorization per instance; a transfer has at most 16 inputs.
constexpr std::size_t kMaxModuleAuths = tier::codec::kMaxTransferInputs;

std::size_t transaction_input_count(const TransferBody& body) {
  std::size_t n = 0;
  for (const auto& in : body.inputs) {
    if (in.source == InputSource::transaction) {
      ++n;
    }
  }
  return n;
}

ValidateResult reject(const char* reason) { return ValidateResult{false, reason}; }

// Add v to acc in place, returning false on u64 overflow. Legitimate totals fit
// in u64 (total supply does, per the decimals/supply policy), so an overflow can
// only come from adversarial amounts and is treated as invalid.
[[nodiscard]] bool add_checked(std::uint64_t& acc, std::uint64_t v) {
  if (acc > std::numeric_limits<std::uint64_t>::max() - v) {
    return false;
  }
  acc += v;
  return true;
}

}  // namespace

std::vector<tier::crypto::Byte> encode_transfer(const Transfer& t) {
  tier::codec::Encoder e;
  e.bytes_u32(tier::codec::encode_transfer_body(t.body));
  for (const auto& w : t.witnesses) {
    e.fixed(w);
  }
  for (const auto& p : t.input_proofs) {
    e.bytes_u32(tier::codec::encode_transfer_body(p.parent));
    e.bytes_u32(tier::codec::encode_certificate(p.cert));
  }
  e.count_u8(t.module_auths.size());
  for (const auto& a : t.module_auths) {
    e.fixed(a.module_id);
    e.bytes_u32(a.auth);
  }
  return e.take();
}

std::optional<Transfer> decode_transfer(tier::crypto::ByteSpan input) {
  try {
    tier::codec::Decoder d(input);
    const auto body_bytes = d.bytes_u32(kMaxBlob);
    auto body = tier::codec::decode_transfer_body(body_bytes);
    if (!body) {
      return std::nullopt;
    }
    Transfer t;
    t.body = std::move(*body);

    t.witnesses.reserve(t.body.inputs.size());
    for (std::size_t i = 0; i < t.body.inputs.size(); ++i) {
      t.witnesses.push_back(d.fixed<tier::crypto::kEd25519SignatureSize>());
    }

    const std::size_t n_proof = transaction_input_count(t.body);
    t.input_proofs.reserve(n_proof);
    for (std::size_t j = 0; j < n_proof; ++j) {
      const auto parent_bytes = d.bytes_u32(kMaxBlob);
      auto parent = tier::codec::decode_transfer_body(parent_bytes);
      if (!parent) {
        return std::nullopt;
      }
      const auto cert_bytes = d.bytes_u32(kMaxBlob);
      auto cert = tier::codec::decode_certificate(cert_bytes);
      if (!cert) {
        return std::nullopt;
      }
      t.input_proofs.push_back(InputProof{std::move(*parent), std::move(*cert)});
    }
    const std::size_t n_auth = d.count_u8(kMaxModuleAuths);
    t.module_auths.reserve(n_auth);
    for (std::size_t j = 0; j < n_auth; ++j) {
      ModuleAuth a;
      a.module_id = d.fixed<tier::crypto::kDigest256Size>();
      const auto auth = d.bytes_u32(kMaxBlob);
      a.auth.assign(auth.begin(), auth.end());
      t.module_auths.push_back(std::move(a));
    }
    d.expect_end();
    return t;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

Digest256 transfer_hash(const Transfer& transfer) {
  return tier::codec::transfer_tx_hash(transfer.body);
}

std::vector<Digest256> transfer_input_ids(const Transfer& transfer) {
  std::vector<Digest256> ids;
  ids.reserve(transfer.body.inputs.size());
  for (const auto& in : transfer.body.inputs) {
    ids.push_back(in.coin_id);
  }
  return ids;
}

ValidateResult validate_transfer(const Transfer& transfer,
                                 const CommitteeSet& committees,
                                 const GenesisCoins& genesis,
                                 std::uint32_t fee_asset_id,
                                 const Digest256& expected_network_id,
                                 const ModuleAuthority* module_authority) {
  const TransferBody& body = transfer.body;

  if (body.network_id != expected_network_id) {
    return reject("wrong network");
  }
  if (transfer.witnesses.size() != body.inputs.size()) {
    return reject("witness count mismatch");
  }
  if (transfer.input_proofs.size() != transaction_input_count(body)) {
    return reject("input-proof count mismatch");
  }

  const Digest256 tx_hash = tier::codec::transfer_tx_hash(body);

  std::map<std::uint32_t, std::uint64_t> in_sum;
  std::map<std::uint32_t, std::uint64_t> out_sum;
  std::set<Digest256> modules;  // module instances the inputs spend from
  std::vector<SpentInput> spent;  // the coin inputs, for the asset rules
  spent.reserve(body.inputs.size());

  std::size_t proof_idx = 0;
  for (std::size_t i = 0; i < body.inputs.size(); ++i) {
    const InputRef& in = body.inputs[i];
    Output coin;  // the creating output: owner, asset_id, amount

    if (in.source == InputSource::marker) {
      // A module's one-time marker: no value, no proof, no witness; the
      // module's authorization covers it and the double-spend guard makes it
      // single-use.
      if (in.coin_id != tier::codec::compute_marker_coin_id(in.module_id, in.marker)) {
        return reject("marker coin_id mismatch");
      }
      if (in.owner_pub != tier::crypto::Ed25519PublicKey{} ||
          transfer.witnesses[i] != Signature{}) {
        return reject("marker input owner_pub and witness must be zero");
      }
      modules.insert(in.module_id);
      // A mint marker issues value of its asset (the instrument registry).
      if (module_authority != nullptr) {
        if (const auto v = module_authority->issued(in.module_id, in.marker)) {
          if (!add_checked(in_sum[v->asset_id], v->amount)) {
            return reject("input amount overflow");
          }
        }
      }
      continue;
    }
    if (in.source == InputSource::genesis) {
      auto out = genesis.output(in.genesis_index);
      if (!out) {
        return reject("unknown genesis coin");
      }
      if (in.coin_id !=
          tier::codec::compute_coin_id(body.network_id, in.genesis_index)) {
        return reject("genesis coin_id mismatch");
      }
      coin = *out;
    } else {
      const InputProof& proof = transfer.input_proofs[proof_idx++];
      if (tier::codec::transfer_tx_hash(proof.parent) != in.parent_tx_hash) {
        return reject("parent tx_hash mismatch");
      }
      if (proof.cert.tx_hash != in.parent_tx_hash) {
        return reject("certificate does not cover parent");
      }
      const CommitteeVersion* cv =
          committees.find(proof.cert.committee_number, proof.cert.committee_hash);
      if (cv == nullptr) {
        return reject("unknown committee for parent cert");
      }
      if (!verify_certificate(proof.cert, *cv)) {
        return reject("invalid parent certificate");
      }
      if (in.output_index >= proof.parent.outputs.size()) {
        return reject("parent output index out of range");
      }
      if (in.coin_id !=
          tier::codec::compute_coin_id(in.parent_tx_hash, in.output_index)) {
        return reject("coin_id mismatch");
      }
      coin = proof.parent.outputs[in.output_index];
    }

    // Authorization. kind=1 (single key): the owner signs tx_hash. kind=module
    // (MDA): keyless - the owner_pub and witness slots are unused (required zero
    // for one canonical form) and the instance's ModuleAuth, checked below by
    // the module authority, authorizes the whole transfer.
    // A key-owned coin with a zero owner_pub and witness is seized: the
    // seizer's ModuleAuth authorizes it and check_assets confirms the asset
    // allows it.
    bool seized = false;
    if (coin.owner.kind == tier::codec::kOwnerKindSingleKey &&
        in.owner_pub == tier::crypto::Ed25519PublicKey{} &&
        transfer.witnesses[i] == Signature{} && module_authority != nullptr) {
      if (const auto seizer = module_authority->seizer()) {
        modules.insert(*seizer);
        seized = true;
      }
    }
    if (!seized && coin.owner.kind == tier::codec::kOwnerKindSingleKey) {
      if (tier::crypto::sha256(in.owner_pub) != coin.owner.id) {
        return reject("owner key does not match coin owner");
      }
      if (!tier::crypto::ed25519_verify_strict(in.owner_pub, tx_hash,
                                               transfer.witnesses[i])) {
        return reject("bad owner witness");
      }
    } else if (coin.owner.kind == tier::codec::kOwnerKindModule) {
      if (in.owner_pub != tier::crypto::Ed25519PublicKey{}) {
        return reject("module input owner_pub must be zero");
      }
      if (transfer.witnesses[i] != Signature{}) {
        return reject("module input witness must be zero");
      }
      modules.insert(coin.owner.id);
    } else if (!seized) {
      return reject("unsupported owner kind");
    }

    if (!add_checked(in_sum[coin.asset_id], coin.amount)) {
      return reject("input amount overflow");
    }
    spent.push_back(SpentInput{coin, seized});
  }

  // Exactly one authorization per module instance spent from, each accepted by
  // the module.
  if (transfer.module_auths.size() != modules.size()) {
    return reject("module authorization count mismatch");
  }
  for (const auto& a : transfer.module_auths) {
    if (modules.erase(a.module_id) != 1) {
      return reject("module authorization for an instance not spent from");
    }
    if (module_authority == nullptr ||
        !module_authority->authorizes(
            a.module_id, body, tx_hash,
            tier::crypto::ByteSpan(a.auth.data(), a.auth.size()))) {
      return reject("module spend not authorized");
    }
  }

  for (const auto& out : body.outputs) {
    if (!add_checked(out_sum[out.asset_id], out.amount)) {
      return reject("output amount overflow");
    }
  }
  // The fee is burned/charged in fee_asset_id: it must be covered on the input
  // side, i.e. counted with the outputs when balancing.
  if (!add_checked(out_sum[fee_asset_id], body.fee)) {
    return reject("fee amount overflow");
  }

  // Per-asset conservation: every asset must balance exactly (value enters
  // only through a mint marker, leaves only as the fee).
  for (const auto& [asset, amount] : in_sum) {
    if (out_sum[asset] != amount) {
      return reject("conservation violated");
    }
  }
  for (const auto& [asset, amount] : out_sum) {
    if (in_sum[asset] != amount) {
      return reject("conservation violated");
    }
  }

  // The asset rules: frozen owners, paused assets, seizures.
  if (module_authority != nullptr) {
    if (const char* why = module_authority->check_assets(transfer, tx_hash, spent)) {
      return reject(why);
    }
  }

  return ValidateResult{true, "ok"};
}

VoteOutcome handle_vote(const Transfer& transfer, CoinStore& store,
                        const CommitteeSet& committees, const GenesisCoins& genesis,
                        std::uint32_t fee_asset_id,
                        const Digest256& expected_network_id,
                        const tier::crypto::Ed25519Signer& our_signer,
                        const CommitteeVersion& our_committee,
                        const ModuleAuthority* module_authority) {
  // The transfer must anchor to the committee this validator votes under.
  if (transfer.body.committee_hash !=
      tier::codec::committee_version_hash(our_committee)) {
    return VoteOutcome{std::nullopt, "wrong committee anchor",
                       VoteRefusal::wrong_committee, {}};
  }
  const auto v = validate_transfer(transfer, committees, genesis, fee_asset_id,
                                   expected_network_id, module_authority);
  if (!v.ok) {
    return VoteOutcome{std::nullopt, v.reason, VoteRefusal::invalid, {}};
  }
  const Digest256 tx = tier::codec::transfer_tx_hash(transfer.body);
  const auto inputs = transfer_input_ids(transfer);
  if (!store.try_lock(inputs, tx)) {
    // Name the tx holding the coin, so the owner can finish that one (the
    // same transfer again) instead of making a third.
    Digest256 other{};
    for (const auto& id : inputs) {
      const LockState st = store.lock_state(id);
      if (st.kind != CoinLock::free && st.tx_hash != tx) {
        other = st.tx_hash;
        break;
      }
    }
    return VoteOutcome{std::nullopt, "input locked by a conflicting spend",
                       VoteRefusal::conflict, other};
  }
  return VoteOutcome{make_vote(our_signer, our_committee, tx), "ok",
                     VoteRefusal::none, {}};
}

CommitOutcome handle_commit(const Transfer& transfer,
                            const Certificate& certificate, CoinStore& store,
                            const CommitteeSet& committees) {
  const Digest256 tx = tier::codec::transfer_tx_hash(transfer.body);
  if (certificate.tx_hash != tx) {
    return CommitOutcome{false, false, "certificate does not match transfer"};
  }
  const CommitteeVersion* cv = committees.find(certificate.committee_number,
                                               certificate.committee_hash);
  if (cv == nullptr) {
    return CommitOutcome{false, false, "unknown committee"};
  }
  if (!verify_certificate(certificate, *cv)) {
    return CommitOutcome{false, false, "invalid certificate"};
  }
  const auto r = store.commit(transfer_input_ids(transfer), tx);
  return CommitOutcome{r.committed, r.double_spend,
                       r.double_spend ? "double spend detected" : "ok"};
}

}  // namespace tier::ledger
