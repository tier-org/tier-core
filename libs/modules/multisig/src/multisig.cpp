#include "tier/modules/multisig/multisig.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <utility>
#include <vector>

#include "tier/codec/decoder.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"  // tagged_hash
#include "tier/crypto/ed25519.hpp"

namespace tier::modules::multisig {

namespace {

using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;

constexpr std::size_t kHashLen = 32;
constexpr std::size_t kSigLen = 64;
// A set-config payload is epoch(8) + threshold(2) + count(2) + <=64 members*32.
constexpr std::size_t kMaxSetConfigPayload = 16 + (kMaxMembers * kHashLen);
// Either op's payload; a spend's is the encoded transfer body (bounded by
// kMaxSpendPayload), so signers can read what they approve from the state.
constexpr std::size_t kMaxPayload =
    kMaxSpendPayload > kMaxSetConfigPayload ? kMaxSpendPayload : kMaxSetConfigPayload;

void put_fixed(Encoder& e, ByteSpan data) { e.fixed(data); }

std::vector<Byte> encode_state(const MultisigState& st) {
  Encoder e;
  e.u64(st.config_epoch);
  e.u16(st.threshold);
  e.u16(static_cast<std::uint16_t>(st.members.size()));
  for (const auto& m : st.members) {
    put_fixed(e, ByteSpan(m.data(), m.size()));
  }
  e.u16(static_cast<std::uint16_t>(st.authorized.size()));
  for (const auto& h : st.authorized) {
    put_fixed(e, ByteSpan(h.data(), h.size()));
  }
  e.u16(static_cast<std::uint16_t>(st.pending.size()));
  for (const auto& p : st.pending) {
    e.u8(p.op);
    put_fixed(e, ByteSpan(p.digest.data(), p.digest.size()));
    e.bytes_u16(ByteSpan(p.payload.data(), p.payload.size()));
    e.u16(static_cast<std::uint16_t>(p.approvers.size()));
    for (const auto idx : p.approvers) {
      e.u16(idx);
    }
  }
  if (!st.spends.empty()) {  // absent in states from before it existed
    e.u32(static_cast<std::uint32_t>(st.spends.size()));
    for (const auto& s : st.spends) {
      put_fixed(e, ByteSpan(s.tx.data(), s.tx.size()));
      e.u8(static_cast<std::uint8_t>(s.inputs.size()));
      for (const auto& c : s.inputs) {
        put_fixed(e, ByteSpan(c.data(), c.size()));
      }
      e.u16(static_cast<std::uint16_t>(s.settled_by.size()));
      for (const auto idx : s.settled_by) {
        e.u16(idx);
      }
    }
  }
  return e.bytes();
}

std::size_t index_of(const std::vector<Digest256>& v, const Digest256& h) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] == h) {
      return i;
    }
  }
  return v.size();
}

bool shares_input(const std::vector<Digest256>& a,
                  const std::vector<Digest256>& b) {
  for (const auto& x : a) {
    for (const auto& y : b) {
      if (x == y) {
        return true;
      }
    }
  }
  return false;
}

}  // namespace

std::vector<Byte> encode_config(std::uint16_t threshold,
                                const std::vector<Ed25519PublicKey>& members,
                                const Digest256& salt) {
  Encoder e;
  e.u16(threshold);
  e.u16(static_cast<std::uint16_t>(members.size()));
  for (const auto& m : members) {
    put_fixed(e, ByteSpan(m.data(), m.size()));
  }
  put_fixed(e, ByteSpan(salt.data(), salt.size()));
  return e.bytes();
}

namespace {

// One request on the wire: op + member + the signed digest + signature + an
// op-specific payload (empty for a spend, the set-config bytes otherwise).
std::vector<Byte> encode_request(std::uint8_t op, const Digest256& digest,
                                 std::uint16_t member_index, ByteSpan signature,
                                 ByteSpan payload) {
  Encoder e;
  e.u8(op);
  e.u16(member_index);
  put_fixed(e, ByteSpan(digest.data(), digest.size()));
  put_fixed(e, signature);  // caller supplies a 64-byte Ed25519 signature
  e.bytes_u16(payload);
  return e.bytes();
}

}  // namespace

std::vector<Byte> encode_spend_payload(ByteSpan transfer_body,
                                       const std::vector<Ed25519PublicKey>& hints) {
  std::vector<Byte> out;
  out.reserve(2 + transfer_body.size() + hints.size() * kHashLen);
  out.push_back(static_cast<Byte>(transfer_body.size() >> 8));
  out.push_back(static_cast<Byte>(transfer_body.size() & 0xFF));
  out.insert(out.end(), transfer_body.begin(), transfer_body.end());
  for (const auto& h : hints) {
    out.insert(out.end(), h.begin(), h.end());
  }
  return out;
}

std::optional<SpendPayload> decode_spend_payload(ByteSpan payload) {
  if (payload.size() < 2) {
    return std::nullopt;
  }
  const std::size_t len = (static_cast<std::size_t>(payload[0]) << 8) | payload[1];
  if (len == 0 || 2 + len > payload.size() ||
      (payload.size() - 2 - len) % kHashLen != 0) {
    return std::nullopt;
  }
  SpendPayload sp;
  sp.body = payload.subspan(2, len);
  for (std::size_t off = 2 + len; off < payload.size(); off += kHashLen) {
    Ed25519PublicKey k{};
    std::copy(payload.begin() + static_cast<std::ptrdiff_t>(off),
              payload.begin() + static_cast<std::ptrdiff_t>(off + kHashLen),
              k.begin());
    sp.hints.push_back(k);
  }
  return sp;
}

std::vector<Byte> encode_spend_approve_with_body(const Digest256& tx_hash,
                                                std::uint16_t member_index,
                                                ByteSpan signature,
                                                ByteSpan spend_payload) {
  return encode_request(kOpSpend, tx_hash, member_index, signature, spend_payload);
}

std::vector<Byte> encode_spend_approve(const Digest256& tx_hash,
                                       std::uint16_t member_index,
                                       ByteSpan signature) {
  return encode_request(kOpSpend, tx_hash, member_index, signature, ByteSpan{});
}

std::vector<Byte> encode_set_config_payload(
    std::uint64_t epoch, std::uint16_t new_threshold,
    const std::vector<Ed25519PublicKey>& new_members) {
  Encoder e;
  e.u64(epoch);
  e.u16(new_threshold);
  e.u16(static_cast<std::uint16_t>(new_members.size()));
  for (const auto& m : new_members) {
    put_fixed(e, ByteSpan(m.data(), m.size()));
  }
  return e.bytes();
}

Digest256 set_config_digest(ByteSpan payload) {
  return tier::codec::tagged_hash(kSetConfigDomain, payload);
}

std::vector<Byte> encode_settle_payload(std::uint64_t epoch,
                                        const std::vector<Digest256>& txs) {
  if (txs.empty() || txs.size() > kMaxSettleBatch) {
    throw CodecError("multisig: settle batch must hold 1..kMaxSettleBatch txs");
  }
  Encoder e;
  e.u64(epoch);
  e.u16(static_cast<std::uint16_t>(txs.size()));
  for (const auto& h : txs) {
    put_fixed(e, ByteSpan(h.data(), h.size()));
  }
  return e.bytes();
}

Digest256 settle_digest(ByteSpan payload) {
  return tier::codec::tagged_hash(kSettleDomain, payload);
}

std::vector<Byte> encode_settle(ByteSpan payload, std::uint16_t member_index,
                                ByteSpan signature) {
  return encode_request(kOpSettle, settle_digest(payload), member_index,
                        signature, payload);
}

std::vector<Digest256> consumed_coins(const MultisigState& st) {
  std::vector<Digest256> out;
  for (const auto& s : st.spends) {
    out.insert(out.end(), s.inputs.begin(), s.inputs.end());
  }
  return out;
}

std::vector<Byte> encode_set_config_approve(ByteSpan payload,
                                            std::uint16_t member_index,
                                            ByteSpan signature) {
  return encode_request(kOpSetConfig, set_config_digest(payload), member_index,
                        signature, payload);
}

std::optional<MultisigState> decode_state(ByteSpan state) {
  try {
    Decoder d(state);
    MultisigState st;
    st.config_epoch = d.u64();
    st.threshold = d.u16();
    const std::size_t n = d.count_u16(kMaxMembers);
    st.members.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      st.members.push_back(d.fixed<kHashLen>());
    }
    const std::size_t na = d.count_u16(kMaxAuthorized);
    st.authorized.reserve(na);
    for (std::size_t i = 0; i < na; ++i) {
      st.authorized.push_back(d.fixed<kHashLen>());
    }
    const std::size_t np = d.count_u16(kMaxPending);
    st.pending.reserve(np);
    for (std::size_t i = 0; i < np; ++i) {
      Proposal p;
      p.op = d.u8();
      p.digest = d.fixed<kHashLen>();
      p.payload = d.bytes_u16(kMaxPayload);
      const std::size_t ac = d.count_u16(n);  // at most one approval per member
      p.approvers.reserve(ac);
      for (std::size_t j = 0; j < ac; ++j) {
        const std::uint16_t idx = d.u16();
        if (idx >= n) {
          return std::nullopt;  // approver index out of range
        }
        p.approvers.push_back(idx);
      }
      st.pending.push_back(std::move(p));
    }
    if (d.remaining() > 0) {
      const std::size_t ns = d.count_u32(kMaxAuthorized);
      if (ns == 0) {
        return std::nullopt;  // the section is written only when non-empty
      }
      st.spends.reserve(ns);
      for (std::size_t i = 0; i < ns; ++i) {
        MultisigState::AuthorizedSpend s;
        s.tx = d.fixed<kHashLen>();
        const std::size_t ni = d.count_u8(tier::codec::kMaxTransferInputs);
        s.inputs.reserve(ni);
        for (std::size_t j = 0; j < ni; ++j) {
          s.inputs.push_back(d.fixed<kHashLen>());
        }
        const std::size_t nset = d.count_u16(n);
        s.settled_by.reserve(nset);
        for (std::size_t j = 0; j < nset; ++j) {
          const std::uint16_t idx = d.u16();
          if (idx >= n) {
            return std::nullopt;
          }
          s.settled_by.push_back(idx);
        }
        st.spends.push_back(std::move(s));
      }
    }
    d.expect_end();
    return st;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<std::vector<Digest256>> spend_payload_inputs(
    ByteSpan spend_payload) {
  if (spend_payload.empty()) {
    return std::nullopt;
  }
  const auto sp = decode_spend_payload(spend_payload);
  if (!sp) {
    return std::nullopt;
  }
  const auto body = tier::codec::decode_transfer_body(sp->body);
  if (!body) {
    return std::nullopt;
  }
  std::vector<Digest256> ids;
  ids.reserve(body->inputs.size());
  for (const auto& in : body->inputs) {
    ids.push_back(in.coin_id);
  }
  return ids;
}

std::optional<Digest256> decode_authorize_spend(ByteSpan payload) {
  try {
    Decoder d(payload);
    Digest256 h = d.fixed<kHashLen>();
    d.expect_end();
    return h;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> MultisigModule::init(ByteSpan config) const {
  Decoder d(config);
  const std::uint16_t threshold = d.u16();
  const std::size_t n = d.count_u16(kMaxMembers);  // throws if n > kMaxMembers
  MultisigState st;
  st.config_epoch = 0;
  st.threshold = threshold;
  st.members.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    st.members.push_back(d.fixed<kHashLen>());
  }
  // The creation salt (MDA seed) trails the config. It does not enter the state
  // - the address is derived from it by the caller - but it must be present and
  // exact, so init() consumes it and rejects a config without it.
  std::array<Byte, kSaltLen> salt{};
  d.fixed(std::span<Byte>(salt));
  d.expect_end();
  if (n == 0 || threshold == 0 || threshold > n) {
    throw CodecError("multisig: bad threshold/member count");
  }
  return encode_state(st);
}

namespace {

// Validate and decode a set-config payload against the instance's current epoch.
// Returns the new (threshold, members) or throws CodecError on any problem (so
// apply()'s catch turns it into a clean reject).
struct SetConfig {
  std::uint16_t threshold = 0;
  std::vector<Ed25519PublicKey> members;
};

SetConfig decode_set_config(ByteSpan payload, std::uint64_t current_epoch) {
  Decoder d(payload);
  const std::uint64_t epoch = d.u64();
  SetConfig cfg;
  cfg.threshold = d.u16();
  const std::size_t m = d.count_u16(kMaxMembers);
  cfg.members.reserve(m);
  for (std::size_t i = 0; i < m; ++i) {
    cfg.members.push_back(d.fixed<kHashLen>());
  }
  d.expect_end();
  if (epoch != current_epoch || m == 0 || cfg.threshold == 0 ||
      cfg.threshold > m) {
    throw CodecError("multisig: bad/stale set-config");
  }
  return cfg;
}

}  // namespace

std::optional<SetConfigChange> decode_set_config_payload(ByteSpan payload) {
  try {
    Decoder d(payload);
    SetConfigChange c;
    c.epoch = d.u64();
    c.threshold = d.u16();
    const std::size_t m = d.count_u16(kMaxMembers);
    c.members.reserve(m);
    for (std::size_t i = 0; i < m; ++i) {
      c.members.push_back(d.fixed<kHashLen>());
    }
    d.expect_end();
    if (m == 0 || c.threshold == 0 || c.threshold > m) {
      return std::nullopt;
    }
    return c;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

tier::state::ApplyResult MultisigModule::apply(ByteSpan state,
                                               ByteSpan request) const {
  tier::state::ApplyResult r;  // ok=false until proven
  try {
    Decoder dr(request);
    const std::uint8_t op = dr.u8();
    const std::uint16_t mi = dr.u16();
    const Digest256 digest = dr.fixed<kHashLen>();
    const std::array<Byte, kSigLen> sig = dr.fixed<kSigLen>();
    const std::vector<Byte> payload = dr.bytes_u16(kMaxPayload);
    dr.expect_end();

    if (op != kOpSpend && op != kOpSetConfig && op != kOpSettle) {
      return r;  // unknown op
    }

    auto sto = decode_state(state);
    if (!sto) {
      return r;  // our own state should always decode; be safe regardless
    }
    MultisigState st = std::move(*sto);

    if (mi >= st.members.size()) {
      return r;  // unknown member index
    }

    // A settle report: this member says these authorized spends committed.
    // Members at the threshold reporting a spend take it out of the state.
    if (op == kOpSettle) {
      if (settle_digest(ByteSpan(payload.data(), payload.size())) != digest) {
        return r;
      }
      Decoder dp(ByteSpan(payload.data(), payload.size()));
      const std::uint64_t epoch = dp.u64();
      const std::size_t count = dp.count_u16(kMaxSettleBatch);
      std::vector<Digest256> txs;
      txs.reserve(count);
      for (std::size_t i = 0; i < count; ++i) {
        txs.push_back(dp.fixed<kHashLen>());
      }
      dp.expect_end();
      if (epoch != st.config_epoch || txs.empty()) {
        return r;  // stale signer set, or nothing reported
      }
      if (!tier::crypto::ed25519_verify_strict(
              st.members[mi], ByteSpan(digest.data(), digest.size()),
              ByteSpan(sig.data(), sig.size()))) {
        return r;
      }
      bool changed = false;
      for (const auto& tx : txs) {
        const std::size_t ai = index_of(st.authorized, tx);
        if (ai == st.authorized.size()) {
          continue;  // not (or no longer) authorized here
        }
        std::size_t si = st.spends.size();
        for (std::size_t i = 0; i < st.spends.size(); ++i) {
          if (st.spends[i].tx == tx) {
            si = i;
            break;
          }
        }
        if (si == st.spends.size()) {  // authorized before spends were kept
          st.spends.push_back(MultisigState::AuthorizedSpend{tx, {}, {}});
        }
        auto& by = st.spends[si].settled_by;
        if (std::find(by.begin(), by.end(), mi) != by.end()) {
          continue;  // already reported by this member
        }
        by.push_back(mi);
        changed = true;
        if (by.size() >= st.threshold) {
          st.authorized.erase(st.authorized.begin() +
                              static_cast<std::ptrdiff_t>(ai));
          st.spends.erase(st.spends.begin() + static_cast<std::ptrdiff_t>(si));
        }
      }
      if (!changed) {
        return r;  // nothing new: a duplicate or stale report
      }
      r.ok = true;
      r.state = encode_state(st);
      return r;
    }

    // Op-specific preconditions and digest binding. A spend signs the tx_hash
    // directly (no payload). A set-config signs a domain-separated hash of its
    // payload, which must decode and apply to the current epoch; this both binds
    // the member's signature to the exact change and blocks replay/stale edits.
    if (op == kOpSpend) {
      // Optional payload (encode_spend_payload): the encoded transfer body
      // this tx_hash names, plus recipient key hints. The body must hash to
      // exactly the digest the member signs, so it cannot misdescribe the
      // spend; it only lets the other signers see what they approve. Hints are
      // checked by the signers' clients against the body's output owners.
      if (!payload.empty()) {
        if (payload.size() > kMaxSpendPayload) {
          return r;
        }
        const auto sp =
            decode_spend_payload(ByteSpan(payload.data(), payload.size()));
        if (!sp || tier::codec::tagged_hash(tier::codec::kTransferDomain,
                                            sp->body) != digest) {
          return r;
        }
      }
      for (const auto& h : st.authorized) {
        if (h == digest) {
          return r;  // already authorized: idempotent no-op / replay guard
        }
      }
      // A spend of a coin an authorized spend already consumes can never
      // commit next to it; refuse it before it gathers approvals.
      if (const auto ins = spend_payload_inputs(
              ByteSpan(payload.data(), payload.size()));
          ins && shares_input(*ins, consumed_coins(st))) {
        return r;
      }
    } else {  // kOpSetConfig
      if (payload.size() > kMaxSetConfigPayload) {
        return r;
      }
      if (set_config_digest(ByteSpan(payload.data(), payload.size())) !=
          digest) {
        return r;  // digest does not bind this payload
      }
      (void)decode_set_config(ByteSpan(payload.data(), payload.size()),
                              st.config_epoch);  // validate now; throws->reject
    }

    if (!tier::crypto::ed25519_verify_strict(
            st.members[mi], ByteSpan(digest.data(), digest.size()),
            ByteSpan(sig.data(), sig.size()))) {
      return r;  // bad member signature
    }

    // Find (or open) the proposal for this (op, digest).
    std::size_t pidx = st.pending.size();
    for (std::size_t i = 0; i < st.pending.size(); ++i) {
      if (st.pending[i].op == op && st.pending[i].digest == digest) {
        pidx = i;
        break;
      }
    }
    if (pidx < st.pending.size()) {
      for (const auto idx : st.pending[pidx].approvers) {
        if (idx == mi) {
          return r;  // this member already approved this proposal
        }
      }
      st.pending[pidx].approvers.push_back(mi);
      if (st.pending[pidx].payload.empty() && !payload.empty()) {
        st.pending[pidx].payload = payload;  // a later approval brought the body
      }
    } else {
      if (st.pending.size() >= kMaxPending) {
        return r;  // too many open proposals
      }
      Proposal p;
      p.op = op;
      p.digest = digest;
      p.payload = payload;
      p.approvers.push_back(mi);
      st.pending.push_back(std::move(p));
      pidx = st.pending.size() - 1;
    }

    if (st.pending[pidx].approvers.size() >= st.threshold) {
      if (op == kOpSpend) {
        if (st.authorized.size() >= kMaxAuthorized) {
          return r;  // retention bound reached
        }
        // With a known body: its inputs must still be free, become consumed,
        // and every other open spend of any of them is dropped - only one
        // spend of a coin is ever authorized.
        const std::vector<Byte> body_payload = st.pending[pidx].payload;
        const auto ins = spend_payload_inputs(
            ByteSpan(body_payload.data(), body_payload.size()));
        if (ins && shares_input(*ins, consumed_coins(st))) {
          return r;
        }
        tier::state::Output out;
        out.type = kOutputAuthorizeSpend;
        out.payload.assign(digest.begin(), digest.end());
        r.outputs.push_back(std::move(out));
        st.authorized.push_back(digest);
        st.pending.erase(st.pending.begin() +
                         static_cast<std::ptrdiff_t>(pidx));
        st.spends.push_back(MultisigState::AuthorizedSpend{
            digest, ins ? *ins : std::vector<Digest256>{}, {}});
        if (ins) {
          std::erase_if(st.pending, [&ins](const Proposal& p) {
            if (p.op != kOpSpend) {
              return false;
            }
            const auto other =
                spend_payload_inputs(ByteSpan(p.payload.data(), p.payload.size()));
            return other && shares_input(*other, *ins);
          });
        }
      } else {  // kOpSetConfig reached threshold: rotate the signer set.
        const SetConfig cfg = decode_set_config(
            ByteSpan(st.pending[pidx].payload.data(),
                     st.pending[pidx].payload.size()),
            st.config_epoch);
        st.threshold = cfg.threshold;
        st.members = cfg.members;
        st.config_epoch += 1;
        // Every other open proposal was approved under the OLD signer set and by
        // now-possibly-stale member indices; drop them all so nothing executes
        // against the new set with stale approvals. New proposals re-open fresh.
        st.pending.clear();
        // Settle reports name members by index too: they restart under the
        // new set (the spends stay authorized).
        for (auto& s : st.spends) {
          s.settled_by.clear();
        }
      }
    }

    r.ok = true;
    r.state = encode_state(st);
    return r;
  } catch (const CodecError&) {
    return r;  // malformed request is a clean reject
  }
}

}  // namespace tier::modules::multisig
