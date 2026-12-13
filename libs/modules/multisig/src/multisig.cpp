#include "tier/modules/multisig/multisig.hpp"

#include <array>
#include <cstddef>
#include <utility>

#include "tier/codec/decoder.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/crypto/ed25519.hpp"

namespace tier::modules::multisig {

namespace {

using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;

constexpr std::size_t kHashLen = 32;
constexpr std::size_t kSigLen = 64;

void put_fixed(Encoder& e, ByteSpan data) { e.fixed(data); }

std::vector<Byte> encode_state(const MultisigState& st) {
  Encoder e;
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
    put_fixed(e, ByteSpan(p.tx_hash.data(), p.tx_hash.size()));
    e.u16(static_cast<std::uint16_t>(p.approvers.size()));
    for (const auto idx : p.approvers) {
      e.u16(idx);
    }
  }
  return e.bytes();
}

}  // namespace

std::vector<Byte> encode_config(std::uint16_t threshold,
                                const std::vector<Ed25519PublicKey>& members) {
  Encoder e;
  e.u16(threshold);
  e.u16(static_cast<std::uint16_t>(members.size()));
  for (const auto& m : members) {
    put_fixed(e, ByteSpan(m.data(), m.size()));
  }
  return e.bytes();
}

std::vector<Byte> encode_approve(const Digest256& tx_hash,
                                 std::uint16_t member_index,
                                 ByteSpan signature) {
  Encoder e;
  put_fixed(e, ByteSpan(tx_hash.data(), tx_hash.size()));
  e.u16(member_index);
  put_fixed(e, signature);  // caller supplies a 64-byte Ed25519 signature
  return e.bytes();
}

std::optional<MultisigState> decode_state(ByteSpan state) {
  try {
    Decoder d(state);
    MultisigState st;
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
      p.tx_hash = d.fixed<kHashLen>();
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
    d.expect_end();
    return st;
  } catch (const CodecError&) {
    return std::nullopt;
  }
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
  st.threshold = threshold;
  st.members.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    st.members.push_back(d.fixed<kHashLen>());
  }
  d.expect_end();
  if (n == 0 || threshold == 0 || threshold > n) {
    throw CodecError("multisig: bad threshold/member count");
  }
  return encode_state(st);
}

tier::state::ApplyResult MultisigModule::apply(ByteSpan state,
                                               ByteSpan request) const {
  tier::state::ApplyResult r;  // ok=false until proven
  try {
    Decoder dr(request);
    const Digest256 tx = dr.fixed<kHashLen>();
    const std::uint16_t mi = dr.u16();
    const std::array<Byte, kSigLen> sig = dr.fixed<kSigLen>();
    dr.expect_end();

    auto sto = decode_state(state);
    if (!sto) {
      return r;  // our own state should always decode; be safe regardless
    }
    MultisigState st = std::move(*sto);

    if (mi >= st.members.size()) {
      return r;  // unknown member index
    }
    for (const auto& h : st.authorized) {
      if (h == tx) {
        return r;  // already authorized: idempotent no-op / replay guard
      }
    }
    if (!tier::crypto::ed25519_verify_strict(
            st.members[mi], ByteSpan(tx.data(), tx.size()),
            ByteSpan(sig.data(), sig.size()))) {
      return r;  // bad member signature
    }

    // Find (or open) the proposal for this tx_hash.
    std::size_t pidx = st.pending.size();
    for (std::size_t i = 0; i < st.pending.size(); ++i) {
      if (st.pending[i].tx_hash == tx) {
        pidx = i;
        break;
      }
    }
    if (pidx < st.pending.size()) {
      for (const auto idx : st.pending[pidx].approvers) {
        if (idx == mi) {
          return r;  // this member already approved this spend
        }
      }
      st.pending[pidx].approvers.push_back(mi);
    } else {
      if (st.pending.size() >= kMaxPending) {
        return r;  // too many open proposals
      }
      Proposal p;
      p.tx_hash = tx;
      p.approvers.push_back(mi);
      st.pending.push_back(std::move(p));
      pidx = st.pending.size() - 1;
    }

    if (st.pending[pidx].approvers.size() >= st.threshold) {
      if (st.authorized.size() >= kMaxAuthorized) {
        return r;  // retention bound reached
      }
      tier::state::Output out;
      out.type = kOutputAuthorizeSpend;
      out.payload.assign(tx.begin(), tx.end());
      r.outputs.push_back(std::move(out));
      st.authorized.push_back(tx);
      st.pending.erase(st.pending.begin() +
                       static_cast<std::ptrdiff_t>(pidx));
    }

    r.ok = true;
    r.state = encode_state(st);
    return r;
  } catch (const CodecError&) {
    return r;  // malformed request is a clean reject
  }
}

}  // namespace tier::modules::multisig
