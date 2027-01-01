#include "tier/consensus/pbft_messages.hpp"

#include <utility>

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/crypto/hash.hpp"

namespace tier::consensus {

namespace {

using tier::codec::Decoder;
using tier::codec::Encoder;

void put_domain(Encoder& e, MsgType type) {
  for (const char c : kPbftDomain) {
    e.u8(static_cast<Byte>(c));
  }
  e.u8(Byte{0});
  e.u8(static_cast<std::uint8_t>(type));
}

// --- body writers / readers (no [format][type] frame) ----------------------

void write_preprepare_body(Encoder& e, const PrePrepare& m) {
  e.u64(m.committee_number);
  e.fixed(m.committee_hash);
  e.u64(m.view);
  e.u64(m.seq);
  e.u16(m.sender_index);
  e.bytes_u32(m.request);
  e.fixed(m.req_digest);
  e.fixed(m.result_digest);
  e.fixed(m.sig);
}

PrePrepare read_preprepare_body(Decoder& d) {
  PrePrepare m;
  m.committee_number = d.u64();
  m.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
  m.view = d.u64();
  m.seq = d.u64();
  m.sender_index = d.u16();
  m.request = d.bytes_u32(kMaxRequestBytes);
  m.req_digest = d.fixed<tier::crypto::kDigest256Size>();
  m.result_digest = d.fixed<tier::crypto::kDigest256Size>();
  m.sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
  return m;
}

void write_prepare_body(Encoder& e, const Prepare& m) {
  e.u64(m.committee_number);
  e.fixed(m.committee_hash);
  e.u64(m.view);
  e.u64(m.seq);
  e.u16(m.sender_index);
  e.fixed(m.req_digest);
  e.fixed(m.result_digest);
  e.fixed(m.sig);
}

Prepare read_prepare_body(Decoder& d) {
  Prepare m;
  m.committee_number = d.u64();
  m.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
  m.view = d.u64();
  m.seq = d.u64();
  m.sender_index = d.u16();
  m.req_digest = d.fixed<tier::crypto::kDigest256Size>();
  m.result_digest = d.fixed<tier::crypto::kDigest256Size>();
  m.sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
  return m;
}

void write_commit_body(Encoder& e, const Commit& m) {
  e.u64(m.committee_number);
  e.fixed(m.committee_hash);
  e.u64(m.view);
  e.u64(m.seq);
  e.u16(m.sender_index);
  e.fixed(m.req_digest);
  e.fixed(m.result_digest);
  e.fixed(m.sig);
  e.fixed(m.result_vote_sig);
}

Commit read_commit_body(Decoder& d) {
  Commit m;
  m.committee_number = d.u64();
  m.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
  m.view = d.u64();
  m.seq = d.u64();
  m.sender_index = d.u16();
  m.req_digest = d.fixed<tier::crypto::kDigest256Size>();
  m.result_digest = d.fixed<tier::crypto::kDigest256Size>();
  m.sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
  m.result_vote_sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
  return m;
}

void write_prepared_proof(Encoder& e, const PreparedProof& p) {
  e.u64(p.prepared_view);
  e.u64(p.seq);
  e.fixed(p.req_digest);
  e.fixed(p.result_digest);
  e.count_u8(p.prepares.size());
  for (const auto& [idx, sig] : p.prepares) {
    e.u16(idx);
    e.fixed(sig);
  }
}

PreparedProof read_prepared_proof(Decoder& d) {
  PreparedProof p;
  p.prepared_view = d.u64();
  p.seq = d.u64();
  p.req_digest = d.fixed<tier::crypto::kDigest256Size>();
  p.result_digest = d.fixed<tier::crypto::kDigest256Size>();
  const std::size_t n = d.count_u8(kMaxShardMembers);
  p.prepares.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    const std::uint16_t idx = d.u16();
    const Signature sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
    p.prepares.emplace_back(idx, sig);
  }
  return p;
}

void write_commit_proof(Encoder& e, const CommitProof& p) {
  e.u64(p.view);
  e.u64(p.seq);
  e.fixed(p.req_digest);
  e.fixed(p.result_digest);
  e.count_u8(p.commits.size());
  for (const auto& c : p.commits) {
    e.u16(c.index);
    e.fixed(c.commit_sig);
    e.fixed(c.vote_sig);
  }
}

CommitProof read_commit_proof(Decoder& d) {
  CommitProof p;
  p.view = d.u64();
  p.seq = d.u64();
  p.req_digest = d.fixed<tier::crypto::kDigest256Size>();
  p.result_digest = d.fixed<tier::crypto::kDigest256Size>();
  const std::size_t n = d.count_u8(kMaxShardMembers);
  p.commits.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    CommitProofEntry c;
    c.index = d.u16();
    c.commit_sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
    c.vote_sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
    p.commits.push_back(c);
  }
  return p;
}

void write_view_change_body(Encoder& e, const ViewChange& m) {
  e.u64(m.committee_number);
  e.fixed(m.committee_hash);
  e.u64(m.new_view);
  e.u16(m.sender_index);
  e.u64(m.last_committed_seq);
  if (m.last_committed_seq != 0) {
    write_commit_proof(e, m.committed);
  }
  e.boolean(m.has_prepared);
  if (m.has_prepared) {
    write_prepared_proof(e, m.prepared);
  }
  e.fixed(m.sig);
}

ViewChange read_view_change_body(Decoder& d) {
  ViewChange m;
  m.committee_number = d.u64();
  m.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
  m.new_view = d.u64();
  m.sender_index = d.u16();
  m.last_committed_seq = d.u64();
  if (m.last_committed_seq != 0) {
    m.committed = read_commit_proof(d);
    if (m.committed.seq != m.last_committed_seq) {
      throw tier::codec::CodecError("pbft: commit proof for another seq");
    }
  }
  m.has_prepared = d.boolean();
  if (m.has_prepared) {
    m.prepared = read_prepared_proof(d);
  }
  m.sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
  return m;
}

void write_new_view_body(Encoder& e, const NewView& m) {
  e.u64(m.committee_number);
  e.fixed(m.committee_hash);
  e.u64(m.new_view);
  e.u16(m.sender_index);
  e.count_u8(m.view_changes.size());
  for (const auto& vc : m.view_changes) {
    write_view_change_body(e, vc);
  }
  e.boolean(m.has_base);
  if (m.has_base) {
    write_commit_proof(e, m.base);
  }
  e.boolean(m.has_carry);
  if (m.has_carry) {
    write_prepared_proof(e, m.carry);
  }
  e.fixed(m.sig);
}

NewView read_new_view_body(Decoder& d) {
  NewView m;
  m.committee_number = d.u64();
  m.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
  m.new_view = d.u64();
  m.sender_index = d.u16();
  const std::size_t n = d.count_u8(kMaxShardMembers);
  m.view_changes.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    m.view_changes.push_back(read_view_change_body(d));
  }
  m.has_base = d.boolean();
  if (m.has_base) {
    m.base = read_commit_proof(d);
  }
  m.has_carry = d.boolean();
  if (m.has_carry) {
    m.carry = read_prepared_proof(d);
  }
  m.sig = d.fixed<tier::crypto::kEd25519SignatureSize>();
  return m;
}

void write_carried_request_body(Encoder& e, const CarriedRequest& m) {
  e.u64(m.committee_number);
  e.fixed(m.committee_hash);
  e.u64(m.new_view);
  e.bytes_u32(m.request);
}

CarriedRequest read_carried_request_body(Decoder& d) {
  CarriedRequest m;
  m.committee_number = d.u64();
  m.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
  m.new_view = d.u64();
  m.request = d.bytes_u32(kMaxRequestBytes);
  return m;
}

}  // namespace

std::vector<Byte> pbft_signing_input(const Digest256& committee_hash,
                                     std::uint64_t view, std::uint64_t seq,
                                     MsgType type, const Digest256& req_digest,
                                     const Digest256& result_digest) {
  Encoder e;
  put_domain(e, type);
  e.u64(view);
  e.u64(seq);
  e.fixed(committee_hash);
  e.fixed(req_digest);
  e.fixed(result_digest);
  return e.take();
}

std::vector<Byte> viewchange_signing_input(const ViewChange& vc) {
  Encoder e;
  put_domain(e, MsgType::kViewChange);
  e.u64(vc.committee_number);
  e.fixed(vc.committee_hash);
  e.u64(vc.new_view);
  e.u16(vc.sender_index);
  e.u64(vc.last_committed_seq);
  if (vc.last_committed_seq != 0) {
    e.u64(vc.committed.view);
    e.fixed(vc.committed.req_digest);
    e.fixed(vc.committed.result_digest);
  }
  e.boolean(vc.has_prepared);
  if (vc.has_prepared) {
    e.u64(vc.prepared.prepared_view);
    e.u64(vc.prepared.seq);
    e.fixed(vc.prepared.req_digest);
    e.fixed(vc.prepared.result_digest);
  }
  return e.take();
}

std::vector<Byte> newview_signing_input(const NewView& nv) {
  // Bind the carried view-change set by a hash over their canonical encodings.
  Encoder vcs;
  for (const auto& vc : nv.view_changes) {
    vcs.fixed(encode_view_change(vc));
  }
  const tier::crypto::Digest256 vc_hash = tier::crypto::sha256(vcs.bytes());

  Encoder e;
  put_domain(e, MsgType::kNewView);
  e.u64(nv.committee_number);
  e.fixed(nv.committee_hash);
  e.u64(nv.new_view);
  e.u16(nv.sender_index);
  e.fixed(vc_hash);
  e.boolean(nv.has_base);
  if (nv.has_base) {
    write_commit_proof(e, nv.base);
  }
  e.boolean(nv.has_carry);
  if (nv.has_carry) {
    write_prepared_proof(e, nv.carry);
  }
  return e.take();
}

std::vector<Byte> encode_preprepare(const PrePrepare& m) {
  Encoder e;
  e.u8(kPbftFormat);
  e.u8(static_cast<std::uint8_t>(MsgType::kPrePrepare));
  write_preprepare_body(e, m);
  return e.take();
}

std::optional<PrePrepare> decode_preprepare(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(MsgType::kPrePrepare)) {
      return std::nullopt;
    }
    PrePrepare m = read_preprepare_body(d);
    d.expect_end();
    return m;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_prepare(const Prepare& m) {
  Encoder e;
  e.u8(kPbftFormat);
  e.u8(static_cast<std::uint8_t>(MsgType::kPrepare));
  write_prepare_body(e, m);
  return e.take();
}

std::optional<Prepare> decode_prepare(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(MsgType::kPrepare)) {
      return std::nullopt;
    }
    Prepare m = read_prepare_body(d);
    d.expect_end();
    return m;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_commit(const Commit& m) {
  Encoder e;
  e.u8(kPbftFormat);
  e.u8(static_cast<std::uint8_t>(MsgType::kCommit));
  write_commit_body(e, m);
  return e.take();
}

std::optional<Commit> decode_commit(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(MsgType::kCommit)) {
      return std::nullopt;
    }
    Commit m = read_commit_body(d);
    d.expect_end();
    return m;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_view_change(const ViewChange& m) {
  Encoder e;
  e.u8(kPbftFormat);
  e.u8(static_cast<std::uint8_t>(MsgType::kViewChange));
  write_view_change_body(e, m);
  return e.take();
}

std::optional<ViewChange> decode_view_change(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(MsgType::kViewChange)) {
      return std::nullopt;
    }
    ViewChange m = read_view_change_body(d);
    d.expect_end();
    return m;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_new_view(const NewView& m) {
  Encoder e;
  e.u8(kPbftFormat);
  e.u8(static_cast<std::uint8_t>(MsgType::kNewView));
  write_new_view_body(e, m);
  return e.take();
}

std::optional<NewView> decode_new_view(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(MsgType::kNewView)) {
      return std::nullopt;
    }
    NewView m = read_new_view_body(d);
    d.expect_end();
    return m;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_commit_proof(const CommitProof& p) {
  Encoder e;
  write_commit_proof(e, p);
  return e.take();
}

std::optional<CommitProof> decode_commit_proof(ByteSpan in) {
  try {
    Decoder d(in);
    CommitProof p = read_commit_proof(d);
    d.expect_end();
    return p;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_persisted_votes(const PersistedVotes& v) {
  Encoder e;
  e.u64(v.view);
  e.u64(v.vote_view);
  e.u64(v.vote_seq);
  e.boolean(v.prepared.has_value());
  if (v.prepared) {
    write_prepared_proof(e, *v.prepared);
    e.bytes_u32(ByteSpan(v.prepared_request.data(), v.prepared_request.size()));
  }
  return e.take();
}

std::optional<PersistedVotes> decode_persisted_votes(ByteSpan in) {
  try {
    Decoder d(in);
    PersistedVotes v;
    v.view = d.u64();
    v.vote_view = d.u64();
    v.vote_seq = d.u64();
    if (d.boolean()) {
      v.prepared = read_prepared_proof(d);
      v.prepared_request = d.bytes_u32(kMaxRequestBytes);
    }
    d.expect_end();
    return v;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_carried_request(const CarriedRequest& m) {
  Encoder e;
  e.u8(kPbftFormat);
  e.u8(static_cast<std::uint8_t>(MsgType::kCarriedRequest));
  write_carried_request_body(e, m);
  return e.take();
}

std::optional<CarriedRequest> decode_carried_request(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(MsgType::kCarriedRequest)) {
      return std::nullopt;
    }
    CarriedRequest m = read_carried_request_body(d);
    d.expect_end();
    return m;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::optional<MsgType> peek_msg_type(ByteSpan in) {
  try {
    Decoder d(in);
    if (d.u8() != kPbftFormat) {
      return std::nullopt;
    }
    const std::uint8_t t = d.u8();
    switch (static_cast<MsgType>(t)) {
      case MsgType::kPrePrepare:
      case MsgType::kPrepare:
      case MsgType::kCommit:
      case MsgType::kViewChange:
      case MsgType::kNewView:
      case MsgType::kCarriedRequest:
        return static_cast<MsgType>(t);
    }
    return std::nullopt;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

}  // namespace tier::consensus
