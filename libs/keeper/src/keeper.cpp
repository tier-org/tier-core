#include "tier/keeper/keeper.hpp"

#include <algorithm>
#include <utility>

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"
#include "tier/core/control.hpp"

namespace tier::keeper {
namespace {

using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;

constexpr std::size_t kKeyLen = 32;
constexpr std::size_t kSigLen = tier::crypto::kEd25519SignatureSize;
constexpr std::size_t kMaxBlob = std::size_t{1} << 20;
// Ids in one delete request.
constexpr std::size_t kMaxAckIds = 1024;

ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

bool known_type(std::uint8_t t) {
  return t >= static_cast<std::uint8_t>(RecordType::message) &&
         t <= static_cast<std::uint8_t>(RecordType::genesis);
}

void put_record(Encoder& e, const Record& r) {
  e.u8(static_cast<std::uint8_t>(r.type));
  e.fixed(r.recipient);
  e.u64(r.expires);
  e.fixed(r.payer);
  e.bytes_u32(r.data);
}

Record get_record(Decoder& d) {
  Record r;
  const std::uint8_t t = d.u8();
  if (!known_type(t)) {
    throw CodecError("keeper: unknown record type");
  }
  r.type = static_cast<RecordType>(t);
  r.recipient = d.fixed<kKeyLen>();
  r.expires = d.u64();
  r.payer = d.fixed<kKeyLen>();
  r.data = d.bytes_u32(kMaxRecordData);
  return r;
}

}  // namespace

const char* expiry_error(const Record& r, std::uint64_t now) {
  switch (r.type) {
    case RecordType::message:
    case RecordType::proposal:
      if (r.expires <= now || r.expires > now + kMaxTtl) {
        return "expiry must be within 30 days";
      }
      return "";
    case RecordType::utxo:
      // A copy seen in transit put with a short expiry would otherwise drop
      // it (and the id leaves the expiry out, so the recipient's own put
      // would be refused).
      if (r.expires != 0) {
        return "a utxo record is kept until its coins are spent (expiry must be 0)";
      }
      return "";
    case RecordType::genesis:
      return "";
  }
  return "";
}

Digest256 record_id(const Record& r) {
  Encoder e;
  e.u8(static_cast<std::uint8_t>(r.type));
  e.fixed(r.recipient);
  e.bytes_u32(r.data);
  return tier::codec::tagged_hash("tier-keeper-rec-v1", e.bytes());
}

Bytes encode_record(const Record& r) {
  Encoder e;
  put_record(e, r);
  return e.take();
}

std::optional<Record> decode_record(ByteSpan b) {
  try {
    Decoder d(b);
    auto r = get_record(d);
    d.expect_end();
    return r;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::vector<Ed25519PublicKey> responsible(const std::vector<Ed25519PublicKey>& keepers,
                                          const Digest256& recipient, std::size_t replicas) {
  std::vector<std::pair<Digest256, Ed25519PublicKey>> ranked;
  ranked.reserve(keepers.size());
  for (const auto& k : keepers) {
    Encoder e;
    e.fixed(k);
    e.fixed(recipient);
    ranked.emplace_back(tier::codec::tagged_hash("tier-keeper-rank-v1", e.bytes()), k);
  }
  std::sort(ranked.begin(), ranked.end(),
            [](const auto& a, const auto& b) { return a.first > b.first; });
  std::vector<Ed25519PublicKey> out;
  for (const auto& [w, k] : ranked) {
    if (out.size() >= replicas) {
      break;
    }
    if (std::find(out.begin(), out.end(), k) == out.end()) {
      out.push_back(k);
    }
  }
  return out;
}

Bytes encode_bare_commit(const tier::codec::TransferBody& body,
                         const tier::codec::Certificate& cert) {
  Encoder e;
  e.u8(kBareCommitTag);
  e.bytes_u32(tier::codec::encode_transfer_body(body));
  e.bytes_u32(tier::codec::encode_certificate(cert));
  return e.take();
}

std::optional<BareCommit> decode_bare_commit(ByteSpan b) {
  try {
    Decoder d(b);
    if (d.u8() != kBareCommitTag) {
      return std::nullopt;
    }
    const auto body_bytes = d.bytes_u32(kMaxBlob);
    const auto cert_bytes = d.bytes_u32(kMaxBlob);
    d.expect_end();
    auto body = tier::codec::decode_transfer_body(span(body_bytes));
    auto cert = tier::codec::decode_certificate(span(cert_bytes));
    if (!body || !cert || cert->tx_hash != tier::codec::transfer_tx_hash(*body)) {
      return std::nullopt;
    }
    return BareCommit{std::move(*body), std::move(*cert)};
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_genesis_data(std::uint16_t index) {
  Encoder e;
  e.u16(index);
  return e.take();
}

std::optional<std::uint16_t> decode_genesis_data(ByteSpan b) {
  try {
    Decoder d(b);
    const std::uint16_t i = d.u16();
    d.expect_end();
    return i;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

// ---- Access ----

Digest256 access_digest(std::string_view network, const Access& a) {
  Encoder e;
  e.bytes_u16(ByteSpan(reinterpret_cast<const Byte*>(network.data()), network.size()));
  e.u8(a.op);
  e.fixed(a.recipient);
  e.u64(a.from);
  e.count_u16(a.ids.size());
  for (const auto& id : a.ids) {
    e.fixed(id);
  }
  e.u64(a.ts);
  e.fixed(a.key);
  return tier::codec::tagged_hash("tier-keeper-access-v1", e.bytes());
}

Access sign_access(std::string_view network, Access a,
                   const tier::crypto::NodeIdentity& id) {
  a.key = id.public_key();
  const auto d = access_digest(network, a);
  const auto sig = id.signer().sign(ByteSpan(d.data(), d.size()));
  std::copy_n(sig.begin(), std::min(sig.size(), a.sig.size()), a.sig.begin());
  return a;
}

Bytes encode_access(const Access& a) {
  Encoder e;
  e.u8(a.op);
  e.fixed(a.recipient);
  e.u64(a.from);
  e.count_u16(a.ids.size());
  for (const auto& id : a.ids) {
    e.fixed(id);
  }
  e.u64(a.ts);
  e.fixed(a.key);
  e.fixed(a.sig);
  return e.take();
}

std::optional<Access> decode_access(std::string_view network, ByteSpan b) {
  try {
    Decoder d(b);
    Access a;
    a.op = d.u8();
    if (a.op != kAccessGet && a.op != kAccessAck) {
      return std::nullopt;
    }
    a.recipient = d.fixed<kKeyLen>();
    a.from = d.u64();
    const std::size_t n = d.count_u16(kMaxAckIds);
    a.ids.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      a.ids.push_back(d.fixed<kKeyLen>());
    }
    a.ts = d.u64();
    a.key = d.fixed<kKeyLen>();
    a.sig = d.fixed<kSigLen>();
    d.expect_end();
    const auto digest = access_digest(network, a);
    if (!tier::crypto::ed25519_verify_strict(a.key, digest, a.sig)) {
      return std::nullopt;
    }
    return a;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<Access> ack_proof(std::string_view network, ByteSpan proof,
                                const Digest256& id, const Digest256& recipient) {
  auto a = decode_access(network, proof);
  if (!a || a->op != kAccessAck || a->recipient != recipient ||
      std::find(a->ids.begin(), a->ids.end(), id) == a->ids.end()) {
    return std::nullopt;
  }
  return a;
}

// ---- Pages ----

Bytes encode_page(const Page& p) {
  Encoder e;
  e.u64(p.next);
  e.boolean(p.more);
  e.count_u32(p.records.size());
  for (const auto& r : p.records) {
    put_record(e, r);
  }
  return e.take();
}

std::optional<Page> decode_page(ByteSpan b) {
  try {
    Decoder d(b);
    Page p;
    p.next = d.u64();
    p.more = d.boolean();
    const std::size_t n = d.count_u32(kMaxPageBytes);
    for (std::size_t i = 0; i < n; ++i) {
      p.records.push_back(get_record(d));
    }
    d.expect_end();
    return p;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_changes(const Changes& c) {
  Encoder e;
  e.u64(c.next);
  e.boolean(c.more);
  e.count_u32(c.changes.size());
  for (const auto& ch : c.changes) {
    e.u64(ch.seq);
    e.boolean(ch.deleted);
    if (ch.deleted) {
      e.fixed(ch.id);
      e.fixed(ch.recipient);
      e.u32(ch.proof);
    } else {
      put_record(e, ch.record);
    }
  }
  e.count_u32(c.proofs.size());
  for (const auto& p : c.proofs) {
    e.bytes_u32(p);
  }
  return e.take();
}

std::optional<Changes> decode_changes(ByteSpan b) {
  try {
    Decoder d(b);
    Changes c;
    c.next = d.u64();
    c.more = d.boolean();
    const std::size_t n = d.count_u32(kMaxPageBytes);
    for (std::size_t i = 0; i < n; ++i) {
      Change ch;
      ch.seq = d.u64();
      ch.deleted = d.boolean();
      if (ch.deleted) {
        ch.id = d.fixed<kKeyLen>();
        ch.recipient = d.fixed<kKeyLen>();
        ch.proof = d.u32();
      } else {
        ch.record = get_record(d);
      }
      c.changes.push_back(std::move(ch));
    }
    const std::size_t np = d.count_u32(kMaxPageBytes);
    for (std::size_t i = 0; i < np; ++i) {
      c.proofs.push_back(d.bytes_u32(kMaxBlob));
    }
    d.expect_end();
    for (const auto& ch : c.changes) {
      if (ch.deleted && ch.proof != kNoProof && ch.proof >= c.proofs.size()) {
        return std::nullopt;
      }
    }
    return c;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

// ---- Frames ----

Bytes frame(Kind kind, std::uint64_t nonce, ByteSpan body) {
  Encoder e;
  e.u8(static_cast<std::uint8_t>(tier::core::ControlType::keeper_message));
  e.u8(static_cast<std::uint8_t>(kind));
  e.u64(nonce);
  e.fixed(body);
  return e.take();
}

std::optional<Frame> parse_frame(ByteSpan payload) {
  try {
    Decoder d(payload);
    if (d.u8() != static_cast<std::uint8_t>(tier::core::ControlType::keeper_message)) {
      return std::nullopt;
    }
    Frame f;
    const std::uint8_t k = d.u8();
    if (k < static_cast<std::uint8_t>(Kind::kPut) ||
        k > static_cast<std::uint8_t>(Kind::kChanges)) {
      return std::nullopt;
    }
    f.kind = static_cast<Kind>(k);
    f.nonce = d.u64();
    f.body = d.rest();
    return f;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_result(bool ok, const std::string& text) {
  Encoder e;
  e.boolean(ok);
  e.bytes_u16(ByteSpan(reinterpret_cast<const Byte*>(text.data()),
                       std::min<std::size_t>(text.size(), 1024)));
  return e.take();
}

std::optional<Result> decode_result(ByteSpan b) {
  try {
    Decoder d(b);
    Result r;
    r.ok = d.boolean();
    const auto t = d.bytes_u16(1024);
    r.text.assign(t.begin(), t.end());
    d.expect_end();
    return r;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

}  // namespace tier::keeper
