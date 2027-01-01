#include "tier/consensus/shard_sync.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>

#include "tier/codec/certificate.hpp"
#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/consensus/pbft_messages.hpp"  // kMaxRequestBytes

namespace tier::consensus {
namespace {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::Decoder;
using tier::codec::Encoder;

// The trailing flag of a response: 1 a commit proof follows, this the seq of
// the asker's head that the server holds as legacy (SyncResponse::head_legacy).
constexpr std::uint8_t kHeadLegacyFlag = 2;

}  // namespace

std::vector<Byte> encode_sync_request(const SyncRequest& r) {
  Encoder e;
  e.u8(kShardSyncFormat);
  e.u8(static_cast<std::uint8_t>(SyncMsgType::kRequest));
  e.u64(r.committee_number);
  e.fixed(r.committee_hash);
  e.u64(r.after_seq);
  e.u16(r.max);
  // Only when set: a request without it is byte for byte the one older nodes
  // send and accept.
  if (r.want_proof) {
    e.boolean(true);
  }
  return e.take();
}

std::optional<SyncRequest> decode_sync_request(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kShardSyncFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(SyncMsgType::kRequest)) {
      return std::nullopt;
    }
    SyncRequest r;
    r.committee_number = d.u64();
    r.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
    r.after_seq = d.u64();
    r.max = d.u16();
    if (d.remaining() > 0) {
      r.want_proof = d.boolean();
      if (!r.want_proof) {
        return std::nullopt;  // the flag is written only when set
      }
    }
    d.expect_end();
    return r;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

std::vector<Byte> encode_sync_response(const SyncResponse& r) {
  Encoder e;
  e.u8(kShardSyncFormat);
  e.u8(static_cast<std::uint8_t>(SyncMsgType::kResponse));
  e.u64(r.committee_number);
  e.fixed(r.committee_hash);
  e.count_u16(r.entries.size());  // throws if > u16; caller keeps <= kSyncMaxEntries
  for (const ShardLog::Entry& entry : r.entries) {
    e.u64(entry.seq);
    e.bytes_u32(ByteSpan(entry.request.data(), entry.request.size()));
    e.fixed(entry.result_digest);
    const std::vector<Byte> cert = tier::codec::encode_certificate(entry.certificate);
    e.bytes_u32(ByteSpan(cert.data(), cert.size()));
  }
  // The proof only when there is one: a response without it is byte for byte
  // the one older nodes send and accept.
  if (r.head_proof) {
    e.boolean(true);
    const std::vector<Byte> proof = encode_commit_proof(*r.head_proof);
    e.bytes_u32(ByteSpan(proof.data(), proof.size()));
  } else if (r.head_legacy && r.entries.empty()) {
    e.u8(kHeadLegacyFlag);
    e.u64(*r.head_legacy);
  }
  return e.take();
}

std::optional<SyncResponse> decode_sync_response(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kShardSyncFormat) {
      return std::nullopt;
    }
    if (d.u8() != static_cast<std::uint8_t>(SyncMsgType::kResponse)) {
      return std::nullopt;
    }
    SyncResponse r;
    r.committee_number = d.u64();
    r.committee_hash = d.fixed<tier::crypto::kDigest256Size>();
    const std::size_t count = d.count_u16(kSyncMaxEntries);
    r.entries.reserve(count);
    std::uint64_t prev = 0;
    for (std::size_t i = 0; i < count; ++i) {
      ShardLog::Entry entry;
      entry.seq = d.u64();
      // Entries must be a strictly ascending, contiguous run: the first binds
      // nothing, each later one must be exactly prev+1. A gap or reorder is a
      // malformed response.
      if (i != 0 && entry.seq != prev + 1) {
        return std::nullopt;
      }
      prev = entry.seq;
      entry.request = d.bytes_u32(kMaxRequestBytes);
      entry.result_digest = d.fixed<tier::crypto::kDigest256Size>();
      const std::vector<Byte> cert = d.bytes_u32(kMaxCertificateBytes);
      auto decoded =
          tier::codec::decode_certificate(ByteSpan(cert.data(), cert.size()));
      if (!decoded) {
        return std::nullopt;
      }
      entry.certificate = std::move(*decoded);
      r.entries.push_back(std::move(entry));
    }
    if (d.remaining() > 0) {
      const std::uint8_t flag = d.u8();
      if (flag == kHeadLegacyFlag) {
        if (!r.entries.empty()) {
          return std::nullopt;  // only in place of the proof of the asker's head
        }
        r.head_legacy = d.u64();
        d.expect_end();
        return r;
      }
      if (flag != 1) {
        return std::nullopt;  // the flag is written only with a proof
      }
      const std::vector<Byte> raw = d.bytes_u32(kMaxCommitProofBytes);
      auto proof = decode_commit_proof(ByteSpan(raw.data(), raw.size()));
      if (!proof || (!r.entries.empty() && proof->seq != r.entries.back().seq)) {
        return std::nullopt;
      }
      r.head_proof = std::move(*proof);
    }
    d.expect_end();
    return r;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

void trim_sync_response(SyncResponse& r, std::size_t budget) {
  // Header: format, type, committee_number, committee_hash, count; and the
  // proof flag (written only with a proof; counted always, to keep room).
  std::size_t total = 1 + 1 + 8 + tier::crypto::kDigest256Size + 2 + 1;
  std::size_t keep = 0;
  for (const ShardLog::Entry& entry : r.entries) {
    const std::size_t cert =
        tier::codec::encode_certificate(entry.certificate).size();
    const std::size_t size = 8 + 4 + entry.request.size() +
                             tier::crypto::kDigest256Size + 4 + cert;
    if (keep > 0 && total + size > budget) {
      break;
    }
    total += size;
    ++keep;
  }
  r.entries.erase(r.entries.begin() + static_cast<std::ptrdiff_t>(keep),
                  r.entries.end());
}

std::optional<SyncMsgType> peek_sync_type(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kShardSyncFormat) {
      return std::nullopt;
    }
    const std::uint8_t t = d.u8();
    if (t == static_cast<std::uint8_t>(SyncMsgType::kRequest)) {
      return SyncMsgType::kRequest;
    }
    if (t == static_cast<std::uint8_t>(SyncMsgType::kResponse)) {
      return SyncMsgType::kResponse;
    }
    return std::nullopt;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

}  // namespace tier::consensus
