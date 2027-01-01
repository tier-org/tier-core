#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/consensus/pbft_messages.hpp"  // CommitProof
#include "tier/consensus/shard_log.hpp"  // ShardLog::Entry
#include "tier/crypto/primitives.hpp"

// Catch-up wire format (design section 6): a replica that fell behind (was down,
// or newly assigned as a replacement) fetches the committed log tail from a peer
// and re-verifies every entry rather than trusting the sender. A SyncRequest
// asks for entries after a seq; a SyncResponse carries a bounded, contiguous run
// of committed entries (request + certified result commitment + shard
// certificate). Verification and folding live in Shard (it has the module, the
// state and the committee); this header is the codec alone, so it is fuzzed in
// isolation like every other decoder of untrusted input.
namespace tier::consensus {

using tier::crypto::Digest256;

inline constexpr std::uint8_t kShardSyncFormat = 1;
// Cap entries per response: bounds a peer's reply and the catch-up step. A
// lagging replica simply sends more requests to span a longer gap.
inline constexpr std::size_t kSyncMaxEntries = 256;
// Cap a response's encoded size too: it travels as one peer frame
// (net::kMaxFrameLen, 64 KiB), and an oversize frame drops the connection, so a
// replica far behind could never catch up. A server stops adding entries at
// this budget (always sending at least one); the lagging side asks again.
inline constexpr std::size_t kSyncMaxResponseBytes = std::size_t{56} * 1024;

// Distinguishes the two sync message bodies when they share a transport channel.
enum class SyncMsgType : std::uint8_t { kRequest = 0, kResponse = 1 };

struct SyncRequest {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t after_seq = 0;      // deliver entries with seq > after_seq
  std::uint16_t max = 0;            // at most this many (capped at kSyncMaxEntries)
  // The asker holds after_seq committed but no commit proof of it (its log
  // predates proofs, or the entry came without one): a server at the same head
  // answers with the proof alone.
  bool want_proof = false;
};

struct SyncResponse {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::vector<ShardLog::Entry> entries;  // ascending seq, contiguous
  // The commit proof of the last entry, when it is the server's head and the
  // proof fits the frame: a replica caught up to it can then prove its
  // committed seq in a view change. With no entries: the proof of the asker's
  // own head (SyncRequest::want_proof).
  std::optional<CommitProof> head_proof;
  // With no entries, instead of a proof: the asker's head seq, which the
  // server wrote before commit proofs were kept (within its legacy head), so
  // there is no proof of it to be had. The asker may count it as legacy too.
  std::optional<std::uint64_t> head_legacy;
};

// [format:1][type:1=kRequest][committee_number:8][committee_hash:32]
//   [after_seq:8][max:2] then [want_proof:1=1] only when set (a request
//   without it is the pre-proof format, accepted both ways)
[[nodiscard]] std::vector<tier::codec::Byte> encode_sync_request(
    const SyncRequest& r);
[[nodiscard]] std::optional<SyncRequest> decode_sync_request(
    tier::codec::ByteSpan input);

// [format:1][type:1=kResponse][committee_number:8][committee_hash:32]
//   [count:2] then count x Entry, where Entry is
//   [seq:8][request:bytes_u32][result_digest:32][certificate:bytes_u32]
//   then, only with a proof, [has_proof:1=1][commit_proof:bytes_u32] (a
//   response without it is the pre-proof format, accepted both ways), or,
//   only with no entries, [2][legacy_seq:8] (head_legacy; an older node
//   refuses such a response, which carries nothing else)
// Rejects count > kSyncMaxEntries, an over-long request/certificate, a
// non-contiguous or non-ascending seq run, a malformed certificate, a proof
// for another seq than the last entry's (with entries), a proof flag of 0,
// or trailing bytes.
[[nodiscard]] std::vector<tier::codec::Byte> encode_sync_response(
    const SyncResponse& r);
[[nodiscard]] std::optional<SyncResponse> decode_sync_response(
    tier::codec::ByteSpan input);

// Drop trailing entries of `r` until its encoding fits `budget` bytes, keeping
// at least the first entry. Used by the serving side (kSyncMaxResponseBytes).
void trim_sync_response(SyncResponse& r, std::size_t budget);

// Peek the message type without fully decoding (nullopt if empty/unknown).
[[nodiscard]] std::optional<SyncMsgType> peek_sync_type(
    tier::codec::ByteSpan input);

}  // namespace tier::consensus
