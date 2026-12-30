#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"  // kMaxCommitteeMembers
#include "tier/codec/defs.hpp"
#include "tier/codec/vote.hpp"  // Signature
#include "tier/crypto/primitives.hpp"

// Wire messages for the minimal PBFT shard-ordering protocol (see
// docs-internal/stateful-modules-shards-design.md section 2). Pure format: the
// strict-decoder discipline of libs/codec applies (one encoding, hard limits,
// reject trailing bytes / unknown versions). These messages are signed, so a
// second valid encoding would be a malleability bug.
//
// Signatures are taken over domain-separated semantic preimages, NOT over the
// wire encoding, so a Prepare signature carried inside a view-change proof can
// be re-verified independently of how the carrying message is framed (the same
// discipline as codec::vote_signing_input).
namespace tier::consensus {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::Signature;
using tier::crypto::Digest256;

inline constexpr std::uint8_t kPbftFormat = 1;
inline constexpr std::string_view kPbftDomain = "tier-pbft-v1";

// A shard is a small committee; reuse the committee bound (64).
inline constexpr std::size_t kMaxShardMembers = tier::codec::kMaxCommitteeMembers;
// Upper bound on a single ordered request's encoded size: what leaves a
// PrePrepare (kPrePrepareOverhead bytes beside its request) and the shard's
// two-byte framing within one 64 KiB transport frame. Every other PBFT message
// is bounded without the request (a view change carries its digest, the
// request goes alone in a CarriedRequest), so the bound does not depend on the
// committee's size.
inline constexpr std::size_t kTransportFrameBytes = std::size_t{64} * 1024;
inline constexpr std::size_t kShardFraming = 2;
inline constexpr std::size_t kPrePrepareOverhead =
    1 + 1 + 8 + 32 + 8 + 8 + 2 + 4 + 32 + 32 + 64;
inline constexpr std::size_t kMaxRequestBytes =
    kTransportFrameBytes - kShardFraming - kPrePrepareOverhead;

// Message kind, also the domain-separation byte in signing preimages. Values are
// wire-stable.
enum class MsgType : std::uint8_t {
  kPrePrepare = 0,
  kPrepare = 1,
  kCommit = 2,
  kViewChange = 3,
  kNewView = 4,
  kCarriedRequest = 5,
};

// Preimage a replica signs for a PrePrepare / Prepare / Commit. Binds the
// committee (hence network + epoch, via committee_hash), the view, the seq, the
// message kind, and both digests (request and the post-apply result).
[[nodiscard]] std::vector<Byte> pbft_signing_input(
    const Digest256& committee_hash, std::uint64_t view, std::uint64_t seq,
    MsgType type, const Digest256& req_digest, const Digest256& result_digest);

// --- Normal-case messages --------------------------------------------------

// Leader's proposal to order `request` as `seq` in `view`. result_digest is the
// leader's claimed post-apply result; each replica recomputes and rejects a
// mismatch, so a faulty leader cannot get a wrong result prepared.
struct PrePrepare {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t view = 0;
  std::uint64_t seq = 0;
  std::uint16_t sender_index = 0;
  std::vector<Byte> request;
  Digest256 req_digest{};
  Digest256 result_digest{};
  Signature sig{};  // over pbft_signing_input(.., kPrePrepare, ..)
};

// A replica (and the leader, for its own proposal) endorsing a prepared value.
struct Prepare {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t view = 0;
  std::uint64_t seq = 0;
  std::uint16_t sender_index = 0;
  Digest256 req_digest{};
  Digest256 result_digest{};
  Signature sig{};  // over pbft_signing_input(.., kPrepare, ..)
};

// A replica committing a prepared value. Carries, besides the PBFT commit
// signature, a result vote: the member's signature over
// codec::vote_signing_input(network_id, committee_hash, result_digest), so that
// 2f+1 commits assemble directly into a codec::Certificate (the shard
// certificate) verifiable by the existing ledger quorum logic.
struct Commit {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t view = 0;
  std::uint64_t seq = 0;
  std::uint16_t sender_index = 0;
  Digest256 req_digest{};
  Digest256 result_digest{};
  Signature sig{};              // over pbft_signing_input(.., kCommit, ..)
  Signature result_vote_sig{};  // over codec::vote_signing_input(.., result_digest)
};

// --- View-change messages --------------------------------------------------

// Proof that a value was prepared (reached 2f+1 Prepares) at `prepared_view` for
// slot `seq`. `prepares` holds >= quorum distinct (member index, Prepare
// signature) pairs, each signature over
// pbft_signing_input(committee_hash, prepared_view, seq, kPrepare, req_digest,
// result_digest). The request itself is named by its digest only; its bytes
// travel to the next leader in a CarriedRequest.
struct PreparedProof {
  std::uint64_t prepared_view = 0;
  std::uint64_t seq = 0;
  Digest256 req_digest{};
  Digest256 result_digest{};
  std::vector<std::pair<std::uint16_t, Signature>> prepares;
};

// A replica's vote to abandon the current view for `new_view`. Carries the
// replica's last committed seq and, if it had prepared a value for the next
// (uncommitted) slot, the proof, so a new leader can safely carry it forward.
// Inside a NewView a view-change carries its claim (the proof's summary, which
// its signature covers) without the prepares: the NewView holds the one proof
// that decides what is carried.
struct ViewChange {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t new_view = 0;
  std::uint16_t sender_index = 0;
  std::uint64_t last_committed_seq = 0;
  bool has_prepared = false;
  PreparedProof prepared;  // meaningful only if has_prepared
  Signature sig{};         // over viewchange_signing_input(..)
};

// The new leader's view installation: >= quorum ViewChange messages (each
// without its prepares) and, when any of them claims a prepared value for the
// carried slot, the proof of the highest such claim - the value the new view
// must carry. The leader then proposes that value in an ordinary PrePrepare of
// the new view; replicas accept no other for the carried slot. Its size does
// not depend on the request's.
struct NewView {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t new_view = 0;
  std::uint16_t sender_index = 0;  // = new_view % n (the new leader)
  std::vector<ViewChange> view_changes;
  bool has_carry = false;
  PreparedProof carry;  // meaningful only if has_carry
  Signature sig{};      // over newview_signing_input(..)
};

// The bytes of a prepared request, sent with a view-change to the leader of
// `new_view` (who must propose it and may not hold it). Unsigned: it is taken
// only when sha256(request) is a digest a received view-change claims.
struct CarriedRequest {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t new_view = 0;
  std::vector<Byte> request;
};

// Preimage signed for a ViewChange: binds committee, new_view, sender, last
// committed, and (if present) the prepared summary (prepared_view, seq,
// req_digest, result_digest). The request itself is bound through req_digest.
[[nodiscard]] std::vector<Byte> viewchange_signing_input(const ViewChange& vc);

// Preimage signed for a NewView: binds committee, new_view, sender, a hash over
// the carried ViewChange set, and the carry proof (if present).
[[nodiscard]] std::vector<Byte> newview_signing_input(const NewView& nv);

// --- Codecs (strict) -------------------------------------------------------

[[nodiscard]] std::vector<Byte> encode_preprepare(const PrePrepare& m);
[[nodiscard]] std::optional<PrePrepare> decode_preprepare(ByteSpan in);

[[nodiscard]] std::vector<Byte> encode_prepare(const Prepare& m);
[[nodiscard]] std::optional<Prepare> decode_prepare(ByteSpan in);

[[nodiscard]] std::vector<Byte> encode_commit(const Commit& m);
[[nodiscard]] std::optional<Commit> decode_commit(ByteSpan in);

[[nodiscard]] std::vector<Byte> encode_view_change(const ViewChange& m);
[[nodiscard]] std::optional<ViewChange> decode_view_change(ByteSpan in);

[[nodiscard]] std::vector<Byte> encode_new_view(const NewView& m);
[[nodiscard]] std::optional<NewView> decode_new_view(ByteSpan in);

[[nodiscard]] std::vector<Byte> encode_carried_request(const CarriedRequest& m);
[[nodiscard]] std::optional<CarriedRequest> decode_carried_request(ByteSpan in);

// A framed PBFT message is [kPbftFormat:1][MsgType:1][body...]; these peek the
// type and dispatch. encode_* above each emit the full framed message.
[[nodiscard]] std::optional<MsgType> peek_msg_type(ByteSpan in);

}  // namespace tier::consensus
