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
// Upper bound on a single ordered request's encoded size. Two messages carry
// a request whole, each in one 64 KiB transport frame beside the shard's
// two-byte framing: its PrePrepare (kPrePrepareOverhead bytes beside it) and,
// once committed, a catch-up response holding it as its only entry with the
// shard certificate (kSyncEntryOverhead, a certificate of every possible
// signer). Every other PBFT message is bounded without the request (a view
// change carries its digest, the request goes alone in a CarriedRequest), so
// the bound does not depend on the committee's size.
inline constexpr std::size_t kTransportFrameBytes = std::size_t{64} * 1024;
inline constexpr std::size_t kShardFraming = 2;
inline constexpr std::size_t kPrePrepareOverhead =
    1 + 1 + 8 + 32 + 8 + 8 + 2 + 4 + 32 + 32 + 64;
// A certificate's largest encoding (format, fixed fields, 64 signatures).
inline constexpr std::size_t kMaxCertificateBytes =
    1 + 8 + 32 + 32 + 8 + 1 + tier::codec::kMaxCertificateSigners * 64;
// A one-entry sync response beside its request: header (format, type,
// committee number and hash, count), the entry's seq, lengths and result
// digest, the certificate, and the (absent) proof flag.
inline constexpr std::size_t kSyncEntryOverhead =
    (1 + 1 + 8 + 32 + 2) + (8 + 4 + 32 + 4) + kMaxCertificateBytes + 1;
inline constexpr std::size_t kMaxRequestBytes =
    kTransportFrameBytes - kShardFraming -
    (kPrePrepareOverhead > kSyncEntryOverhead ? kPrePrepareOverhead : kSyncEntryOverhead);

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

// Proof that a value was committed (reached 2f+1 Commits) at `view` for slot
// `seq`: >= quorum distinct members, each with its Commit signature (over
// pbft_signing_input(committee_hash, view, seq, kCommit, req_digest,
// result_digest)) and its result vote (over codec::vote_signing_input(..,
// result_digest)), so a replica holding the request can decide the slot from
// the proof alone. It is what a view-change's committed seq rests on: a claim
// nobody can prove does not move the carried slot.
struct CommitProofEntry {
  std::uint16_t index = 0;
  Signature commit_sig{};
  Signature vote_sig{};
};
struct CommitProof {
  std::uint64_t view = 0;
  std::uint64_t seq = 0;
  Digest256 req_digest{};
  Digest256 result_digest{};
  std::vector<CommitProofEntry> commits;
};

// A replica's vote to abandon the current view for `new_view`. Carries the
// replica's last committed seq with the proof of that commit (none for seq 0),
// and, if it had prepared a value for the next (uncommitted) slot, the
// prepared proof, so a new leader can safely carry it forward. Inside a
// NewView a view-change carries its claims (the proofs' summaries, which its
// signature covers) without the signatures: the NewView holds the proofs that
// decide the carried slot and value.
struct ViewChange {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t new_view = 0;
  std::uint16_t sender_index = 0;
  std::uint64_t last_committed_seq = 0;
  CommitProof committed;   // meaningful only if last_committed_seq != 0
  bool has_prepared = false;
  PreparedProof prepared;  // meaningful only if has_prepared
  Signature sig{};         // over viewchange_signing_input(..)
};

// The new leader's view installation: >= quorum ViewChange messages (each
// without its signatures), the commit proof of the highest committed seq they
// claim (the carried slot is the next one), and, when any of them claims a
// prepared value for the carried slot, the proof of the highest such claim -
// the value the new view must carry. The leader then proposes that value in an
// ordinary PrePrepare of the new view; replicas accept no other for the
// carried slot. Its size does not depend on the request's.
struct NewView {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t new_view = 0;
  std::uint16_t sender_index = 0;  // = new_view % n (the new leader)
  std::vector<ViewChange> view_changes;
  bool has_base = false;
  CommitProof base;     // meaningful only if has_base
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
// committed and its summary (view, req_digest, result_digest), and (if present)
// the prepared summary (prepared_view, seq, req_digest, result_digest). The
// request itself is bound through req_digest.
[[nodiscard]] std::vector<Byte> viewchange_signing_input(const ViewChange& vc);

// Preimage signed for a NewView: binds committee, new_view, sender, a hash over
// the carried ViewChange set, the base proof and the carry proof (if present).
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

// A commit proof alone (kept by the shard log beside its head, and sent with
// a sync response): [view:8][seq:8][req_digest:32][result_digest:32]
// [count:1] then count x [index:2][commit_sig:64][vote_sig:64], count <=
// kMaxShardMembers.
[[nodiscard]] std::vector<Byte> encode_commit_proof(const CommitProof& p);
[[nodiscard]] std::optional<CommitProof> decode_commit_proof(ByteSpan in);

// What a replica has said, kept durably before it says it, so a restart
// cannot make it contradict itself: the highest view it took part in (sent a
// view-change or a slot vote), the (view, seq) of its last slot vote
// (PrePrepare, Prepare or Commit), and the value it prepared there (the
// prepared certificate and the request), which a view change must carry.
struct PersistedVotes {
  std::uint64_t view = 0;
  std::uint64_t vote_view = 0;
  std::uint64_t vote_seq = 0;
  std::optional<PreparedProof> prepared;
  std::vector<Byte> prepared_request;
};
// [view:8][vote_view:8][vote_seq:8][has_prepared:1]
//   and if set [prepared proof][request:bytes_u32]
[[nodiscard]] std::vector<Byte> encode_persisted_votes(const PersistedVotes& v);
[[nodiscard]] std::optional<PersistedVotes> decode_persisted_votes(ByteSpan in);
// Its largest encoding (a proof of the whole committee).
inline constexpr std::size_t kMaxCommitProofBytes =
    8 + 8 + 32 + 32 + 1 + kMaxShardMembers * (2 + 64 + 64);

[[nodiscard]] std::vector<Byte> encode_carried_request(const CarriedRequest& m);
[[nodiscard]] std::optional<CarriedRequest> decode_carried_request(ByteSpan in);

// A framed PBFT message is [kPbftFormat:1][MsgType:1][body...]; these peek the
// type and dispatch. encode_* above each emit the full framed message.
[[nodiscard]] std::optional<MsgType> peek_msg_type(ByteSpan in);

}  // namespace tier::consensus
