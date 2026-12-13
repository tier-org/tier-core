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
// Upper bound on a single ordered request's encoded size.
inline constexpr std::size_t kMaxRequestBytes = std::size_t{64} * 1024;

// Message kind, also the domain-separation byte in signing preimages. Values are
// wire-stable.
enum class MsgType : std::uint8_t {
  kPrePrepare = 0,
  kPrepare = 1,
  kCommit = 2,
  kViewChange = 3,
  kNewView = 4,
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
// result_digest).
struct PreparedProof {
  std::uint64_t prepared_view = 0;
  std::uint64_t seq = 0;
  std::vector<Byte> request;
  Digest256 req_digest{};
  Digest256 result_digest{};
  std::vector<std::pair<std::uint16_t, Signature>> prepares;
};

// A replica's vote to abandon the current view for `new_view`. Carries the
// replica's last committed seq and, if it had prepared a value for the next
// (uncommitted) slot, the proof, so a new leader can safely carry it forward.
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

// The new leader's view installation: >= quorum ViewChange messages as proof,
// plus the re-proposed PrePrepare for the carried-forward slot (if any value was
// prepared among the view-changes).
struct NewView {
  std::uint64_t committee_number = 0;
  Digest256 committee_hash{};
  std::uint64_t new_view = 0;
  std::uint16_t sender_index = 0;  // = new_view % n (the new leader)
  std::vector<ViewChange> view_changes;
  bool has_proposal = false;
  PrePrepare proposal;  // meaningful only if has_proposal
  Signature sig{};      // over newview_signing_input(..)
};

// Preimage signed for a ViewChange: binds committee, new_view, sender, last
// committed, and (if present) the prepared summary (prepared_view, seq,
// req_digest, result_digest). The request itself is bound through req_digest.
[[nodiscard]] std::vector<Byte> viewchange_signing_input(const ViewChange& vc);

// Preimage signed for a NewView: binds committee, new_view, sender, a hash over
// the carried ViewChange set, and the proposal summary (if present).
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

// A framed PBFT message is [kPbftFormat:1][MsgType:1][body...]; these peek the
// type and dispatch. encode_* above each emit the full framed message.
[[nodiscard]] std::optional<MsgType> peek_msg_type(ByteSpan in);

}  // namespace tier::consensus
