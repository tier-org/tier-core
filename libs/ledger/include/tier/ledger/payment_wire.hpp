#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/vote.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"

// Control-plane framing for owned-object payments (libs/ledger phase, slice 1).
// Each message is a single transport frame: a tier::core::ControlType tag byte
// followed by the existing canonical codec payload, so the node's
// peek_control_type demultiplexes it. Decoders are defensive (untrusted bytes):
// they check the tag, never over-read, and return std::nullopt on anything
// malformed. See docs-internal/payments-v0-design.md.
namespace tier::ledger {

// A finalizing message: the Transfer plus a quorum Certificate over its tx hash.
struct CommitMessage {
  Transfer transfer;
  tier::codec::Certificate cert;
};

[[nodiscard]] std::vector<tier::crypto::Byte> encode_transfer_submit(const Transfer& t);
[[nodiscard]] std::optional<Transfer> decode_transfer_submit(tier::crypto::ByteSpan in);

[[nodiscard]] std::vector<tier::crypto::Byte> encode_transfer_vote(
    const tier::codec::Vote& v);
[[nodiscard]] std::optional<tier::codec::Vote> decode_transfer_vote(
    tier::crypto::ByteSpan in);

// A member's refusal to vote, sent back where a vote would go: the same
// transfer_vote tag with an inner format byte no vote uses, so a node that does
// not know it fails to decode it as a vote and drops it. Unsigned and only
// informational - it tells the submitter why (and, for a conflict, which tx
// holds the coin); it proves nothing and nothing is decided on it.
inline constexpr std::uint8_t kRefusalFormat = 0xF0;
struct TransferRefusal {
  tier::crypto::Digest256 tx_hash{};
  tier::crypto::Ed25519PublicKey member_key{};
  VoteRefusal reason = VoteRefusal::invalid;
  tier::crypto::Digest256 conflict_tx{};  // zero unless reason == conflict
};
[[nodiscard]] std::vector<tier::crypto::Byte> encode_transfer_refusal(
    const TransferRefusal& r);
[[nodiscard]] std::optional<TransferRefusal> decode_transfer_refusal(
    tier::crypto::ByteSpan in);

[[nodiscard]] std::vector<tier::crypto::Byte> encode_transfer_commit(
    const Transfer& t, const tier::codec::Certificate& cert);
[[nodiscard]] std::optional<CommitMessage> decode_transfer_commit(
    tier::crypto::ByteSpan in);

}  // namespace tier::ledger
