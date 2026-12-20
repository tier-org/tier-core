#pragma once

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

[[nodiscard]] std::vector<tier::crypto::Byte> encode_transfer_commit(
    const Transfer& t, const tier::codec::Certificate& cert);
[[nodiscard]] std::optional<CommitMessage> decode_transfer_commit(
    tier::crypto::ByteSpan in);

}  // namespace tier::ledger
