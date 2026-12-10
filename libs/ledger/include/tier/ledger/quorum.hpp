#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/vote.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"

// Quorum logic for the owned-object payment layer: a committee member casts a
// vote over a transaction, and >2/3 of the committee's weight aggregates into a
// certificate. Pure - no storage, no network. The committee version is supplied
// by the caller (resolved from a committee set / version chain elsewhere). See
// payments-v0-design.md sections 4.5 and 5.
namespace tier::ledger {

using tier::codec::Certificate;
using tier::codec::CommitteeVersion;
using tier::codec::Vote;

// Strict >2/3 threshold: signer weight must EXCEED two thirds of the total.
// Integer form (3*signer > 2*total) avoids division; weights are u32 over at
// most 64 members, so the products fit in u64.
[[nodiscard]] bool is_quorum(std::uint64_t signer_weight,
                             std::uint64_t total_weight) noexcept;

// Sum of all member weights in the version.
[[nodiscard]] std::uint64_t committee_total_weight(
    const CommitteeVersion& version) noexcept;

// Index of a member key within the version's member list (members are strictly
// ascending by key), or nullopt if the key is not a member.
[[nodiscard]] std::optional<std::size_t> committee_member_index(
    const CommitteeVersion& version,
    const tier::crypto::Ed25519PublicKey& member_key) noexcept;

// Cast a vote: the member signs vote_signing_input(version.network_id,
// committee_version_hash(version), tx_hash) with its node key. The caller must
// pass the signer whose public key is the member's committee key.
[[nodiscard]] Vote make_vote(const tier::crypto::Ed25519Signer& signer,
                             const CommitteeVersion& version,
                             const tier::crypto::Digest256& tx_hash);

// Verify a single vote against a committee version for a given tx_hash: the
// member must be in the committee and its signature must strict-verify over the
// vote signing input.
[[nodiscard]] bool verify_vote(const Vote& vote, const CommitteeVersion& version,
                               const tier::crypto::Digest256& tx_hash);

// Aggregate votes (all for the same tx_hash under `version`) into a certificate.
// Each vote is verified; non-members, bad signatures and duplicate members are
// dropped. Returns a certificate only if the surviving signer weight reaches
// quorum, else nullopt. Signatures are ordered by ascending member index, in
// step with signer_bitmap.
[[nodiscard]] std::optional<Certificate> assemble_certificate(
    const std::vector<Vote>& votes, const CommitteeVersion& version,
    const tier::crypto::Digest256& tx_hash);

// Verify a certificate against the committee version it names. Checks that the
// version matches (number and hash), that every set bit is a real member, that
// every signature strict-verifies over the vote signing input, and that the
// signer weight reaches quorum.
[[nodiscard]] bool verify_certificate(const Certificate& certificate,
                                      const CommitteeVersion& version);

}  // namespace tier::ledger
