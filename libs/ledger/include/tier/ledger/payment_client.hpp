#pragma once

#include <cstdint>
#include <optional>

#include "tier/codec/coin.hpp"      // Owner
#include "tier/codec/transfer.hpp"  // Output
#include "tier/crypto/ed25519.hpp"
#include "tier/ledger/spend.hpp"  // Transfer, CommitteeVersion

// Client-side transfer construction (libs/ledger): the pure, signed-wire part of
// spending a coin. The network orchestration (submit -> collect votes ->
// assemble_certificate -> commit) lives in the client application; this is only
// the piece worth unit-testing on its own. v0 covers the single-genesis-input
// spend the bootstrap enables.
namespace tier::ledger {

using tier::codec::Owner;

// Build and sign a transfer that spends ONE genesis coin. The coin sits at
// `genesis_index`; `coin` is its creating output (owner, asset_id, amount); and
// `owner` is the key that owns it - coin.owner must be a single-key owner
// (kind 1) with id == sha256(owner.public_key()). Pays `amount` of coin.asset_id
// to `recipient` and returns the remainder (coin.amount - amount - fee) to the
// owner as change (no change output when the remainder is zero).
//
// Returns std::nullopt if the owner key does not own the coin, amount == 0, or
// amount + fee exceeds coin.amount (conservation would fail). A genesis input
// needs no input proof, so the result carries none.
[[nodiscard]] std::optional<Transfer> build_genesis_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    std::uint16_t genesis_index, const Output& coin, const Owner& recipient,
    std::uint64_t amount, std::uint64_t fee);

}  // namespace tier::ledger
