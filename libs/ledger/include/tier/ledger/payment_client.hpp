#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/coin.hpp"      // Owner
#include "tier/codec/transfer.hpp"  // Output, TransferBody
#include "tier/crypto/ed25519.hpp"
#include "tier/ledger/spend.hpp"  // Transfer, CommitteeVersion, Certificate

// Client-side transfer construction (libs/ledger): the pure, signed-wire part of
// spending a coin, plus the pure output-scan a wallet uses to learn the coins it
// owns. The network orchestration (submit -> collect votes ->
// assemble_certificate -> commit) and persistence live in the client
// application; this is the piece worth unit-testing on its own.
namespace tier::ledger {

using tier::codec::Owner;
using tier::codec::TransferBody;

// One coin to spend: its creating output and where it comes from - a genesis
// coin (its index) or an output of a committed transaction (that transaction's
// body and certificate, the input proof, and the output's index).
struct SpendCoin {
  Output coin;  // owner, asset_id, amount
  tier::codec::InputSource source = tier::codec::InputSource::genesis;
  std::uint16_t genesis_index = 0;
  TransferBody parent_body;  // transaction coins
  Certificate parent_cert;
  std::uint16_t output_index = 0;
};

// The SpendCoin for parent_body.outputs[output_index]; nullopt if out of range.
[[nodiscard]] std::optional<SpendCoin> tx_spend_coin(
    const TransferBody& parent_body, const Certificate& parent_cert,
    std::uint16_t output_index);

// Build a transfer spending all of `coins` (1..kMaxTransferInputs, distinct,
// one asset, one owner), paying `amount` to `recipient` and the remainder
// (sum - amount - fee) back to that owner as change (no change output when it
// is zero). Inputs keep the order of `coins`, so the same coins in the same
// order give the same tx. With `owner`: single-key coins (kind 1) owned by that
// key, each input signed by it. Without (nullptr): coins of one module (kind
// module, one MDA), keyless - zero owner_pub and witnesses; the module's shard
// authorizes the tx_hash. nullopt if any of that does not hold, amount == 0,
// or amount + fee exceeds the coins (no overflow).
[[nodiscard]] std::optional<Transfer> build_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer* owner,
    const std::vector<SpendCoin>& coins, const Owner& recipient,
    std::uint64_t amount, std::uint64_t fee);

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

// Build a transfer that spends ONE genesis coin owned by a module (kind=module,
// MDA). A module coin is keyless, so this takes no signer: the input's owner_pub
// and witness are left zero, and the spend is authorized at validation time by
// the owning shard's module authority attesting this transfer's tx_hash (the
// multisig approvals). `coin` is the coin's creating output; coin.owner must be a
// module owner (kind=module) whose id is the instance's MDA. Pays `amount` of
// coin.asset_id to `recipient` and returns the remainder as change to the SAME
// module (its MDA), so change stays under the multisig (no change output when the
// remainder is zero). Returns std::nullopt if coin.owner is not a module owner,
// amount == 0, or amount + fee exceeds coin.amount. A genesis input needs no
// input proof, so the result carries none.
[[nodiscard]] std::optional<Transfer> build_genesis_module_spend(
    const CommitteeVersion& committee, std::uint16_t genesis_index,
    const Output& coin, const Owner& recipient, std::uint64_t amount,
    std::uint64_t fee);

// Build and sign a transfer that spends ONE coin created by a prior transaction.
// `parent_body` is that transaction's signed body and `parent_cert` its quorum
// certificate (together the input proof); the spent coin is
// parent_body.outputs[output_index]. `owner` must own that output (kind 1,
// id == sha256(owner.public_key())). Pays `amount` of the coin's asset to
// `recipient` and returns the remainder as change to the owner (no change output
// when the remainder is zero). The result carries the one input proof.
//
// Returns std::nullopt if output_index is out of range, the owner key does not
// own the output, amount == 0, or amount + fee exceeds the coin (conservation
// would fail). The caller is expected to have verified parent_cert already.
[[nodiscard]] std::optional<Transfer> build_tx_spend(
    const CommitteeVersion& committee, const tier::crypto::Ed25519Signer& owner,
    const TransferBody& parent_body, const Certificate& parent_cert,
    std::uint16_t output_index, const Owner& recipient, std::uint64_t amount,
    std::uint64_t fee);

// The module counterpart of build_tx_spend: spend ONE module-owned coin that a
// prior transaction created (e.g. a multisig's change). Keyless like
// build_genesis_module_spend (zero owner_pub and witness; the module authority
// attests the tx_hash), with the parent body + certificate as its input proof.
// Change returns to the same module. nullopt if the output is not module-owned,
// out of range, amount == 0, or amount + fee exceeds the coin.
[[nodiscard]] std::optional<Transfer> build_tx_module_spend(
    const CommitteeVersion& committee, const TransferBody& parent_body,
    const Certificate& parent_cert, std::uint16_t output_index,
    const Owner& recipient, std::uint64_t amount, std::uint64_t fee);

// One output of a committed transfer that a given owner holds, with its derived
// coin_id - what a wallet records as a spendable coin (received payment or
// change).
struct OwnedOutput {
  std::uint16_t output_index = 0;
  Output output;                   // owner, asset_id, amount
  tier::crypto::Digest256 coin_id{};
};

// Scan a transfer body for the outputs owned by `owner_id` (single-key owners,
// kind 1, output.owner.id == owner_id), each paired with its coin_id
// (compute_coin_id(transfer_tx_hash(body), output_index)). Pure: it does NOT
// verify any certificate - the caller validates the proof first, then records
// what this returns. Used both to ingest a received payment and to record a
// spend's own change.
[[nodiscard]] std::vector<OwnedOutput> scan_owned_outputs(
    const TransferBody& body, const tier::crypto::Digest256& owner_id);

}  // namespace tier::ledger
