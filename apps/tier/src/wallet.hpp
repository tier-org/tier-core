#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "wallet_store.hpp"

// The `tier wallet` logic, kept out of main.cpp so it can be tested: the local
// coin store, building a signed spend, checking a committed parcel and taking
// in the coins it creates. Nothing here talks to the network; main.cpp moves
// the bytes through the tierd gateway (submit + sealed delivery).
//
// v0 ownership: a coin owner is a single key, owner_id = sha256(pubkey). The
// wallet identity's pubkey is both its coin-owner key and its gateway
// identity, so paying "<pubkey>" names the new owner and routes the parcel.
namespace tier::client {

// <home>/wallet/keystore and <home>/wallet/<network>.db.
[[nodiscard]] std::string wallet_keystore_dir(const std::string& home);
[[nodiscard]] std::string wallet_db_path(const std::string& home,
                                         const std::string& network);

// sha256(pubkey): the single-key coin owner id.
[[nodiscard]] tier::crypto::Digest256 owner_id_of(
    const tier::crypto::Ed25519PublicKey& pub);

// Read and parse the network's genesis (committee 0 + genesis coins), from
// $TIER_GENESIS or the packaged per-network file. nullopt with `err` set.
std::optional<tier::ledger::GenesisFile> load_genesis(const std::string& network,
                                                      std::string& err);

// One owner's view of the wallet DB, bound to the network's genesis.
struct Wallet {
  tier::ledger::GenesisFile genesis;
  tier::cli::WalletStore store;
  tier::crypto::Digest256 owner_id{};
  std::string owner_hex;
};

// Open (creating if needed) the wallet DB at `db_path`, check it belongs to
// this network, and record any genesis coins `owner` holds (idempotent).
std::optional<Wallet> open_wallet(const std::string& db_path,
                                  const std::string& network,
                                  tier::ledger::GenesisFile genesis,
                                  const tier::crypto::Ed25519PublicKey& owner,
                                  std::string& err);

// A spend ready to submit: the signed transfer and the coins it consumes (in
// input order).
struct PlannedSpend {
  tier::ledger::Transfer transfer;
  std::vector<tier::cli::WalletCoin> coins;
};

// Coin selection over `candidates` (free coins of one owner and asset, any
// order) for `need`: the smallest single coin that covers it; else the fewest
// largest coins (at most kMaxTransferInputs) that do, without coins the rest
// already cover. Ordered by (amount, coin_id), so the same coins give the same
// tx. nullopt with `err` naming why: not enough funds, or more coins needed
// than one transfer takes (consolidate first).
std::optional<std::vector<tier::cli::WalletCoin>> select_coins(
    std::vector<tier::cli::WalletCoin> candidates, std::uint64_t need,
    std::string& err);

// Choose spendable asset-0 coins covering amount + fee (select_coins) and
// build the transfer paying `amount` to `to_owner`, change back to us.
// nullopt with `err` set.
std::optional<PlannedSpend> plan_payment(const Wallet& w,
                                         const tier::crypto::NodeIdentity& id,
                                         const tier::crypto::Digest256& to_owner,
                                         std::uint64_t amount, std::uint64_t fee,
                                         std::string& err);

// The same, to any owner: a key (kind 1, sha256(pubkey)) or a module (kind 3,
// its MDA - paying into a multisig).
std::optional<PlannedSpend> plan_payment_to(const Wallet& w,
                                            const tier::crypto::NodeIdentity& id,
                                            const tier::ledger::Owner& recipient,
                                            std::uint64_t amount,
                                            std::uint64_t fee, std::string& err);

// A payment parcel is an encoded transfer_commit (a wallet's own transfer),
// or a bare commit [0xB1][body:bytes_u32][certificate:bytes_u32] - what a
// multisig payout is delivered as (the multisig's input proofs are not the
// recipient's business). Both carry what a later spend of the coin needs.
[[nodiscard]] std::vector<std::uint8_t> encode_bare_commit(
    const tier::ledger::TransferBody& body, const tier::codec::Certificate& cert);
// Either form; a bare commit has no witnesses or input proofs in `transfer`.
[[nodiscard]] std::optional<tier::ledger::CommitMessage> decode_commit_any(
    tier::crypto::ByteSpan in);

// Decode a payment parcel and check it: the right network, a certificate for
// exactly this transfer, valid under the genesis committee. nullopt if any
// check fails.
std::optional<tier::ledger::CommitMessage> verify_parcel(
    const tier::ledger::GenesisFile& genesis, tier::crypto::ByteSpan parcel);

// Merge up to kMaxTransferInputs of our smallest spendable asset-0 coins into
// one (a payment to ourselves, `fee` off the total). nullopt with `err` if
// there are fewer than two.
std::optional<PlannedSpend> plan_consolidation(const Wallet& w,
                                               const tier::crypto::NodeIdentity& id,
                                               std::uint64_t fee, std::string& err);

// Our own spend committed: mark the inputs spent and record our change outputs
// with the parcel as their proof.
void apply_own_spend(Wallet& w, const PlannedSpend& spend,
                     const std::vector<std::uint8_t>& parcel);

// Take in a received parcel: verify it and record every output we own, and
// mark any of our coins it consumed as spent. Returns the coins added (empty
// if the parcel is invalid or pays us nothing). Also used on our own commits.
// (A multisig's coins live in its shard state, not in any wallet.)
std::vector<tier::cli::WalletCoin> ingest_parcel(
    Wallet& w, const std::vector<std::uint8_t>& parcel);

// ---- Multisig ----
//
// A multisig's whole state (signers, proposals, coins, balances) lives in its
// shard; the wallet only keeps labels for the instances it tracks. Members act
// with signed requests (multisig::encode_signed) sent as shard_message/kSubmit
// frames through tierd (Session::submit_shard); the shard executes approved
// proposals itself (see docs-internal/multisig-v2-design.md).

// The single multisig module in genesis. nullopt (with `err`) if there is none
// or more than one.
std::optional<tier::ledger::GenesisModule> genesis_multisig(
    const tier::ledger::GenesisFile& genesis, std::string& err);

// Track the genesis multisig in `store` as "foundation" (or
// "foundation-<mda8>" if that label is taken), unless already tracked.
void register_genesis_multisig(tier::cli::WalletStore& store,
                               const tier::ledger::GenesisFile& genesis);

// Wrap a module request as [ControlType::shard_message][kSubmit][request].
[[nodiscard]] std::vector<std::uint8_t> shard_submit_frame(
    const std::vector<std::uint8_t>& request);

// A signed multisig request of member `member` (its index in the signer set
// of config epoch `epoch`), signed by `signer`.
[[nodiscard]] std::vector<std::uint8_t> multisig_request(
    const tier::crypto::Digest256& mda, std::uint64_t epoch, std::uint16_t member,
    std::uint64_t nonce, std::uint8_t op, const std::vector<std::uint8_t>& body,
    const tier::crypto::NodeIdentity& signer);

// The position of `key` in a signer set, or nullopt.
[[nodiscard]] std::optional<std::uint16_t> member_index(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::Ed25519PublicKey& key);

// A payment of a spend proposal to a tier address (a person: the key is the
// hint) or a multisig address. nullopt for a bad address or a zero amount.
[[nodiscard]] std::optional<tier::modules::multisig::PayOutput> payout_to(
    const std::string& address, std::uint64_t amount);

// A payout list: one "<tier address>,<amount>" per line; blank lines and
// lines starting with '#' are skipped. nullopt with `err` naming the first bad
// line (or an empty list).
[[nodiscard]] std::optional<std::vector<tier::modules::multisig::PayOutput>>
parse_payouts(const std::string& text, std::string& err);

}  // namespace tier::client
