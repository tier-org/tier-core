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

// Decode a payment parcel (an encoded transfer_commit) and check it: the right
// network, a certificate for exactly this transfer, valid under the genesis
// committee. nullopt if any check fails.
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

// Take in a received parcel: verify it and record every output we own - ours
// and those of the multisigs the wallet tracks (owner id = the MDA) - and mark
// any of our coins it consumed as spent. Returns the coins added (empty if the
// parcel is invalid or pays us nothing). Also used on our own commits.
std::vector<tier::cli::WalletCoin> ingest_parcel(
    Wallet& w, const std::vector<std::uint8_t>& parcel);

// ---- Multisig (the genesis-declared foundation instance) ----
//
// tierd runs one multisig shard: the instance declared in genesis "modules".
// Members approve a spend of a module-owned coin by signing its tx_hash; once
// the shard folds >= threshold approvals, the spend itself can be submitted and
// the committee certifies it. Requests travel as shard_message/kSubmit frames
// through tierd's gateway (Session::submit_shard).

// The single multisig module in genesis. nullopt (with `err`) if there is none
// or more than one.
std::optional<tier::ledger::GenesisModule> genesis_multisig(
    const tier::ledger::GenesisFile& genesis, std::string& err);

// The wallet tracks the multisigs in its store (created, added by address, and
// the genesis one, registered as "foundation" on open); their coins are stored
// with owner_id = hex(MDA).

// Choose free asset-0 coins of multisig `mda` covering amount + fee
// (select_coins; coins in `busy` - inputs of open proposals, authorized and
// unconfirmed spends - are skipped) and build the keyless
// spend paying `recipient`, change back to the multisig.
std::optional<PlannedSpend> plan_multisig_spend(
    const Wallet& w, const tier::crypto::Digest256& mda,
    const tier::ledger::Owner& recipient, std::uint64_t amount,
    std::uint64_t fee, const std::set<std::string>& busy, std::string& err);

// The submit-ready transfer for an authorized multisig spend body: zero
// witnesses, and the parent proof of every transaction input from the wallet's
// coin store. nullopt (with `err`) if a proof is missing.
std::optional<tier::ledger::Transfer> module_transfer_from_body(
    const Wallet& w, const tier::ledger::TransferBody& body, std::string& err);

// Track the genesis multisig in `store` as "foundation" (or
// "foundation-<mda8>" if that label is taken), unless already tracked.
void register_genesis_multisig(tier::cli::WalletStore& store,
                               const tier::ledger::GenesisFile& genesis);

// Wrap a module request as [ControlType::shard_message][kSubmit][request].
[[nodiscard]] std::vector<std::uint8_t> shard_submit_frame(
    const std::vector<std::uint8_t>& request);

// A spend approval by `signer` (must be one of `members`; its index is its
// position), as a ready shard frame. `body` (a multisig::encode_spend_payload,
// may be empty) rides along so the other signers can read the spend from the
// state.
std::optional<std::vector<std::uint8_t>> multisig_approve_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer,
    const tier::crypto::Digest256& tx_hash, std::string& err,
    const std::vector<std::uint8_t>& body = {});

// A settle report by `signer`: authorized spends `txs` (1..kMaxSettleBatch)
// committed on the ledger, at config epoch `epoch`, as a ready shard frame.
std::optional<std::vector<std::uint8_t>> multisig_settle_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer, std::uint64_t epoch,
    const std::vector<tier::crypto::Digest256>& txs, std::string& err);

// An approval of an already proposed set-config `payload` (as the state holds
// it).
std::optional<std::vector<std::uint8_t>> multisig_set_config_payload_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer,
    const std::vector<std::uint8_t>& payload, std::string& err);

// A set-config approval: change to `new_threshold` of `new_members` at config
// epoch `epoch` (must equal the instance's current epoch; genesis is 0).
std::optional<std::vector<std::uint8_t>> multisig_set_config_frame(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::NodeIdentity& signer, std::uint64_t epoch,
    std::uint16_t new_threshold,
    const std::vector<tier::crypto::Ed25519PublicKey>& new_members,
    std::string& err);

// The (deterministic, unsigned) spend of module-owned genesis coin
// `coin_index`: `amount` to `to_owner`, change back to the module. Everyone
// who builds it from the same arguments gets the same tx_hash.
std::optional<tier::ledger::Transfer> plan_module_spend(
    const tier::ledger::GenesisFile& genesis, std::uint64_t coin_index,
    const tier::crypto::Digest256& to_owner, std::uint64_t amount,
    std::uint64_t fee, std::string& err);

}  // namespace tier::client
