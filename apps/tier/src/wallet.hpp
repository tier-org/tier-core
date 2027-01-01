#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/payment_client.hpp"  // SpendCoin
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/assets/assets.hpp"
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

// A committed spend reaches its recipients as one sealed parcel: its commit
// (the transfer and the committee's certificate) in an app frame, at most
// tier::msg::kMaxSealedPlaintext bytes. The most encode_transfer bytes a spend
// may take so its commit fits that, under committee `c`. Spends are planned
// within it: a larger one could commit and its parcel never be sent.
[[nodiscard]] std::size_t spend_budget(const tier::codec::CommitteeVersion& c);

// What coin `c` adds to a spend, at most: its input and witness, and for a
// transaction coin its proof (the parent's body and certificate). More than
// any budget for a coin whose stored proof does not decode.
[[nodiscard]] std::size_t coin_bytes(const tier::cli::WalletCoin& c);

// The room for coins in one transfer: at most `inputs` of them, their
// coin_bytes at most `bytes` in all.
struct CoinRoom {
  std::size_t inputs = tier::codec::kMaxTransferInputs;
  std::size_t bytes = std::numeric_limits<std::size_t>::max();
};

// Coin selection over `candidates` (free coins of one owner and asset, any
// order) for `need`: the smallest single coin that covers it; else the fewest
// largest coins that do, without coins the rest already cover; all within
// `room` (a coin that does not fit is passed over). Ordered by (amount,
// coin_id), so the same coins give the same tx. nullopt with `err` naming why:
// not enough funds, or more coins needed than one transfer takes (consolidate
// first).
std::optional<std::vector<tier::cli::WalletCoin>> select_coins(
    std::vector<tier::cli::WalletCoin> candidates, std::uint64_t need,
    std::string& err, const tier::codec::AssetId& asset_id = tier::codec::kTierAsset,
    const CoinRoom& room = {});

// Choose spendable TIER coins covering amount + fee (select_coins) and
// build the transfer paying `amount` to `to_owner`, change back to us.
// nullopt with `err` set.
std::optional<PlannedSpend> plan_payment(const Wallet& w,
                                         const tier::crypto::NodeIdentity& id,
                                         const tier::crypto::Digest256& to_owner,
                                         std::uint64_t amount, std::uint64_t fee,
                                         std::string& err);

// The same, to any owner: a key (kind 1, sha256(pubkey)) or a module (kind 3,
// its MDA - paying into a multisig), in any asset (TIER by default). The fee
// is paid in BYTE from the same coins, so a payment of another asset takes
// fee 0.
std::optional<PlannedSpend> plan_payment_to(const Wallet& w,
                                            const tier::crypto::NodeIdentity& id,
                                            const tier::ledger::Owner& recipient,
                                            std::uint64_t amount,
                                            std::uint64_t fee, std::string& err,
                                            const tier::codec::AssetId& asset_id =
                                                tier::codec::kTierAsset);

// A payment parcel is an encoded transfer_commit (a wallet's own transfer),
// or a bare commit (keeper::encode_bare_commit: body + certificate) - what a
// multisig payout is delivered as and what keepers keep. Both carry what a
// later spend of the coin needs.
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

// Merge up to kMaxTransferInputs of our smallest spendable TIER coins, as many
// as fit the spend budget, into one (a payment to ourselves, `fee` off the
// total). nullopt with `err` if there are fewer than two.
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
std::vector<tier::cli::WalletCoin> ingest_parcel(
    Wallet& w, const std::vector<std::uint8_t>& parcel);
// The same for the coins of another owner the wallet keeps (a multisig's
// coins: owner kind module, id = its MDA).
std::vector<tier::cli::WalletCoin> ingest_parcel_for(
    Wallet& w, const std::vector<std::uint8_t>& parcel, const tier::ledger::Owner& owner);

// ---- Multisig ----
//
// The network keeps per multisig only its signer set and its executor (the
// registry shard, multisig::RegistryModule). Its coins are kept by keepers
// (records for its address), proposals and votes travel between the members as
// signed parcels (and optionally through keepers), and the executor - one
// member at a time, chosen in the registry - turns an approved payout into
// transfers the members' signatures authorize. See
// docs-internal/multisig-v2-design.md.

// The multisig modules genesis declares.
[[nodiscard]] std::vector<tier::ledger::GenesisModule> genesis_multisigs(
    const tier::ledger::GenesisFile& genesis);

// Track every genesis multisig in `store`: "foundation" for the first (or
// "foundation-<mda8>" when taken), unless already tracked.
void register_genesis_multisig(tier::cli::WalletStore& store,
                               const tier::ledger::GenesisFile& genesis);

// Wrap a registry request as [ControlType::shard_message][kSubmit][request].
[[nodiscard]] std::vector<std::uint8_t> shard_submit_frame(
    const std::vector<std::uint8_t>& request);

// The position of `key` in a signer set, or nullopt.
[[nodiscard]] std::optional<std::uint16_t> member_index(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::Ed25519PublicKey& key);

// A payment to a tier address (a person: the key is the hint) or a multisig
// address. nullopt for a bad address or a zero amount.
[[nodiscard]] std::optional<tier::modules::multisig::Payment> payment_to(
    const std::string& address, std::uint64_t amount,
    const tier::codec::AssetId& asset_id = tier::codec::kTierAsset);

// A payout list: one "<tier address>,<amount>[,<asset>]" per line (asset:
// BYTE, TIER or an asset address; TIER when left out); blank lines and lines
// starting with '#' are skipped. nullopt with `err` naming the first
// bad line (or an empty list).
[[nodiscard]] std::optional<std::vector<tier::modules::multisig::Payment>> parse_payments(
    const std::string& text, std::string& err);

// The payments' outputs, in order.
[[nodiscard]] std::vector<tier::codec::Output> outputs_of(
    const std::vector<tier::modules::multisig::Payment>& payments);

// Payments per part so one part's transfer fits: its payments plus one change
// output per asset in at most kMaxTransferOutputs.
[[nodiscard]] std::uint32_t part_size_for(
    const std::vector<tier::modules::multisig::Payment>& payments);

// Take in a multisig's keeper records: utxo / genesis records become its coins
// in the wallet (owner = its MDA), and since keepers drop a record once its
// coins are spent, a coin of it the keepers no longer hold is marked spent (and
// one they hold again is spendable again). Proposal records (coordination
// parcels the members kept with keepers) are returned for the caller.
struct MultisigIntake {
  std::size_t coins = 0;    // spendable coins after the intake
  std::size_t added = 0;
  std::size_t gone = 0;
  std::vector<std::vector<std::uint8_t>> parcels;  // coordination parcels
};
MultisigIntake ingest_multisig_records(Wallet& w, const tier::crypto::Digest256& mda,
                                       const std::vector<std::vector<std::uint8_t>>& records);

// The executor's transfer for part `index` of an approved payout `p` whose
// payments are `payments` (all chunks, in order): the part's payments paid
// from the multisig's spendable coins (change back to it), the slot marker
// (part 0, the anchor) or the part's marker, and the authorization carrying
// `approvals` and the executor's signature. A later part names the anchor's
// body (`anchor_body`, encoded). nullopt with `err`.
std::optional<PlannedSpend> plan_multisig_part(
    const Wallet& w, const tier::modules::multisig::ConfigView& cfg,
    const tier::modules::multisig::Proposal& p,
    const std::vector<tier::modules::multisig::Payment>& payments, std::uint32_t index,
    const std::vector<tier::modules::multisig::Approval>& approvals,
    const std::vector<std::uint8_t>& anchor_body, const tier::crypto::NodeIdentity& executor,
    std::string& err);

// The executor merges up to kMaxTransferInputs of the multisig's smallest
// coins of one asset, as many as fit the spend budget, into one coin of the
// multisig (no approvals needed: the value stays with it). nullopt with `err`.
std::optional<PlannedSpend> plan_multisig_consolidation(
    const Wallet& w, const tier::modules::multisig::ConfigView& cfg,
    const tier::codec::AssetId& asset_id,
    const tier::crypto::NodeIdentity& executor, std::string& err);

// The executor committed a part of a payout: record it (and the anchor).
void note_executed_part(Wallet& w, const tier::crypto::Digest256& mda,
                        const tier::ledger::TransferBody& body,
                        const tier::codec::Certificate& cert);

// A committed spend of the multisig `mda` (`parcel`, a commit), however it
// committed (the planning run, or a later resend of the unconfirmed spend): its
// coins spent, its change to the multisig recorded, and an executed part of a
// payout the wallet knows recorded as done (part 0 also as the anchor). The
// part's index if it was one; nullopt otherwise (or the commit does not verify).
std::optional<std::uint32_t> ingest_multisig_commit(Wallet& w, const tier::crypto::Digest256& mda,
                                                    const std::vector<std::uint8_t>& parcel);

// Approvals of `subject` among the votes the wallet holds, valid under `cfg`:
// at most cfg's threshold of them, as that is all a request needs (every one
// more is 66 bytes in a request that must fit one 64 KiB frame).
[[nodiscard]] std::vector<tier::modules::multisig::Approval> approvals_of(
    const tier::crypto::Digest256& network_id, const tier::cli::WalletStore& store, const tier::modules::multisig::ConfigView& cfg,
    const tier::crypto::Digest256& subject);

// Store a coordination parcel (proposal, chunk, vote, withdrawal, or a
// payout's anchor commit) for the multisig it belongs to; false if it is not
// one, does not verify, or is known already.
// A parcel that verifies but is not kept yet: its signer is not a signer of
// the multisig as this wallet knows it (a rotation not seen here yet), or it
// is for a proposal not kept here yet (the proposal still on its way). The
// caller does not let it go (no ack), and for a known `mda` refreshes the
// signer set from the registry and tries again.
struct HeldParcel {
  bool later = false;
  std::string mda;  // 64 hex, when known
};
bool store_coordination(Wallet& w, const std::vector<std::uint8_t>& parcel,
                        std::string* what = nullptr, HeldParcel* held = nullptr);
// Store parcels fetched together (a sync): proposals first, as the rest is kept
// only for a kept proposal, whatever order they came in. The number kept.
std::size_t store_coordination_all(Wallet& w,
                                   const std::vector<std::vector<std::uint8_t>>& parcels);

// ---- Exchange files (tier wallet multisig export / import) ----
//
// Multisig parcels carried by hand (a flash drive, a mail attachment): a text
// file, a header line "tier-multisig v1 <network>", then one parcel per line
// in hex - the same bytes that travel over the network, so nothing new to
// trust: an import checks each one as if it came from the network. Files can
// be concatenated (a repeated header line is skipped).
inline constexpr const char* kExchangeHeader = "tier-multisig v1";
[[nodiscard]] std::string encode_exchange(const std::string& network,
                                          const std::vector<std::vector<std::uint8_t>>& parcels);
// The parcels of an exchange file for `network`, in order; a line that is not
// hex comes back empty (import reports it). std::nullopt, with `err`, when the
// file does not start with the header or names another network.
[[nodiscard]] std::optional<std::vector<std::vector<std::uint8_t>>> decode_exchange(
    const std::string& network, const std::string& text, std::string& err);
// Everything the wallet holds of one proposal of the multisig: the proposal,
// its chunks, votes, withdrawals and its payout's anchor.
[[nodiscard]] std::vector<std::vector<std::uint8_t>> export_proposal(
    const tier::cli::WalletStore& store, const std::string& mda_hex, const std::string& subject_hex);
// The multisig's coins the wallet holds as spendable: a certified transfer for
// a coin a transfer made, the keepers' genesis record for a genesis coin.
[[nodiscard]] std::vector<std::vector<std::uint8_t>> export_coins(
    const tier::cli::WalletStore& store, const std::string& mda_hex);
struct ImportOutcome {
  bool stored = false;
  std::string what;  // what it was, or why it was not stored
};
// Take one parcel of an exchange file: a coordination parcel as from the
// network (store_coordination); a certified transfer - the coins it pays a
// multisig this wallet tracks, and a payout anchor; or a genesis record - a
// genesis coin of such a multisig.
ImportOutcome import_parcel(Wallet& w, const std::vector<std::uint8_t>& parcel);

// A proposal and all its payments, when the wallet holds the proposal and every
// chunk and the payments match its root.
struct FullProposal {
  tier::modules::multisig::Proposal proposal;
  std::vector<tier::modules::multisig::Payment> payments;
  bool complete = false;  // all chunks present and matching
};
// Several kept proposals may share the subject (anyone can send one): one by
// a current member (`members`, when known) is preferred, then a complete one.
[[nodiscard]] std::optional<FullProposal> load_proposal(
    const tier::crypto::Digest256& network_id, const tier::cli::WalletStore& store,
    const std::string& mda_hex, const std::string& subject_hex,
    const std::vector<tier::crypto::Ed25519PublicKey>* members = nullptr);

// ---- Assets (tokens) ----
//
// An asset lives in the registry shard (libs/modules/assets): its
// record, authorities and mint records. The wallet builds the transfers that
// move its coins: a recorded mint delivered, a seizure of frozen coins, a
// payment or burn of the asset.

// A mint list: one "<tier address>,<amount>" per line (blank lines and '#'
// skipped), 1..kMaxMintOutputs recipients, as payments of `asset_id` (a
// person's hint is its key, for the parcel). nullopt with `err`.
[[nodiscard]] std::optional<std::vector<tier::modules::multisig::Payment>> parse_mint_list(
    const std::string& text, const tier::codec::AssetId& asset_id, std::string& err);

// The transfer that delivers mint record `r` of nonce `nonce`: the registry's
// mint marker in, exactly the record's outputs out, fee 0, the registry's mint
// authorization. Anyone may send it; it commits once.
[[nodiscard]] tier::ledger::Transfer mint_transfer(const tier::ledger::GenesisFile& genesis,
                                                   std::uint64_t nonce,
                                                   const tier::modules::assets::MintRecord& r);

// The coin `coin_id` as `commit` (a payment parcel) created it, ready to be
// spent; nullopt if the commit has no such output.
[[nodiscard]] std::optional<tier::ledger::SpendCoin> coin_in_commit(
    const tier::ledger::CommitMessage& commit, const tier::crypto::Digest256& coin_id);

// A coin the wallet DB holds (of any owner), ready to be spent: its stored
// proof. nullopt with `err` when it is not there or has no proof.
[[nodiscard]] std::optional<tier::ledger::SpendCoin> stored_spend_coin(const Wallet& w,
                                                                       const std::string& coin_id,
                                                                       std::string& err);

// A seizure: `coins` (1..kMaxTransferInputs, transaction coins of one asset,
// key-owned) taken keyless - zero owner_pub and witness - into one output of
// their sum to `to`, fee 0, no authorization yet (the freeze authority signs
// seize_digest(asset, tx_hash), see seize_auth). nullopt with `err`.
[[nodiscard]] std::optional<tier::ledger::Transfer> seize_transfer(
    const tier::ledger::GenesisFile& genesis, const std::vector<tier::ledger::SpendCoin>& coins,
    const tier::ledger::Owner& to, std::string& err);

// Attach the registry's seizure authorization to `t`.
void add_seize_auth(tier::ledger::Transfer& t, const tier::codec::AssetId& asset_id,
                    const tier::modules::assets::Authority& authority,
                    const tier::modules::assets::AuthProof& proof);

// A multisig acting as an asset authority proposes, as payload:
//  - asset: an authority op's signed bytes (assets::*_signed), approvals
//    over approve_digest(mda, epoch, op_digest(payload));
//  - seize: [asset:32][the seizure transfer, submit form, no authorization],
//    approvals over approve_digest(mda, epoch, seize_digest(asset, tx_hash)).
struct SeizePayload {
  tier::codec::AssetId asset_id{};
  tier::ledger::Transfer transfer;
};
[[nodiscard]] std::vector<std::uint8_t> encode_seize_payload(const tier::codec::AssetId& asset_id,
                                                             const tier::ledger::Transfer& t);
[[nodiscard]] std::optional<SeizePayload> decode_seize_payload(tier::crypto::ByteSpan b);
// The digest an asset / seize proposal's approvals are for (its `inner`), from
// its payload; nullopt if the payload is not a valid one of its kind.
[[nodiscard]] std::optional<tier::crypto::Digest256> asset_proposal_inner(
    std::uint8_t kind, const std::vector<std::uint8_t>& payload);

}  // namespace tier::client
