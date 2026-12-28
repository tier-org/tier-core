#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/asset.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"  // IssuedValue, SpentInput, Transfer
#include "tier/modules/multisig/multisig.hpp"  // Approval
#include "tier/state/kv.hpp"
#include "tier/state/module.hpp"

// The asset registry (docs-internal/stateful-modules-shards-design.md 7,
// 7.1): every asset of the network - BYTE, TIER and any token anyone creates -
// as one record of the same shape. It lives in the system registry shard next to the
// multisig registry (libs/modules/system folds both), with its own ops
// (0x41..) and keys, so it shares the shard's log and ordering.
//
// A record holds what never changes (asset_id, decimals, caps, supply cap), what its authorities change (ticker, name, uri, metadata_hash, the
// authorities themselves) and its state (minted, paused, nonce). Authorities
// are an Ed25519 key or a multisig; a multisig signs with a threshold of its
// current members, read from the same shard.
//
// The ledger side: a mint issues value through a one-time registry marker
// (issued), freezes and pauses refuse votes (check_assets), and a freeze
// authority may seize a frozen coin of a SEIZABLE asset (verify_spend).
namespace tier::modules::assets {

using tier::codec::AssetId;
using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::Output;
using tier::codec::Owner;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using Bytes = std::vector<Byte>;
using Signature = std::array<Byte, tier::crypto::kEd25519SignatureSize>;
using tier::modules::multisig::Approval;

// The MDA type of the registry's ids (mint markers, seizures, the burn address).
inline constexpr std::uint16_t kType = 0x0102;

// The built-in assets, never stored, no authority (tier/codec/asset.hpp has
// their reserved ids):
//  - BYTE (kByteAsset): what fees are paid in; decimals 0, nothing issued at
//    genesis, no supply cap;
//  - TIER (kTierAsset): decimals 9, 1e9 whole tokens, all of it issued at
//    genesis.
using tier::codec::kByteAsset;
using tier::codec::kTierAsset;
inline constexpr std::uint8_t kByteDecimals = 0;
inline constexpr std::uint8_t kTierDecimals = 9;
inline constexpr std::uint64_t kTierSupply = 1000000000000000000ULL;

// supply * 10^decimals must fit u64, so decimals stay at most 18.
inline constexpr std::uint8_t kMaxDecimals = 18;
inline constexpr std::size_t kMaxTicker = 16;
inline constexpr std::size_t kMaxName = 64;
inline constexpr std::size_t kMaxUri = 256;
inline constexpr std::size_t kMaxMintOutputs = tier::codec::kMaxTransferOutputs;

// caps bits.
inline constexpr std::uint8_t kCapFreezable = 0x01;  // freeze / thaw owners
inline constexpr std::uint8_t kCapSeizable = 0x02;   // spend a frozen coin (needs FREEZABLE)
inline constexpr std::uint8_t kCapPausable = 0x04;   // stop every transfer of the asset
inline constexpr std::uint8_t kCapShielded = 0x08;   // reserved: refused until ZK exists
inline constexpr std::uint8_t kCapsKnown =
    kCapFreezable | kCapSeizable | kCapPausable | kCapShielded;

// The registry's id: mint markers are its markers, a seizure carries its
// ModuleAuth.
[[nodiscard]] const Digest256& assets_id();
// The burn address (owner kind module): coins sent here can never be spent.
[[nodiscard]] const Digest256& burn_address();
[[nodiscard]] Owner burn_owner();

// ---- Records ------------------------------------------------------------

inline constexpr std::uint8_t kAuthorityKey = 1;       // id: an Ed25519 public key
inline constexpr std::uint8_t kAuthorityMultisig = 2;  // id: a multisig MDA

struct Authority {
  std::uint8_t kind = kAuthorityKey;
  Digest256 id{};
  bool operator==(const Authority&) const = default;
};

// The fields an authority may change in UpdateMeta. ticker (1..16) and uri
// (0..256): printable ASCII without spaces; name (0..64 bytes): UTF-8 without
// control characters.
struct Metadata {
  std::string ticker;
  std::string name;
  std::string uri;
  Digest256 metadata_hash{};  // zero: none
  bool operator==(const Metadata&) const = default;
};

struct Asset {
  // never change
  AssetId asset_id{};
  Ed25519PublicKey creator{};
  Digest256 seed{};
  std::uint8_t decimals = 0;
  std::uint8_t caps = 0;
  std::optional<std::uint64_t> max_supply;  // none: no cap
  // changed by their authorities
  Metadata meta;
  std::optional<Authority> mint_authority;
  std::optional<Authority> freeze_authority;
  std::optional<Authority> update_authority;
  // state
  std::uint64_t minted = 0;
  bool paused = false;
  std::uint64_t nonce = 0;  // +1 on every authority op
  bool operator==(const Asset&) const = default;
};

// A created asset's id: tagged_hash("tier-asset-v1", creator || seed). It is
// also its address (tier::core::asset_address_from_id); a built-in id is never
// one (a hash with 31 leading zero bytes).
[[nodiscard]] AssetId compute_asset_id(const Ed25519PublicKey& creator,
                                       const Digest256& seed);
[[nodiscard]] constexpr bool is_builtin(const AssetId& asset_id) {
  return asset_id == kByteAsset || asset_id == kTierAsset;
}

// The built-in records.
[[nodiscard]] const Asset& byte_asset();
[[nodiscard]] const Asset& tier_asset();

// An asset by id (built-ins included), or nullopt. The read functions below
// throw tier::codec::CodecError on a corrupt stored record.
[[nodiscard]] std::optional<Asset> read_asset(const tier::state::StateView& s,
                                              const AssetId& asset_id);
// A page of the network's assets in id order, built-ins first (their ids
// are the smallest): the assets after `after` (from the first when nullopt),
// at most `limit` of them; `more` says whether another lies beyond the page.
struct AssetPage {
  std::vector<Asset> assets;
  bool more = false;
};
[[nodiscard]] AssetPage list_assets(const tier::state::StateView& s,
                                    const std::optional<AssetId>& after, std::size_t limit);
// Is `owner` frozen for `asset_id`?
[[nodiscard]] bool is_frozen(const tier::state::StateView& s, const AssetId& asset_id,
                             const Owner& owner);

// A mint the registry recorded: the outputs its transfer must carry.
struct MintRecord {
  AssetId asset_id{};
  std::vector<Output> outputs;
};
[[nodiscard]] Digest256 mint_marker(const AssetId& asset_id, std::uint64_t nonce);
[[nodiscard]] std::optional<MintRecord> read_mint(const tier::state::StateView& s,
                                                  const Digest256& marker);

// ---- Requests (shard ops) -------------------------------------------------

inline constexpr std::uint8_t kOpCreate = 0x41;
inline constexpr std::uint8_t kOpUpdateMeta = 0x42;
inline constexpr std::uint8_t kOpMint = 0x43;
inline constexpr std::uint8_t kOpSetAuthority = 0x44;
inline constexpr std::uint8_t kOpFreeze = 0x45;
inline constexpr std::uint8_t kOpThaw = 0x46;
inline constexpr std::uint8_t kOpPause = 0x47;
inline constexpr std::uint8_t kOpUnpause = 0x48;
// Is `op` one of the registry's (the system shard routes by it)?
[[nodiscard]] constexpr bool is_asset_op(std::uint8_t op) {
  return op >= kOpCreate && op <= kOpUnpause;
}

// The authority SetAuthority changes.
inline constexpr std::uint8_t kWhichMint = 1;
inline constexpr std::uint8_t kWhichFreeze = 2;
inline constexpr std::uint8_t kWhichUpdate = 3;

// What Create carries; the asset's id is compute_asset_id(creator, seed).
struct CreateParams {
  Ed25519PublicKey creator{};
  Digest256 seed{};  // the creator's pick; one asset per (creator, seed)
  std::uint8_t decimals = 0;
  std::uint8_t caps = 0;
  std::optional<std::uint64_t> max_supply;
  Metadata meta;
  std::optional<Authority> mint_authority;
  std::optional<Authority> freeze_authority;
  std::optional<Authority> update_authority;
};
// The rules Create checks (limits, caps against the freeze authority).
[[nodiscard]] bool valid_params(const CreateParams& p);

// Create: the creator signs the request bytes before the signature
// (create_signed / create_digest), then encode_create appends it.
[[nodiscard]] Bytes create_signed(const CreateParams& p);
[[nodiscard]] Digest256 create_digest(ByteSpan signed_bytes);
[[nodiscard]] Bytes encode_create(const CreateParams& p, const Signature& creator_sig);

// The proof an authority op carries: a key's signature over op_digest, or a
// multisig's approvals of approve_digest(mda, epoch, op_digest).
struct AuthProof {
  Signature sig{};                  // key
  std::uint64_t epoch = 0;          // multisig: its config epoch
  std::vector<Approval> approvals;  // multisig
};

// Authority ops: the signed bytes (op, asset_id, nonce, fields), then the
// request with the proof appended. op_digest is what the authority signs (a
// multisig approves approve_digest(mda, epoch, op_digest)).
[[nodiscard]] Digest256 op_digest(ByteSpan signed_bytes);
[[nodiscard]] Bytes update_meta_signed(const AssetId& asset_id, std::uint64_t nonce,
                                       const Metadata& meta);
[[nodiscard]] Bytes mint_signed(const AssetId& asset_id, std::uint64_t nonce,
                                const std::vector<Output>& outputs);
[[nodiscard]] Bytes set_authority_signed(const AssetId& asset_id, std::uint64_t nonce,
                                         std::uint8_t which,
                                         const std::optional<Authority>& next);
// op: kOpFreeze or kOpThaw.
[[nodiscard]] Bytes freeze_signed(std::uint8_t op, const AssetId& asset_id,
                                  std::uint64_t nonce, const Owner& owner);
// op: kOpPause or kOpUnpause.
[[nodiscard]] Bytes pause_signed(std::uint8_t op, const AssetId& asset_id,
                                 std::uint64_t nonce);
// `signed_bytes` + the proof in the form `authority` takes.
[[nodiscard]] Bytes with_proof(const Bytes& signed_bytes, const Authority& authority,
                               const AuthProof& proof);

// An authority op's signed part (no proof), read back: what a multisig's
// members are asked to approve. Only the fields of `op` are set. nullopt if it
// is not exactly one well-formed authority op (Create is not one).
struct OpView {
  std::uint8_t op = 0;
  AssetId asset_id{};
  std::uint64_t nonce = 0;
  Metadata meta;                   // UpdateMeta
  std::vector<Output> outputs;     // Mint
  std::uint8_t which = 0;          // SetAuthority
  std::optional<Authority> next;   // SetAuthority (none: renounce)
  Owner owner;                     // Freeze / Thaw
};
[[nodiscard]] std::optional<OpView> decode_op_signed(ByteSpan signed_bytes);

// Apply one registry request (an op above) to the state. Pure; a malformed
// request or a rule violation is a reject (ok == false). Every signature is
// checked over tier::codec::network_bound(network_id, digest).
[[nodiscard]] tier::state::ApplyResult apply(const Digest256& network_id,
                                             const tier::state::StateView& state,
                                             ByteSpan request);

// ---- Queries ------------------------------------------------------------

// By id only (compute_asset_id gives it from creator and seed): the network
// gives no list of assets. 0x42 was a (creator, seed) lookup; retired.
inline constexpr std::uint8_t kQueryAsset = 0x41;   // [asset:32] -> [found][view]
inline constexpr std::uint8_t kQueryFrozen = 0x43;  // [asset:32][owner:33] -> [frozen]
inline constexpr std::uint8_t kQueryMint = 0x44;    // [marker:32] -> [found][record]
[[nodiscard]] constexpr bool is_asset_query(std::uint8_t kind) {
  return kind >= kQueryAsset && kind <= kQueryMint;
}

[[nodiscard]] Bytes query_asset(const AssetId& asset_id);
[[nodiscard]] Bytes query_frozen(const AssetId& asset_id, const Owner& owner);
[[nodiscard]] Bytes query_mint(const Digest256& marker);
// nullopt: malformed.
[[nodiscard]] std::optional<Bytes> answer_query(const tier::state::StateView& s,
                                                ByteSpan query);

// Answers. Outer nullopt: malformed; inner nullopt: not found.
[[nodiscard]] Bytes encode_asset(const Asset& i);
[[nodiscard]] std::optional<Asset> decode_asset(ByteSpan b);
[[nodiscard]] std::optional<std::optional<Asset>> decode_asset_answer(ByteSpan b);
[[nodiscard]] std::optional<bool> decode_frozen_answer(ByteSpan b);
[[nodiscard]] std::optional<std::optional<MintRecord>> decode_mint_answer(ByteSpan b);

// ---- The ledger side ----------------------------------------------------

// The value a registry marker issues: the sum of its mint's outputs.
[[nodiscard]] std::optional<tier::ledger::IssuedValue> issued(
    const tier::state::StateView& s, const Digest256& module_id, const Digest256& marker);

inline constexpr std::uint8_t kSpendMint = 1;   // deliver a recorded mint
inline constexpr std::uint8_t kSpendSeize = 2;  // seize frozen coins of one asset

// ModuleAuth.auth of a mint transfer: [kSpendMint].
[[nodiscard]] Bytes encode_mint_auth();
// What a freeze authority signs to seize in transfer `tx_hash`.
[[nodiscard]] Digest256 seize_digest(const AssetId& asset_id, const Digest256& tx_hash);
// ModuleAuth.auth of a seizure: [kSpendSeize][asset:32][proof].
[[nodiscard]] Bytes encode_seize_auth(const AssetId& asset_id, const Authority& authority,
                                      const AuthProof& proof);

// Does the registry authorize `body` (ModuleAuth for assets_id())?
//  - mint: the only input is a registry marker with a recorded mint, the
//    outputs are exactly the mint's, fee 0;
//  - seize: no registry marker is spent, the asset is SEIZABLE and its
//    freeze authority signed seize_digest(asset, tx_hash) (check_assets checks
//    the coins).
[[nodiscard]] bool verify_spend(const Digest256& network_id,
                                const tier::state::StateView& s,
                                const tier::codec::TransferBody& body,
                                const Digest256& tx_hash, ByteSpan auth);

// The asset rules over an otherwise valid transfer; why it is refused, or
// nullptr:
//  - every asset it touches exists;
//  - a seized input is a frozen owner's coin of the asset the seizure names;
//  - a FREEZABLE asset: no input from (unless seized) and no output to a
//    frozen owner;
//  - a paused asset: no input other than a seized one.
[[nodiscard]] const char* check_assets(const tier::state::StateView& s,
                                       const tier::ledger::Transfer& transfer,
                                       const std::vector<tier::ledger::SpentInput>& inputs);

}  // namespace tier::modules::assets
