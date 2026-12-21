#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

#include "tier/crypto/ed25519.hpp"     // Ed25519PublicKey
#include "tier/crypto/primitives.hpp"  // Digest256
#include "tier/state/module.hpp"

// Foundation multisig: the first state module (M1), and the custodian of the
// mainnet genesis emission. A coin is owned by this instance's MDA
// (owner.kind=module); to spend it, a threshold t of the current n member keys
// must approve the exact spend, identified by the transfer's tx_hash. When the
// t-th distinct valid approval lands, apply() emits an authorize-spend Output
// that the fast-path (M3) accepts - via the shard quorum-certificate over it -
// as the authority to spend the MDA-owned coin.
//
// Mutable signer set, stable address (the Gnosis Safe model): the instance MDA
// is derived from a random creation salt, NOT from the member set, so the owner
// set can change while the address - and therefore the genesis coin owned by it
// - stays put. Owner management (add/remove members, change threshold) is itself
// a multisig transaction: a "set-config" proposal that the current threshold of
// current members must approve, exactly like a spend. A monotonic config_epoch
// pins each change to the state it was approved against and blocks replay.
//
// Pure and deterministic, no I/O: signature verification (ed25519_verify_strict)
// is itself a pure function, so it runs inside apply() and folds identically on
// every shard replica. See docs-internal/stateful-modules-shards-design.md.
namespace tier::modules::multisig {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;

// Registry tag (the hardcoded type_tag -> Module table). Multisig is module 1.
inline constexpr std::uint16_t kType = 0x0001;

// Output type emitted when a spend reaches threshold: payload is the 32-byte
// tx_hash now authorized.
inline constexpr std::uint16_t kOutputAuthorizeSpend = 0x0001;

// Request op tag (first byte of every request). A spend authorizes an external
// transfer by its tx_hash; a set-config rotates the member set / threshold.
inline constexpr std::uint8_t kOpSpend = 0x00;
inline constexpr std::uint8_t kOpSetConfig = 0x01;
// A member reports authorized spends as committed on the ledger; once members
// at the threshold reported a spend, it leaves the state (see MultisigState).
inline constexpr std::uint8_t kOpSettle = 0x02;
inline constexpr char kSettleDomain[] = "tier-ms-settle-v1";
// Tx hashes in one settle request (bounded by the request payload size).
inline constexpr std::size_t kMaxSettleBatch = 120;

// Creation salt length (the random MDA seed) and the set-config signing domain.
inline constexpr std::size_t kSaltLen = 32;
inline constexpr char kSetConfigDomain[] = "tier-ms-setcfg-v1";

// Hard limits (strict-codec discipline; bounds apply() cost and state growth).
inline constexpr std::size_t kMaxMembers = 64;
inline constexpr std::size_t kMaxPending = 1024;     // open proposals
// Authorized spends not yet settled (in flight), not a lifetime total:
// settled spends leave the state.
inline constexpr std::size_t kMaxAuthorized = 65535;
// A spend proposal may carry the transfer body it approves (so every signer can
// read it from the state); bounded to keep the state small.
inline constexpr std::size_t kMaxSpendPayload = 4096;

// One open proposal (payload: a spend payload, see encode_spend_payload, or the
// set-config bytes): the digest being approved, its op/payload (so the quorum
// knows what to execute), and who has approved it so far.
struct Proposal {
  std::uint8_t op = kOpSpend;
  Digest256 digest{};                    // signed digest (== tx_hash for a spend)
  // spend: the spend payload (encode_spend_payload), or empty if no approval
  // carried it; set-config: the set-config bytes.
  std::vector<Byte> payload;
  std::vector<std::uint16_t> approvers;  // member indices, in approval order
};

// The full instance state (decoded). authorized/pending are in deterministic
// insertion order (the consensus-ordered request log drives insertions).
struct MultisigState {
  std::uint64_t config_epoch = 0;     // bumped on every applied set-config
  std::uint16_t threshold = 0;
  std::vector<Ed25519PublicKey> members;
  std::vector<Digest256> authorized;  // authorized, not yet settled
  std::vector<Proposal> pending;
  // Per authorized spend: the coins it spends (when the module knew its body)
  // and the members that reported it committed. A spend naming a coin of an
  // authorized spend is refused, and authorizing a spend drops the open
  // proposals that share an input - two different authorized spends of one
  // coin could split the committee and freeze the coin for good. When members
  // at the threshold have reported a spend committed (kOpSettle), it leaves
  // `authorized` and `spends`: the state holds only work in flight, never the
  // history, so it does not grow with the number of transactions. Encoded as a
  // trailing section only when non-empty, so earlier states decode unchanged.
  struct AuthorizedSpend {
    Digest256 tx{};
    std::vector<Digest256> inputs;          // empty: body unknown
    std::vector<std::uint16_t> settled_by;  // member indices, report order
  };
  std::vector<AuthorizedSpend> spends;
};

// Coins spent by authorized spends (every input of `spends`).
[[nodiscard]] std::vector<Digest256> consumed_coins(const MultisigState& st);

// A settle request: member `member_index` reports `txs` (authorized spends of
// this instance) as committed on the ledger. It signs settle_digest(payload);
// the payload binds the current config epoch (member indices change on a
// rotation), so a report cannot be replayed into another signer set.
[[nodiscard]] std::vector<Byte> encode_settle_payload(
    std::uint64_t epoch, const std::vector<Digest256>& txs);
[[nodiscard]] Digest256 settle_digest(ByteSpan payload);
[[nodiscard]] std::vector<Byte> encode_settle(ByteSpan payload,
                                              std::uint16_t member_index,
                                              ByteSpan signature);

// The coin ids a spend payload's transfer body consumes; nullopt if the
// payload is empty or its body does not decode as a transfer body (a legacy
// proposal: no input conflict check applies to it).
[[nodiscard]] std::optional<std::vector<Digest256>> spend_payload_inputs(
    ByteSpan spend_payload);

// --- Codec helpers (also used by M3 and tests) ----------------------------

// Instance creation config: threshold + ordered member keys + the 32-byte
// random salt. This is exactly what MultisigModule::init() consumes. The salt is
// the instance's MDA seed (compute_module_address(kType, salt)); the member set
// is the INITIAL set only (it may be rotated later via set-config). Deterministic.
[[nodiscard]] std::vector<Byte> encode_config(
    std::uint16_t threshold, const std::vector<Ed25519PublicKey>& members,
    const Digest256& salt);

// A spend "approve" request: one member signs tx_hash with their member key. The
// first approval for a tx_hash opens the proposal; later ones add to it.
[[nodiscard]] std::vector<Byte> encode_spend_approve(const Digest256& tx_hash,
                                                     std::uint16_t member_index,
                                                     ByteSpan signature);

// A spend proposal's payload: [body_len:u16][transfer body][hint keys:32 x n].
// The body is codec::encode_transfer_body of the spend (the module checks
// tagged_hash(kTransferDomain, body) == tx_hash). The hints are the public keys
// of key-owned recipients, so signers can show tier addresses (an output names
// only sha256(key)); they are NOT checked by the module - a client must accept
// a hint only if sha256(hint) equals an output owner id.
struct SpendPayload {
  ByteSpan body;  // views into the decoded payload
  std::vector<Ed25519PublicKey> hints;
};
[[nodiscard]] std::vector<Byte> encode_spend_payload(
    ByteSpan transfer_body, const std::vector<Ed25519PublicKey>& hints);
[[nodiscard]] std::optional<SpendPayload> decode_spend_payload(ByteSpan payload);

// The same as encode_spend_approve, carrying a spend payload
// (encode_spend_payload). The module verifies the body against tx_hash and
// keeps the payload in the proposal, so the other signers can read the spend
// before approving. The first approval should carry it.
[[nodiscard]] std::vector<Byte> encode_spend_approve_with_body(
    const Digest256& tx_hash, std::uint16_t member_index, ByteSpan signature,
    ByteSpan spend_payload);

// The canonical set-config payload: the epoch it applies to (must equal the
// instance's current config_epoch) plus the NEW threshold and member set.
[[nodiscard]] std::vector<Byte> encode_set_config_payload(
    std::uint64_t epoch, std::uint16_t new_threshold,
    const std::vector<Ed25519PublicKey>& new_members);

// The digest a member signs to approve a set-config payload (domain-separated
// from a spend tx_hash). This is what goes in the request's digest field.
[[nodiscard]] Digest256 set_config_digest(ByteSpan payload);

// A set-config "approve" request: member signs set_config_digest(payload). The
// full payload rides along so every replica can execute the change at threshold.
[[nodiscard]] std::vector<Byte> encode_set_config_approve(
    ByteSpan payload, std::uint16_t member_index, ByteSpan signature);

// A set-config payload decoded (for showing a pending rotation to signers).
struct SetConfigChange {
  std::uint64_t epoch = 0;  // the config epoch it applies to
  std::uint16_t threshold = 0;
  std::vector<Ed25519PublicKey> members;
};
[[nodiscard]] std::optional<SetConfigChange> decode_set_config_payload(
    ByteSpan payload);

// Decode the serialized instance state (for M3/tests/inspection). nullopt on any
// malformed encoding.
[[nodiscard]] std::optional<MultisigState> decode_state(ByteSpan state);

// The 32-byte tx_hash carried by a kOutputAuthorizeSpend output payload.
[[nodiscard]] std::optional<Digest256> decode_authorize_spend(ByteSpan payload);

// --- The module -----------------------------------------------------------

class MultisigModule final : public tier::state::Module {
 public:
  [[nodiscard]] std::uint16_t type_tag() const noexcept override {
    return kType;
  }
  [[nodiscard]] std::vector<Byte> init(ByteSpan config) const override;
  [[nodiscard]] tier::state::ApplyResult apply(
      ByteSpan state, ByteSpan request) const override;
};

}  // namespace tier::modules::multisig
