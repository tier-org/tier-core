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
// (owner.kind=module); to spend it, a threshold t of the n member keys must
// approve the exact spend, identified by the transfer's tx_hash. When the t-th
// distinct valid approval lands, apply() emits an authorize-spend Output that
// the fast-path (M3) accepts - via the shard quorum-certificate over it - as the
// authority to spend the MDA-owned coin.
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

// Hard limits (strict-codec discipline; bounds apply() cost and state growth).
inline constexpr std::size_t kMaxMembers = 64;
inline constexpr std::size_t kMaxPending = 1024;     // open proposals
inline constexpr std::size_t kMaxAuthorized = 65535;  // retained authorizations

// One open proposal: the spend being approved and who has approved it so far.
struct Proposal {
  Digest256 tx_hash{};
  std::vector<std::uint16_t> approvers;  // member indices, in approval order
};

// The full instance state (decoded). authorized/pending are in deterministic
// insertion order (the consensus-ordered request log drives insertions).
struct MultisigState {
  std::uint16_t threshold = 0;
  std::vector<Ed25519PublicKey> members;
  std::vector<Digest256> authorized;  // tx_hashes already authorized (once each)
  std::vector<Proposal> pending;
};

// --- Codec helpers (also used by M3 and tests) ----------------------------

// Instance creation config: threshold + ordered member keys. This is exactly
// what MultisigModule::init() consumes, and what the instance MDA will commit to
// (M4). Deterministic: identical config -> identical bytes.
[[nodiscard]] std::vector<Byte> encode_config(
    std::uint16_t threshold, const std::vector<Ed25519PublicKey>& members);

// An "approve" request: one member signs tx_hash with their member key. The
// first approval for a tx_hash opens the proposal; later ones add to it.
[[nodiscard]] std::vector<Byte> encode_approve(const Digest256& tx_hash,
                                               std::uint16_t member_index,
                                               ByteSpan signature);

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
