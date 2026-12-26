#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "tier/codec/asset.hpp"  // AssetId
#include "tier/codec/coin.hpp"  // Owner
#include "tier/codec/defs.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

inline constexpr std::uint8_t kTransferFormat = 1;
inline constexpr std::string_view kTransferDomain = "tier-tx-v1";
inline constexpr std::size_t kMaxTransferInputs = 16;
inline constexpr std::size_t kMaxTransferOutputs = 16;

// The SIGNED IDENTITY of a transaction - what tx_hash covers and owners sign. It
// is deliberately non-recursive: an input references its source transaction only
// by parent_tx_hash (32 bytes), never by embedding the parent body. The parent
// bodies and their certificates (the input proof) and the owner signatures
// (witnesses) travel alongside the body, OUTSIDE tx_hash, assembled at the
// ledger layer. This keeps tx_hash intrinsic and stable (it does not depend on
// how much history is bundled) and breaks the recursion to genesis. See
// payments-v0-design.md section 4.4.

enum class InputSource : std::uint8_t {
  genesis = 0,      // created at genesis; referenced by genesis_index
  transaction = 1,  // created by a transaction; referenced by parent_tx_hash + output_index
  marker = 2,       // a module's zero-value one-time marker (compute_marker_coin_id)
};

struct InputRef {
  tier::crypto::Digest256 coin_id{};
  tier::crypto::Ed25519PublicKey owner_pub{};  // sha256(owner_pub) must equal the output owner.id
  InputSource source = InputSource::genesis;
  std::uint16_t genesis_index = 0;              // when source == genesis
  tier::crypto::Digest256 parent_tx_hash{};     // when source == transaction
  std::uint16_t output_index = 0;               // when source == transaction
  tier::crypto::Digest256 module_id{};          // when source == marker: the module's MDA
  tier::crypto::Digest256 marker{};             // when source == marker
};

struct Output {
  Owner owner;
  AssetId asset_id{};
  std::uint64_t amount = 0;  // minimal units, must be > 0
};

struct TransferBody {
  tier::crypto::Digest256 network_id{};
  tier::crypto::Digest256 committee_hash{};  // anchor: current committee version hash
  std::vector<InputRef> inputs;              // 1..16, coin_id unique
  std::vector<Output> outputs;               // 1..16, amount > 0
  std::uint64_t fee = 0;
  tier::crypto::Digest256 memo_hash{};       // zero = none
};

// [format:1=1][network_id:32][committee_hash:32]
//   [input_count:1] inputs x ( [coin_id:32][owner_pub:32][src:1]
//       src==0: [genesis_index:2]   src==1: [parent_tx_hash:32][output_index:2]
//       src==2: [module_id:32][marker:32] )
//   [output_count:1] outputs x ( [owner.kind:1][owner.id:32][asset_id:32][amount:8] )
//   [fee:8][memo_hash:32]
// encode throws CodecError on an invalid body (empty/oversize input or output
// list, a zero output amount, or duplicate input coin_ids) so an invalid body is
// never emitted.
[[nodiscard]] std::vector<Byte> encode_transfer_body(const TransferBody& body);

// Returns std::nullopt on unknown version/source tag, an out-of-range count, a
// zero output amount, duplicate input coin_ids, truncation, or trailing bytes.
[[nodiscard]] std::optional<TransferBody> decode_transfer_body(ByteSpan input);

// tx_hash = tagged_hash("tier-tx-v1", encode_transfer_body(body)). Owners sign
// this hash; it is the coin source_hash for coins the transaction creates.
[[nodiscard]] tier::crypto::Digest256 transfer_tx_hash(const TransferBody& body);

}  // namespace tier::codec
