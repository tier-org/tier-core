#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/spend.hpp"

// The per-network bootstrap is a human-readable JSON file committed to the
// repository (genesis/<network>.json) - the single source of truth, read
// identically by every validator and client, exactly like a chain's
// genesis.json. There is no per-node generation step: one file is authored
// once and shipped; a node only reads it.
//
// Shape:
//   {
//     "network": "<name>",
//     "committee": [ { "key": "<64-hex ed25519 pubkey>", "weight": <u32 > 0> }, ... ],
//     "modules":   [ { "type": <u16>, "salt": "<64-hex>", "threshold": <u16 > 0>,
//                      "members": [ "<64-hex pubkey>", ... ] }, ... ],
//     "coins":     [ { "module": <index into modules>,  // MDA-owned coin
//                      "asset": "<asset address>", "amount": <u64 > 0> },
//                    { "owner": "<64-hex>", "kind": <1|3, optional, default 1>,
//                      "asset": "<asset address>", "amount": <u64 > 0> }, ... ]
//   }
//
// committee members are 1..64; the file may list them in any order (the loader
// sorts by node_key and rejects duplicates). "modules" (optional, 0..255)
// declares state-module instances: each instance's address is keyless and
// derived from its random "salt" alone (compute_module_address(type, salt)), so
// its signer set can rotate later without moving the address; "threshold"/
// "members" are the INITIAL signer set. coins are 0..65535; each becomes a
// genesis Output at its position (genesis_index). A coin is owned either by a
// module - "module" names a modules[] index and the owner is that instance's MDA
// (kind=3, keyless, spent only on the owning shard's quorum certificate) - or by
// a key: "owner" with "kind" 1 (default; "owner" is the pubkey, owner id is
// sha256(pubkey)) or 3 ("owner" is a 32-byte MDA used verbatim). "module" and
// "owner" are mutually exclusive.
//
// The network identity is derived from the CONTENT, not from the network name
// alone: network_id = tagged_hash("tier-network-v1", canonical(name, sorted
// members, coins)). So the committee hash and every genesis coin_id commit to
// the exact committee and allocation - two different genesis files can never
// share an identity, and a node that loaded a divergent file disagrees on
// network_id (and thus on coin ids and vote inputs) rather than silently
// interoperating.
namespace tier::ledger {

using tier::crypto::Digest256;

// Canonical identity preimage over the genesis content (see above). Members
// must already be sorted strictly ascending by node_key. Deterministic and
// independent of the JSON file's formatting, so re-serializing the same genesis
// yields the same network_id.
[[nodiscard]] Digest256 compute_network_id(
    std::string_view network,
    const std::vector<tier::codec::CommitteeMember>& sorted_members,
    const std::vector<Output>& outputs,
    const std::vector<GenesisModule>& modules);

// Parse and validate a genesis JSON document. On success returns a GenesisFile
// whose committee is version 0 with network_id derived from the content
// (compute_network_id). On any failure returns std::nullopt and, if `error` is
// non-null, sets it to a one-line reason. `expected_network` (when non-empty)
// must equal the document's "network" field, so a node cannot load another
// network's genesis by pointing TIER_GENESIS at the wrong file.
[[nodiscard]] std::optional<GenesisFile> load_genesis_json(
    std::string_view text, std::string_view expected_network,
    std::string* error);

}  // namespace tier::ledger
