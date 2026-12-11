#pragma once

#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>

namespace tier::core {

// Where a node finds its network's bootstrap/genesis file (committee version 0 +
// genesis coins), resolved by network name - exactly like seeds (see seeds.hpp).
// A node joins one network; its genesis is a per-network artifact, not a
// per-invocation path. Both tierd and tierctl resolve it the same way, so they
// always agree.
//
// Resolution order, mirroring TIER_SEEDS:
//   1. TIER_GENESIS - a full override pointing at a genesis file, for private
//      and test networks (and the Docker e2e). A node runs one network, so one
//      variable suffices.
//   2. A baked per-network genesis. None exist yet: this arrives with the
//      committee bootstrap, the same way mainnet seeds are baked and testnet has
//      none. Until then public networks resolve to nothing (payments stay off on
//      that network), which is correct - there is no mainnet emission to point
//      at while pools/multisig are undesigned.
//
// Returns the resolved filesystem path, or std::nullopt when this network has no
// genesis. Decoding the file (and thus the ledger dependency) stays out of core:
// this returns only the location.
inline std::optional<std::string> genesis_path_for(std::string_view network) {
  if (const char* const env = std::getenv("TIER_GENESIS");
      env != nullptr && *env != '\0') {
    return std::string(env);
  }
  (void)network;  // no baked per-network genesis yet (see note above)
  return std::nullopt;
}

}  // namespace tier::core
