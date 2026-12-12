#pragma once

#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace tier::core {

// Where a node finds its network's genesis file: a human-readable JSON document
// (committee version 0 + genesis coins), resolved by network name - exactly like
// seeds (see seeds.hpp). A node joins one network; its genesis is a per-network
// artifact, not a per-invocation path. Both tierd and tierctl resolve it the
// same way, so they always agree. The canonical files live in the repository at
// genesis/<network>.json and are the single source of truth.
//
// Resolution order, mirroring TIER_SEEDS:
//   1. TIER_GENESIS - a full override pointing at a genesis file, for private
//      and test networks (and the Docker e2e). A node runs one network, so one
//      variable suffices.
//   2. An installed per-network file at /usr/share/tier/genesis/<network>.json
//      (shipped by the package), used only if it exists. No public-network file
//      exists yet: this arrives with the committee bootstrap, the same way
//      mainnet seeds are baked and testnet has none. Until then public networks
//      resolve to nothing (payments stay off on that network), which is correct
//      - there is no mainnet emission to point at while pools/multisig are
//      undesigned.
//
// Returns the resolved filesystem path, or std::nullopt when this network has no
// genesis. Parsing the file (and thus the ledger dependency) stays out of core:
// this returns only the location.
inline std::optional<std::string> genesis_path_for(std::string_view network) {
  if (const char* const env = std::getenv("TIER_GENESIS");
      env != nullptr && *env != '\0') {
    return std::string(env);
  }
  std::error_code ec;
  std::filesystem::path installed =
      std::filesystem::path("/usr/share/tier/genesis") /
      (std::string(network) + ".json");
  if (std::filesystem::exists(installed, ec)) {
    return installed.string();
  }
  return std::nullopt;
}

}  // namespace tier::core
