#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "tier/codec/asset.hpp"

// How a client names an asset: the built-ins by name (BYTE, TIER), any other
// by its asset address (tier::core::asset_address_from_id, "tiera1..." also
// accepted on input).
namespace tier::ledger {

// "BYTE", "TIER", or the asset address.
[[nodiscard]] std::string asset_name(const tier::codec::AssetId& asset_id);

// "BYTE", "TIER" (exact case) or an asset address; nullopt otherwise.
[[nodiscard]] std::optional<tier::codec::AssetId> parse_asset_name(std::string_view text);

}  // namespace tier::ledger
