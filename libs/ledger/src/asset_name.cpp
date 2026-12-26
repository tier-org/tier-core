#include "tier/ledger/asset_name.hpp"

#include "tier/core/address.hpp"

namespace tier::ledger {

std::string asset_name(const tier::codec::AssetId& asset_id) {
  if (asset_id == tier::codec::kByteAsset) {
    return "BYTE";
  }
  if (asset_id == tier::codec::kTierAsset) {
    return "TIER";
  }
  return tier::core::asset_address_from_id(asset_id);
}

std::optional<tier::codec::AssetId> parse_asset_name(std::string_view text) {
  if (text == "BYTE") {
    return tier::codec::kByteAsset;
  }
  if (text == "TIER") {
    return tier::codec::kTierAsset;
  }
  return tier::core::asset_id_from_address(text);
}

}  // namespace tier::ledger
