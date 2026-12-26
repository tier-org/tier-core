#pragma once

#include "tier/crypto/primitives.hpp"

namespace tier::codec {

// An asset's id: 32 bytes, on every coin and output. A created asset's id is a
// hash of its creator and seed (libs/modules/assets); the network's built-in
// assets have reserved ids no hash reaches in practice.
using AssetId = tier::crypto::Digest256;

namespace asset_detail {
constexpr AssetId reserved(tier::crypto::Byte last) {
  AssetId a{};
  a[a.size() - 1] = last;
  return a;
}
}  // namespace asset_detail

// BYTE: the network's fee and resource unit (00..00).
inline constexpr AssetId kByteAsset = asset_detail::reserved(0);
// TIER: the network's currency (00..01).
inline constexpr AssetId kTierAsset = asset_detail::reserved(1);

}  // namespace tier::codec
