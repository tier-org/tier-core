#pragma once

// Rate bounds on registry (shard) requests, shared by the replica that queues
// them (ShardService) and the gateway that takes them from local clients.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <span>

namespace tier::node::registry_rate {

// Request ops that create state for free (keys cost nothing, so anyone can
// make any number of them): multisig::kOpRegister and assets::kOpCreate
// (checked against the modules in shard_service.cpp).
inline constexpr std::uint8_t kOpRegister = 1;
inline constexpr std::uint8_t kOpCreate = 0x41;

[[nodiscard]] inline bool is_free_op(std::span<const std::uint8_t> request) {
  return !request.empty() && (request[0] == kOpRegister || request[0] == kOpCreate);
}

// At each replica, a burst of a minute's worth at once:
//  - free requests: kFreeOpsPerMinute per origin (the node that relayed them;
//    this node for its own), kFreeOpsGlobalPerMinute from all origins;
//  - every other request (signed by a member or an authority of a multisig or
//    asset that exists): kSignedOpsPerMinute per origin,
//    kSignedOpsGlobalPerMinute from all origins (how fast the log can grow).
inline constexpr double kFreeOpsPerMinute = 30;
inline constexpr double kFreeOpsGlobalPerMinute = 300;
inline constexpr double kSignedOpsPerMinute = 120;
inline constexpr double kSignedOpsGlobalPerMinute = 1200;
// At the gateway, per local user (uid): a third of a node's budget, so no one
// user of a shared node takes all of it.
inline constexpr double kLocalShare = 1.0 / 3.0;

template <typename TimePoint>
struct Bucket {
  double tokens = 0;
  TimePoint at{};
};

// Refill `b` (a minute's worth at most) and say whether it holds one token.
template <typename TimePoint>
bool refill(Bucket<TimePoint>& b, TimePoint now, double per_minute) {
  if (b.at == TimePoint{}) {
    b.tokens = per_minute;  // a new origin starts full
  } else if (now > b.at) {
    const double minutes = std::chrono::duration<double>(now - b.at).count() / 60.0;
    b.tokens = std::min(per_minute, b.tokens + (minutes * per_minute));
  }
  b.at = now;
  return b.tokens >= 1.0;
}

}  // namespace tier::node::registry_rate
