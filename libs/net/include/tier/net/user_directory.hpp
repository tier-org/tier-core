#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "tier/core/membership.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/msg/user.hpp"

// A communicator's bounded directory of which device ids are enrolled under a
// user id (see docs/messenger.md). It keeps the user key and each device's
// credential (up to tier::msg::kMaxDeviceCredential bytes) so a lookup answer can be verified by
// the asker; the node verifies a credential before calling enroll(). No message
// data, and nothing durable beyond short-lived, expiring enrollments. Bounded in both dimensions (users, and devices per user)
// so it cannot grow without limit, same spirit as the membership and presence
// budgets.
namespace tier::net {

inline constexpr std::size_t kDefaultMaxDirectoryUsers = 100000;
// Devices one user may have enrolled on a node at a time. Each device keeps a
// credential (up to kMaxDeviceCredential bytes), so this times
// kDefaultMaxDirectoryUsers bounds the directory's memory (about 0.4 GB at
// worst). The lookup codec still reads up to 64 (tier::msg), so answers from
// nodes with the former bound stay readable.
inline constexpr std::size_t kMaxDevicesPerUser = 16;

class UserDirectory {
 public:
  UserDirectory() = default;
  UserDirectory(std::size_t max_users, std::size_t max_devices_per_user)
      : max_users_(max_users), max_devices_per_user_(max_devices_per_user) {}

  // A user's live enrollments, as answered to a lookup.
  struct Entry {
    tier::crypto::Ed25519PublicKey user_pub{};
    std::vector<tier::msg::DeviceProof> devices;  // live, sorted by device id
  };

  // Enroll (or refresh) `device` under the user of `user_pub`, keeping its
  // `credential` (already verified by the caller; refused if empty or longer
  // than tier::msg::kMaxDeviceCredential). A per-(user,device) monotonic
  // issue stamp rejects a replayed older enrollment. When the user's device set
  // is full of live entries, or the table is full of users, a new entry is
  // refused rather than evicting a live one; expired entries are reclaimed
  // first. Returns true if stored.
  bool enroll(const tier::crypto::Ed25519PublicKey& user_pub,
              const tier::core::PeerId& device, tier::crypto::ByteSpan credential,
              std::uint64_t issued_unix, std::uint64_t expiry_unix,
              std::uint64_t now_unix);

  // Remove a single (user, device) enrollment, e.g. on an authenticated
  // user_deregister (the device went offline). Returns true if an entry was
  // removed. The user is dropped if it is left with no devices.
  bool remove(const tier::core::PeerId& user, const tier::core::PeerId& device);

  // The live enrollments of `user` at `now_unix`; std::nullopt if it has none.
  [[nodiscard]] std::optional<Entry> lookup(const tier::core::PeerId& user,
                                            std::uint64_t now_unix) const;

  // Drop every expired device, and every user left with no devices.
  void prune(std::uint64_t now_unix);

  [[nodiscard]] std::size_t user_count() const noexcept { return users_.size(); }

 private:
  using Credential = std::vector<tier::crypto::Byte>;
  struct Device {
    std::uint64_t issued_unix;
    std::uint64_t expiry_unix;
    Credential credential;
  };
  struct User {
    tier::crypto::Ed25519PublicKey user_pub{};
    std::map<tier::core::PeerId, Device> devices;
  };

  std::size_t max_users_ = kDefaultMaxDirectoryUsers;
  std::size_t max_devices_per_user_ = kMaxDevicesPerUser;
  std::map<tier::core::PeerId, User> users_;
};

}  // namespace tier::net
