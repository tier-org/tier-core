#include "tier/net/user_directory.hpp"

#include <algorithm>

namespace tier::net {

bool UserDirectory::enroll(const tier::crypto::Ed25519PublicKey& user_pub,
                           const tier::core::PeerId& device,
                           tier::crypto::ByteSpan credential,
                           std::uint64_t issued_unix, std::uint64_t expiry_unix,
                           std::uint64_t now_unix) {
  if (expiry_unix <= now_unix) {
    return false;  // already expired on arrival
  }
  if (credential.size() != tier::msg::kDeviceCredentialSize) {
    return false;
  }
  Credential cred{};
  std::copy(credential.begin(), credential.end(), cred.begin());
  const tier::core::PeerId user = tier::msg::user_id_of(user_pub);

  auto user_it = users_.find(user);
  const bool new_user = user_it == users_.end();

  if (new_user) {
    if (users_.size() >= max_users_) {
      prune(now_unix);
      if (users_.size() >= max_users_) {
        return false;
      }
    }
    user_it = users_.emplace(user, User{user_pub, {}}).first;
  }

  auto& devices = user_it->second.devices;
  const auto dev_it = devices.find(device);
  if (dev_it != devices.end()) {
    // Refresh: only a strictly newer issue stamp wins (anti-rollback).
    if (issued_unix <= dev_it->second.issued_unix) {
      return false;
    }
    dev_it->second = Device{issued_unix, expiry_unix, cred};
    return true;
  }

  // A new device for this user. Reclaim expired slots before refusing.
  if (devices.size() >= max_devices_per_user_) {
    for (auto it = devices.begin(); it != devices.end();) {
      if (it->second.expiry_unix <= now_unix) {
        it = devices.erase(it);
      } else {
        ++it;
      }
    }
    if (devices.size() >= max_devices_per_user_) {
      // Do not leave an empty user behind if we just created one.
      if (new_user && devices.empty()) {
        users_.erase(user_it);
      }
      return false;
    }
  }
  devices.emplace(device, Device{issued_unix, expiry_unix, cred});
  return true;
}

bool UserDirectory::remove(const tier::core::PeerId& user,
                           const tier::core::PeerId& device) {
  const auto user_it = users_.find(user);
  if (user_it == users_.end()) {
    return false;
  }
  const bool erased = user_it->second.devices.erase(device) != 0;
  if (user_it->second.devices.empty()) {
    users_.erase(user_it);
  }
  return erased;
}

std::optional<UserDirectory::Entry> UserDirectory::lookup(
    const tier::core::PeerId& user, std::uint64_t now_unix) const {
  const auto user_it = users_.find(user);
  if (user_it == users_.end()) {
    return std::nullopt;
  }
  Entry out;
  out.user_pub = user_it->second.user_pub;
  for (const auto& [device, entry] : user_it->second.devices) {
    if (entry.expiry_unix > now_unix) {
      // std::map iterates in sorted key order.
      out.devices.push_back(tier::msg::DeviceProof{
          device, std::vector<tier::crypto::Byte>(entry.credential.begin(),
                                                  entry.credential.end())});
    }
  }
  if (out.devices.empty()) {
    return std::nullopt;
  }
  return out;
}

void UserDirectory::prune(std::uint64_t now_unix) {
  for (auto user_it = users_.begin(); user_it != users_.end();) {
    auto& devices = user_it->second.devices;
    for (auto it = devices.begin(); it != devices.end();) {
      if (it->second.expiry_unix <= now_unix) {
        it = devices.erase(it);
      } else {
        ++it;
      }
    }
    if (devices.empty()) {
      user_it = users_.erase(user_it);
    } else {
      ++user_it;
    }
  }
}

}  // namespace tier::net
