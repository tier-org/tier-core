// Tests for the communicator's user directory (tier::net): enroll and lookup,
// expiry, the monotonic-issue rollback guard, the per-user and total bounds,
// and the user key and per-device credentials a lookup hands back.
#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <vector>

#include "tier/core/membership.hpp"
#include "tier/msg/user.hpp"
#include "tier/net/user_directory.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

tier::core::PeerId id_from(unsigned idx) {
  tier::core::PeerId id{};
  id[0] = static_cast<std::uint8_t>(idx & 0xFF);
  id[1] = static_cast<std::uint8_t>((idx >> 8) & 0xFF);
  id[2] = static_cast<std::uint8_t>((idx >> 16) & 0xFF);
  return id;
}

// A user key stand-in: the directory stores it and derives the user id from it
// (it never verifies anything itself; the node does before enroll()).
tier::crypto::Ed25519PublicKey pub_from(unsigned idx) {
  tier::crypto::Ed25519PublicKey k{};
  k[0] = static_cast<std::uint8_t>(idx & 0xFF);
  k[31] = 0xA5;
  return k;
}

tier::core::PeerId uid(unsigned idx) { return tier::msg::user_id_of(pub_from(idx)); }

// An Ed25519-credential-sized blob (expiry, length, 64-byte signature) tagged
// with the device index, to check it round-trips.
std::vector<std::uint8_t> cred_for(unsigned device) {
  std::vector<std::uint8_t> c(8 + 2 + 64, 0x11);
  c[0] = static_cast<std::uint8_t>(device & 0xFF);
  return c;
}

bool enroll(tier::net::UserDirectory& d, unsigned user, unsigned device,
            std::uint64_t issued, std::uint64_t expiry, std::uint64_t now) {
  const auto c = cred_for(device);
  return d.enroll(pub_from(user), id_from(device),
                  tier::crypto::ByteSpan(c.data(), c.size()), issued, expiry, now);
}

std::vector<tier::core::PeerId> ids(const tier::net::UserDirectory& d, unsigned user,
                                    std::uint64_t now) {
  std::vector<tier::core::PeerId> out;
  if (const auto e = d.lookup(uid(user), now)) {
    for (const auto& dev : e->devices) out.push_back(dev.device_id);
  }
  return out;
}

bool has(const std::vector<tier::core::PeerId>& v, const tier::core::PeerId& id) {
  return std::find(v.begin(), v.end(), id) != v.end();
}

}  // namespace

int main() {
  using tier::net::UserDirectory;

  // Enroll two devices under one user; both resolve.
  {
    UserDirectory d;
    check(enroll(d, 1, 10, /*issued=*/1, /*expiry=*/100, /*now=*/0),
          "device 1 enrolled");
    check(enroll(d, 1, 11, /*issued=*/1, /*expiry=*/100, /*now=*/0),
          "device 2 enrolled");
    const auto devices = ids(d, 1, 50);
    check(devices.size() == 2, "both devices resolve");
    check(has(devices, id_from(10)) && has(devices, id_from(11)),
          "both device ids present");
    check(!d.lookup(uid(999), 50).has_value(), "unknown user resolves to nothing");
  }

  // remove(): a single (user, device) enrollment is dropped on demand (an
  // authenticated user_deregister), and the user disappears once empty.
  {
    UserDirectory d;
    enroll(d, 1, 10, 1, /*expiry=*/100, 0);
    enroll(d, 1, 11, 1, /*expiry=*/100, 0);
    check(!d.remove(uid(1), id_from(99)), "removing an unknown device is a no-op");
    check(d.remove(uid(1), id_from(10)), "device 1 removed");
    check(ids(d, 1, 50).size() == 1, "only device 2 remains");
    check(d.remove(uid(1), id_from(11)), "device 2 removed");
    check(ids(d, 1, 50).empty() && d.user_count() == 0,
          "user dropped once it has no devices");
    check(!d.remove(uid(999), id_from(10)), "removing from an unknown user is a no-op");
  }

  // Expiry: a device drops out at its expiry, and the user disappears once it
  // has no live devices.
  {
    UserDirectory d;
    enroll(d, 1, 10, 1, /*expiry=*/100, 0);
    check(ids(d, 1, 99).size() == 1, "present before expiry");
    check(ids(d, 1, 100).empty(), "gone at expiry");
    d.prune(100);
    check(d.user_count() == 0, "user pruned once it has no live devices");
  }

  // Monotonic issue stamp: a refresh must be strictly newer.
  {
    UserDirectory d;
    enroll(d, 1, 10, /*issued=*/5, /*expiry=*/100, 0);
    check(!enroll(d, 1, 10, /*issued=*/5, /*expiry=*/200, 0),
          "same issue stamp does not refresh");
    check(!enroll(d, 1, 10, /*issued=*/4, /*expiry=*/200, 0),
          "older issue stamp does not refresh");
    check(enroll(d, 1, 10, /*issued=*/6, /*expiry=*/200, 0),
          "newer issue stamp refreshes");
    check(ids(d, 1, 150).size() == 1, "refreshed device still present");
  }

  // Per-user device cap: a full device set refuses a new device (live ones kept).
  {
    UserDirectory d(100, /*max_devices_per_user=*/2);
    check(enroll(d, 1, 10, 1, 100, 0), "device 1 under cap");
    check(enroll(d, 1, 11, 1, 100, 0), "device 2 fills cap");
    check(!enroll(d, 1, 12, 1, 100, 0),
          "a third device is refused when the set is full of live entries");
    check(ids(d, 1, 50).size() == 2, "device set stays at the cap");
  }

  // The default device cap: kMaxDevicesPerUser (16) devices, the next refused.
  {
    UserDirectory d;
    std::size_t enrolled = 0;
    const std::size_t tried = tier::net::kMaxDevicesPerUser + 1;
    for (std::size_t i = 0; i < tried; ++i) {
      if (enroll(d, 1, static_cast<unsigned>(100 + i), 1, 100, 0)) {
        ++enrolled;
      }
    }
    check(tier::net::kMaxDevicesPerUser == 16, "the default device cap is 16");
    check(enrolled == tier::net::kMaxDevicesPerUser,
          "the default cap takes 16 devices and refuses the next");
    check(ids(d, 1, 50).size() == tier::net::kMaxDevicesPerUser,
          "all 16 resolve");
  }

  // Total-user cap: a new user is refused when full of live users.
  {
    UserDirectory d(/*max_users=*/2, 8);
    check(enroll(d, 1, 10, 1, 100, 0), "user 1");
    check(enroll(d, 2, 10, 1, 100, 0), "user 2 fills cap");
    check(!enroll(d, 3, 10, 1, 100, 0),
          "a third user is refused when full");
    check(d.user_count() == 2, "user table stays at the cap");
  }

  // A lookup hands back the user key and each device's credential as enrolled;
  // a credential of the wrong size is refused.
  {
    UserDirectory d;
    check(enroll(d, 1, 10, 1, 100, 0), "device enrolled with its credential");
    check(enroll(d, 1, 11, 1, 100, 0), "second device enrolled with its credential");
    const auto e = d.lookup(uid(1), 50);
    check(e.has_value() && e->user_pub == pub_from(1), "lookup returns the user key");
    check(e.has_value() && e->devices.size() == 2 &&
              e->devices[0].credential == cred_for(10) &&
              e->devices[1].credential == cred_for(11),
          "lookup returns each device's credential");
    const std::vector<std::uint8_t> too_long(tier::msg::kMaxDeviceCredential + 1, 0);
    check(!d.enroll(pub_from(1), id_from(12),
                    tier::crypto::ByteSpan(too_long.data(), too_long.size()), 1, 100, 0),
          "a credential over the limit is refused");
    check(!d.enroll(pub_from(1), id_from(12), tier::crypto::ByteSpan(), 1, 100, 0),
          "an empty credential is refused");
    check(ids(d, 1, 50).size() == 2, "refused device not added");
    // A credential longer than an Ed25519 one (a later signature scheme) up to
    // the limit is kept whole.
    const std::vector<std::uint8_t> longest(tier::msg::kMaxDeviceCredential, 0x22);
    check(d.enroll(pub_from(1), id_from(13),
                   tier::crypto::ByteSpan(longest.data(), longest.size()), 1, 100, 0),
          "a credential at the limit is stored");
    const auto e2 = d.lookup(uid(1), 50);
    check(e2.has_value() && e2->devices.size() == 3 && e2->devices[2].credential == longest,
          "the longest credential round-trips");
  }

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
