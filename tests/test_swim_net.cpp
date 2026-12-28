#include <chrono>
#include <cstdio>
#include <memory>

#include "tier/core/membership.hpp"
#include "tier/core/swim.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/net/node.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

tier::core::SwimConfig fast_config() {
  tier::core::SwimConfig cfg;
  cfg.probe_period = std::chrono::milliseconds(100);
  cfg.ping_timeout = std::chrono::milliseconds(40);
  cfg.suspicion_timeout = std::chrono::milliseconds(300);
  cfg.dead_cleanup = std::chrono::milliseconds(300);
  return cfg;
}

// Pump both nodes until `done` holds or the wall-clock deadline passes.
template <typename Fn>
bool pump(const std::chrono::milliseconds budget, Fn&& done,
          tier::net::Node* a, tier::net::Node* b) {
  const auto start = std::chrono::steady_clock::now();
  while (std::chrono::steady_clock::now() - start < budget) {
    if (a != nullptr) {
      a->poll(10);
    }
    if (b != nullptr) {
      b->poll(10);
    }
    if (done()) {
      return true;
    }
  }
  return done();
}

}  // namespace

int main() {
  using tier::core::Role;

  auto a = std::make_unique<tier::net::Node>(
      tier::crypto::NodeIdentity::generate(), tier::core::role_bit(Role::validator),
      "127.0.0.1", 0, fast_config());
  auto b = std::make_unique<tier::net::Node>(
      tier::crypto::NodeIdentity::generate(), tier::core::role_bit(Role::client),
      "127.0.0.1", 0, fast_config());

  const auto a_id = a->peer_id();
  b->connect("127.0.0.1", a->local_port());

  const bool converged = pump(
      std::chrono::seconds(10),
      [&] { return a->membership().size() == 2 && b->membership().size() == 2; },
      a.get(), b.get());
  check(converged, "two nodes converge to size 2");

  // Kill A. B should probe it, fail, and walk it suspect -> dead -> removed.
  a.reset();

  const bool detected_dead = pump(
      std::chrono::seconds(15),
      [&] {
        const auto info = b->membership().find(a_id);
        return info && info->liveness == tier::core::Liveness::dead;
      },
      nullptr, b.get());
  check(detected_dead, "B marks the departed peer dead");

  const bool removed = pump(
      std::chrono::seconds(15), [&] { return !b->membership().find(a_id); },
      nullptr, b.get());
  check(removed, "B eventually removes the dead peer");

  // A false suspicion is refuted by the rumor alone. Two backbone nodes with the
  // periodic full sync pushed out of reach (an hour): a short partition makes C
  // suspect D; once it heals, C's suspect mark must reach D as a rumor, D raises
  // its incarnation, and C sees D alive again before the suspicion timeout
  // would declare it dead. Without the rumor, D would never hear of the
  // suspicion and C would declare a live peer dead.
  {
    tier::core::SwimConfig cfg = fast_config();
    cfg.suspicion_timeout = std::chrono::milliseconds(3000);
    cfg.full_sync_interval = std::chrono::hours(1);
    auto c = std::make_unique<tier::net::Node>(
        tier::crypto::NodeIdentity::generate(), tier::core::role_bit(Role::validator),
        "127.0.0.1", 0, cfg);
    auto d = std::make_unique<tier::net::Node>(
        tier::crypto::NodeIdentity::generate(),
        tier::core::role_bit(Role::transmitter), "127.0.0.1", 0, cfg);
    const auto d_id = d->peer_id();
    d->connect("127.0.0.1", c->local_port());
    check(pump(std::chrono::seconds(10),
               [&] { return c->membership().size() == 2 && d->membership().size() == 2; },
               c.get(), d.get()),
          "rumor refute: two backbone nodes converge");
    const auto before = c->membership().find(d_id);
    const std::uint64_t inc0 = before ? before->incarnation : 0;

    d->set_link_loss(1.0, 0x51);  // partition: D answers nothing
    check(pump(std::chrono::seconds(5),
               [&] {
                 const auto info = c->membership().find(d_id);
                 return info && info->liveness == tier::core::Liveness::suspect;
               },
               c.get(), d.get()),
          "rumor refute: C suspects the partitioned D");
    d->set_link_loss(0.0, 0x52);  // heal, well inside the suspicion timeout

    bool saw_dead = false;
    const bool refuted = pump(
        std::chrono::milliseconds(2500),
        [&] {
          const auto info = c->membership().find(d_id);
          saw_dead = saw_dead || !info || info->liveness == tier::core::Liveness::dead;
          return info && info->liveness == tier::core::Liveness::alive &&
                 info->incarnation > inc0;
        },
        c.get(), d.get());
    check(refuted, "rumor refute: C sees D alive at a higher incarnation");
    check(!saw_dead, "rumor refute: the live D is never declared dead");
  }

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
