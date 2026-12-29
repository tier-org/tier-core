#include <algorithm>
#include <chrono>
#include <cstdio>
#include <initializer_list>
#include <memory>
#include <string>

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

tier::net::Node make_node(std::uint16_t port) {
  return tier::net::Node(tier::crypto::NodeIdentity::generate(),
                         tier::core::role_bit(tier::core::Role::client),
                         "127.0.0.1", port);
}

tier::net::Node make_backbone(std::uint16_t port) {
  return tier::net::Node(tier::crypto::NodeIdentity::generate(),
                         tier::core::role_bit(tier::core::Role::validator),
                         "127.0.0.1", port);
}

// A free loopback port, released again so nothing listens on it yet.
std::uint16_t free_port() {
  const tier::net::Node probe = make_node(0);
  return probe.local_port();
}

std::string loopback(std::uint16_t port) {
  return "127.0.0.1:" + std::to_string(port);
}

bool connected_to(const tier::net::Node& node, const tier::core::PeerId& peer) {
  const auto peers = node.connected_peers();
  return std::find(peers.begin(), peers.end(), peer) != peers.end();
}

// Pump every node until `done` holds or the deadline passes.
template <typename Done>
bool pump_until(std::initializer_list<tier::net::Node*> nodes, Done done,
                std::chrono::seconds deadline = std::chrono::seconds(20)) {
  const auto start = std::chrono::steady_clock::now();
  while (std::chrono::steady_clock::now() - start < deadline) {
    for (tier::net::Node* n : nodes) {
      n->poll(10);
    }
    if (done()) {
      return true;
    }
  }
  return false;
}

// Longer than a dial to a down address stays alive: QUIC keeps retransmitting
// the first handshake packet until the 30 s idle timeout, and a seed that comes
// up within that window is reached by that original dial. Waiting this long
// makes sure only the node's own seed retry can find a seed that comes back.
constexpr auto kDialLifetime = std::chrono::seconds(33);

// Longer than the longest seed backoff step (30 s +25% jitter) plus a handshake.
constexpr auto kSeedRetryWait = std::chrono::seconds(45);

// Two partial restarts at once (they share the long wait above):
//  - edge: an edge node reattached to a single backbone peer which does not
//    know the rest of the network (the first node back after the whole backbone
//    restarted). It must keep dialing its other seeds instead of settling on
//    that one connection: gossip from the lone peer would never tell it about
//    anybody else.
//  - backbone: a backbone node whose only connections are edge clients has not
//    found the backbone; client connections must not stop it dialing its seeds.
void test_partial_reattach() {
  // Edge scenario.
  tier::net::Node lone_a = make_backbone(0);
  const std::uint16_t other_a_port = free_port();
  tier::net::Node edge_a = make_node(0);
  edge_a.bootstrap({loopback(lone_a.local_port()), loopback(other_a_port)});

  // Backbone scenario.
  const std::uint16_t other_b_port = free_port();
  tier::net::Node lone_b = make_backbone(0);
  lone_b.bootstrap({loopback(other_b_port)});
  tier::net::Node edge_b = make_node(0);
  edge_b.bootstrap({loopback(lone_b.local_port())});

  check(pump_until({&edge_a, &lone_a, &edge_b, &lone_b},
                   [&] {
                     return connected_to(edge_a, lone_a.peer_id()) &&
                            connected_to(lone_b, edge_b.peer_id());
                   }),
        "both: attach to the backbone node that is up");
  pump_until({&edge_a, &lone_a, &edge_b, &lone_b}, [] { return false; },
             kDialLifetime);

  // The missing seeds come back. Neither has seeds of its own, and the lone
  // nodes do not know them, so only the retry of the node that lists them as a
  // seed can find them. By now the seed backoff may have reached its longest
  // step (30 s +25% = 37.5 s), so wait longer than that for the next retry.
  tier::net::Node other_a = make_backbone(other_a_port);
  tier::net::Node other_b = make_backbone(other_b_port);
  bool edge_ok = false;
  bool backbone_ok = false;
  pump_until(
      {&edge_a, &lone_a, &other_a, &edge_b, &lone_b, &other_b},
      [&] {
        edge_ok = connected_to(edge_a, other_a.peer_id()) &&
                  edge_a.membership().find(other_a.peer_id()).has_value();
        backbone_ok = connected_to(lone_b, other_b.peer_id()) &&
                      lone_b.membership().find(other_b.peer_id()).has_value();
        return edge_ok && backbone_ok;
      },
      kSeedRetryWait);
  check(edge_ok,
        "edge: dials its other seed while it has fewer backbone connections "
        "than its fanout");
  check(backbone_ok,
        "backbone: keeps dialing its seed despite client connections");
}

// Already connected to every seed: nothing more to dial, even with fewer
// backbone connections than wanted (a small network), and no duplicate
// connection to the seed.
void test_no_redial_of_connected_seed() {
  tier::net::Node seed = make_backbone(0);
  tier::net::Node edge = make_node(0);
  edge.bootstrap({loopback(seed.local_port())});
  check(pump_until({&edge, &seed},
                   [&] { return connected_to(edge, seed.peer_id()); }),
        "steady: edge attaches to its only seed");
  pump_until({&edge, &seed}, [] { return false; }, std::chrono::seconds(4));
  check(seed.connected_peers().size() == 1 && edge.connected_peers().size() == 1,
        "steady: still exactly one connection to the seed");
}

}  // namespace

int main() {
  test_partial_reattach();
  test_no_redial_of_connected_seed();

  // A4 regression: bootstrap must keep retrying, so a node that started before
  // its seed (or whose seed was down at startup) reconnects on its own, with no
  // second bootstrap() call and no restart.

  // Grab a free loopback port by briefly binding it, then release it so the seed
  // is DOWN when the joiner first dials - the whole point of the test.
  std::uint16_t seed_port = 0;
  {
    tier::net::Node probe = make_node(0);
    seed_port = probe.local_port();
  }

  tier::net::Node joiner = make_node(0);
  const std::string seed_addr = "127.0.0.1:" + std::to_string(seed_port);
  joiner.bootstrap({seed_addr});

  // Pump the joiner alone for a bit: the seed is down, so it stays isolated.
  for (int i = 0; i < 50; ++i) {
    joiner.poll(10);
  }
  check(joiner.connected_peers().empty(),
        "joiner is isolated while the seed is down");

  // The seed appears late, on the address the joiner was told to dial.
  tier::net::Node seed = make_node(seed_port);

  // Without any further bootstrap() call, the joiner's retry must find it.
  const auto start = std::chrono::steady_clock::now();
  bool connected = false;
  while (std::chrono::steady_clock::now() - start < std::chrono::seconds(20)) {
    joiner.poll(10);
    seed.poll(10);
    if (joiner.membership().size() == 2 && seed.membership().size() == 2 &&
        !joiner.connected_peers().empty()) {
      connected = true;
      break;
    }
  }
  check(connected, "joiner reconnects to a late-arriving seed with no re-bootstrap");
  check(joiner.membership().find(seed.peer_id()).has_value(),
        "joiner learned the seed after retry");

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
