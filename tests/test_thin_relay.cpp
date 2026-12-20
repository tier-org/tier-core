// Thin-client cross-node relay (libs/net). A device attached to one node out of
// band (gateway) is reachable across the network: a sender node forwards its
// opaque sealed blob toward the recipient's communicator, which hands it to the
// egress callback verbatim WITHOUT opening it. Also covers same-node loopback.
//
// Topology: node B is a communicator that "hosts" client device D (via
// add_local_client); node A connects to B and forwards a blob addressed to D. B
// must be the responsible communicator for D (it is the only one), so the frame
// lands on B and fires its egress callback. Neither node ever decrypts.
#include <array>
#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/net/node.hpp"

namespace {

using tier::crypto::Byte;
using Clock = std::chrono::steady_clock;

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

tier::net::Node make_node(tier::core::Role role) {
  return tier::net::Node(tier::crypto::NodeIdentity::generate(),
                         tier::core::role_bit(role), "127.0.0.1", 0);
}

tier::core::PeerId routing_id(const tier::crypto::Ed25519PublicKey& pub) {
  const auto d = tier::crypto::sha256(tier::crypto::ByteSpan(pub.data(), pub.size()));
  tier::core::PeerId id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    id[i] = d[i];
  }
  return id;
}

void pump(const std::vector<tier::net::Node*>& nodes, int n) {
  for (int i = 0; i < n; ++i) {
    for (auto* node : nodes) {
      node->poll(2);
    }
  }
}

void run() {
  tier::net::Node comm = make_node(tier::core::Role::communicator);
  tier::net::Node sender = make_node(tier::core::Role::client);

  // Neither node should ever open a relayed blob: fail loudly if it does.
  comm.on_message_received(
      [](const tier::net::Node::ReceivedMessage&) { check(false, "comm opened a blob"); });
  sender.on_message_received(
      [](const tier::net::Node::ReceivedMessage&) { check(false, "sender opened a blob"); });

  sender.connect("127.0.0.1", comm.local_port());
  pump({&comm, &sender}, 400);

  // A client device whose identity lives off-node; the communicator relays for
  // its routing id.
  const auto client_id = tier::crypto::NodeIdentity::generate();
  const auto device = routing_id(client_id.public_key());

  // Capture what the egress callback receives.
  std::vector<Byte> got_sealed;
  tier::core::PeerId got_device{};
  int egress_calls = 0;
  comm.on_relay_for_local_client(
      [&](const tier::core::PeerId& d, const tier::core::PeerId&,
          std::span<const Byte> sealed) {
        ++egress_calls;
        got_device = d;
        got_sealed.assign(sealed.begin(), sealed.end());
      });

  comm.add_local_client(device);
  check(comm.has_local_client(device), "communicator registered the device");

  const std::vector<Byte> blob = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03};

  // Cross-node: sender -> communicator -> egress callback, opaque throughout.
  const auto res = sender.forward_client_sealed(
      device, device /*src hint, unused by the mechanism*/,
      std::span<const Byte>(blob.data(), blob.size()));
  check(res == tier::net::Node::SendResult::sent, "forward reported sent");
  pump({&comm, &sender}, 200);
  check(egress_calls == 1, "egress callback fired exactly once");
  check(got_device == device, "egress delivered to the right device");
  check(got_sealed == blob, "sealed blob relayed byte-for-byte");

  // Same-node loopback: a device hosted on `comm` sending to another device also
  // hosted on `comm` never leaves the node.
  got_sealed.clear();
  egress_calls = 0;
  const std::vector<Byte> blob2 = {0x11, 0x22, 0x33};
  const auto res2 = comm.forward_client_sealed(
      device, device, std::span<const Byte>(blob2.data(), blob2.size()));
  check(res2 == tier::net::Node::SendResult::sent, "loopback reported sent");
  check(egress_calls == 1, "loopback delivered via egress without a hop");
  check(got_sealed == blob2, "loopback blob intact");

  // After removal, a forward to the device no longer resolves locally here.
  comm.remove_local_client(device);
  check(!comm.has_local_client(device), "device removed");
}

}  // namespace

int main() {
  run();
  if (g_failures == 0) {
    std::puts("thin_relay: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
