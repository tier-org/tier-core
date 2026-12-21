// Thin-client cross-node delivery (libs/net). A client attached to one node out
// of band (the gateway) holds its own key; it delegates to that node with a
// device credential, and the node enrolls it in the network user directory with
// itself as the client's home. A sender on ANY node then resolves the home node
// through the directory and carries the client's opaque sealed blob there
// node-to-node; the home node hands it to the egress callback verbatim, never
// opening it. The record a client published at home (its enc_keys announce) is
// fetched the same way. Also covers same-node loopback and the credential check.
//
// Topology: `comm` is the only communicator (it holds the directory). `home` is
// a plain client node hosting client C; `sender` is another plain client node.
// home and sender both attach to comm and never to each other, so a delivery
// proves the directory path, not a lucky direct link.
#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/msg/sealed.hpp"
#include "tier/msg/user.hpp"
#include "tier/net/node.hpp"

namespace {

using tier::crypto::Byte;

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

std::uint64_t unix_now() {
  return static_cast<std::uint64_t>(std::time(nullptr));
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
  tier::net::Node home = make_node(tier::core::Role::client);
  tier::net::Node sender = make_node(tier::core::Role::client);
  std::vector<tier::net::Node*> all{&comm, &home, &sender};

  // No node ever opens a client's blob as a message of its own.
  for (auto* n : all) {
    n->on_message_received([](const tier::net::Node::ReceivedMessage&) {
      check(false, "a node opened a client blob");
    });
  }

  // Client C lives off-node; `home` is its gateway node.
  const auto client = tier::crypto::NodeIdentity::generate();
  const auto device = routing_id(client.public_key());
  check(tier::msg::user_id_of(client.public_key()) == device,
        "a client's directory id is its routing id");

  std::vector<Byte> got_sealed;
  tier::core::PeerId got_device{};
  int egress_calls = 0;
  home.on_relay_for_local_client(
      [&](const tier::core::PeerId& d, const tier::core::PeerId&,
          std::span<const Byte> sealed) {
        ++egress_calls;
        got_device = d;
        got_sealed.assign(sealed.begin(), sealed.end());
      });
  home.add_local_client(device);

  // A credential for some other node does not delegate to `home`.
  {
    const auto wrong = tier::msg::make_device_credential(
        client, home.network(), sender.peer_id(), unix_now() + 3600);
    check(!home.add_client_delegation(client.public_key(), wrong),
          "credential for another node refused");
    check(!home.has_client_delegation(device), "nothing stored on refusal");
  }
  const auto cred = tier::msg::make_device_credential(
      client, home.network(), home.peer_id(), unix_now() + 3600);
  check(home.add_client_delegation(client.public_key(), cred),
        "client delegated to its home node");
  check(home.has_client_delegation(device), "delegation stored");

  // The record C published at home, served to nodes that ask for it.
  const auto record = tier::msg::make_enc_keys_announce(client, home.network());
  home.on_client_record_request(
      [&](const tier::crypto::Ed25519PublicKey& pk)
          -> std::optional<std::vector<Byte>> {
        if (pk == client.public_key()) {
          return record;
        }
        return std::nullopt;
      });

  home.connect("127.0.0.1", comm.local_port());
  sender.connect("127.0.0.1", comm.local_port());
  for (int i = 0; i < 8000 && !(home.has_encryption_keys(comm.peer_id()) &&
                                sender.has_encryption_keys(comm.peer_id()));
       ++i) {
    pump(all, 1);
  }
  check(home.has_encryption_keys(comm.peer_id()) &&
            sender.has_encryption_keys(comm.peer_id()),
        "both client nodes reached the communicator");
  pump(all, 500);  // presence + directory enrollment settle

  // Cross-node delivery through the directory: sender -> (lookup at comm) ->
  // home -> egress, opaque throughout.
  const std::vector<Byte> blob = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03};
  const auto res = sender.forward_client_sealed(
      device, sender.peer_id() /*src hint*/,
      std::span<const Byte>(blob.data(), blob.size()));
  check(res == tier::net::Node::SendResult::queued,
        "off-node forward queued for directory resolution");
  for (int i = 0; i < 20000 && egress_calls == 0; ++i) {
    pump(all, 1);
  }
  check(egress_calls == 1, "home egress fired exactly once");
  check(got_device == device, "delivered to the right client");
  check(got_sealed == blob, "sealed blob carried byte-for-byte");

  // Record lookup through the directory, verified under the client's key.
  std::optional<std::vector<Byte>> fetched;
  bool answered = false;
  sender.lookup_client_record(client.public_key(),
                              [&](std::optional<std::vector<Byte>> r) {
                                answered = true;
                                fetched = std::move(r);
                              });
  for (int i = 0; i < 20000 && !answered; ++i) {
    pump(all, 1);
  }
  check(answered && fetched && *fetched == record,
        "record fetched from the client's home node");

  // A second lookup is answered from the cache, synchronously.
  bool cached = false;
  sender.lookup_client_record(client.public_key(),
                              [&](std::optional<std::vector<Byte>> r) {
                                cached = r.has_value() && *r == record;
                              });
  check(cached, "repeat lookup answered from cache");

  // An unknown client: the lookup gives up with nullopt.
  {
    const auto stranger = tier::crypto::NodeIdentity::generate();
    bool done = false;
    bool found = true;
    sender.lookup_client_record(stranger.public_key(),
                                [&](std::optional<std::vector<Byte>> r) {
                                  done = true;
                                  found = r.has_value();
                                });
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(12);
    while (!done && std::chrono::steady_clock::now() < deadline) {
      pump(all, 1);
    }
    check(done && !found, "unknown client lookup times out empty");
  }

  // Same-node loopback: a client of `home` sending to another client of `home`
  // never leaves the node.
  got_sealed.clear();
  egress_calls = 0;
  const std::vector<Byte> blob2 = {0x11, 0x22, 0x33};
  const auto res2 = home.forward_client_sealed(
      device, device, std::span<const Byte>(blob2.data(), blob2.size()));
  check(res2 == tier::net::Node::SendResult::sent, "loopback reported sent");
  check(egress_calls == 1, "loopback delivered via egress without a hop");
  check(got_sealed == blob2, "loopback blob intact");

  home.remove_local_client(device);
  check(!home.has_local_client(device), "device removed");
}

}  // namespace

int main() {
  run();
  if (g_failures == 0) {
    std::puts("thin_relay: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
