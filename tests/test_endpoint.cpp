#include <cstdint>
#include <cstdio>
#include <span>
#include <vector>

#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/net/endpoint.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

}  // namespace

int main() {
  const auto server_identity = tier::crypto::NodeIdentity::generate();
  const auto client_identity = tier::crypto::NodeIdentity::generate();

  tier::net::Endpoint server(server_identity, "127.0.0.1", 0);
  tier::net::Endpoint client(client_identity, "127.0.0.1", 0);

  tier::net::PeerId server_saw_peer{};
  tier::net::PeerId client_saw_peer{};
  bool server_done = false;
  bool client_done = false;
  tier::net::ConnId client_conn = 0;

  // Ping/echo over a QUIC stream: client sends "ping", server echoes it.
  const std::vector<tier::crypto::Byte> ping{0x70, 0x69, 0x6E, 0x67};  // "ping"
  std::vector<tier::crypto::Byte> echo_received;
  bool echo_done = false;

  server.on_handshake([&](tier::net::ConnId, bool, const tier::net::PeerId& peer) {
    server_saw_peer = peer;
    server_done = true;
  });
  client.on_handshake(
      [&](tier::net::ConnId conn, bool initiator, const tier::net::PeerId& peer) {
        client_saw_peer = peer;
        client_done = true;
        client_conn = conn;
        if (initiator) {
          client.send(conn, ping);
        }
      });

  // Server echoes any received frame back on the same connection.
  server.on_message([&](tier::net::ConnId conn, const tier::net::PeerId&,
                        std::span<const tier::crypto::Byte> payload) {
    server.send(conn, payload);
  });
  client.on_message([&](tier::net::ConnId, const tier::net::PeerId&,
                        std::span<const tier::crypto::Byte> payload) {
    echo_received.assign(payload.begin(), payload.end());
    echo_done = true;
  });

  client.connect("127.0.0.1", server.local_port());

  for (int i = 0; i < 4000 && !(server_done && client_done && echo_done); ++i) {
    client.poll(5);
    server.poll(5);
  }

  check(client.completed_handshakes() == 1, "client handshake completed");
  check(server.completed_handshakes() == 1, "server handshake completed");
  check(client_saw_peer == server_identity.public_key(),
        "client authenticated the server's Ed25519 identity");
  check(server_saw_peer == client_identity.public_key(),
        "server authenticated the client's Ed25519 identity");
  check(echo_done, "client received an echo frame");
  check(echo_received == ping, "echo payload matches the ping");
  check(client.last_negotiated_group() == "X25519MLKEM768",
        "key exchange negotiated the hybrid ML-KEM group");

  // A tagged frame's fate. Delivered: the peer acknowledged it.
  std::vector<tier::net::Endpoint::SendOutcome> outcomes;
  const auto outcome_of = [&](std::uint64_t tag) -> int {  // -1 none, 0 lost, 1 delivered
    for (const auto& o : outcomes) {
      if (o.tag == tag) {
        return o.delivered ? 1 : 0;
      }
    }
    return -1;
  };
  (void)client.take_send_outcomes();
  client.send(client_conn, ping, 1);
  for (int i = 0; i < 4000 && outcome_of(1) < 0; ++i) {
    client.poll(5);
    server.poll(5);
    for (const auto& o : client.take_send_outcomes()) {
      outcomes.push_back(o);
    }
  }
  check(outcome_of(1) == 1, "a tagged frame the peer acknowledged is reported delivered");

  // Undelivered: the peer closed (close_all, as tierd does when it stops)
  // before acknowledging; the frame dies with the connection.
  server.close_all();
  client.send(client_conn, ping, 2);
  for (int i = 0; i < 4000 && outcome_of(2) < 0; ++i) {
    client.poll(5);  // the server no longer polls: gone
    for (const auto& o : client.take_send_outcomes()) {
      outcomes.push_back(o);
    }
  }
  check(outcome_of(2) == 0, "a frame the peer never acknowledged is reported undelivered");
  check(client.connections().empty(), "the peer's CONNECTION_CLOSE closed the connection");

  // Undelivered at once: the connection is already gone.
  client.send(client_conn, ping, 3);
  for (const auto& o : client.take_send_outcomes()) {
    outcomes.push_back(o);
  }
  check(outcome_of(3) == 0, "a frame for a closed connection is reported undelivered");

  // N10: under load a new handshake first proves its address with a Retry
  // (here forced from the first connection) and then completes as before; a
  // source past its share is refused.
  {
    const auto sid = tier::crypto::NodeIdentity::generate();
    const auto cid = tier::crypto::NodeIdentity::generate();
    const auto cid2 = tier::crypto::NodeIdentity::generate();
    tier::net::Endpoint srv(sid, "127.0.0.1", 0);
    tier::net::Endpoint cli(cid, "127.0.0.1", 0);
    tier::net::Endpoint cli2(cid2, "127.0.0.1", 0);
    srv.set_admission_limits(0, 1);
    int srv_handshakes = 0;
    srv.on_handshake([&](tier::net::ConnId, bool, const tier::net::PeerId&) { ++srv_handshakes; });
    cli.connect("127.0.0.1", srv.local_port());
    for (int i = 0; i < 4000 && (cli.completed_handshakes() == 0 || srv_handshakes == 0); ++i) {
      cli.poll(5);
      srv.poll(5);
    }
    check(srv.retries_sent() >= 1, "retry: the server asked the client to prove its address");
    check(cli.completed_handshakes() == 1 && srv_handshakes == 1,
          "retry: the handshake completes after the Retry");
    cli2.connect("127.0.0.1", srv.local_port());
    for (int i = 0; i < 400; ++i) {
      cli.poll(5);
      cli2.poll(5);
      srv.poll(5);
    }
    check(cli2.completed_handshakes() == 0 && srv_handshakes == 1,
          "per source: a second connection from the same address past its share is refused");
  }

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
