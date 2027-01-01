#include <cstdint>
#include <cstdio>
#include <chrono>
#include <span>
#include <thread>
#include <memory>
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
  // Handshakes that never complete (as spoofed Initials in a host's name) do
  // not use up its share: the host still connects, and is asked for a Retry -
  // not refused - once its proven connections reach the share.
  {
    const auto sid = tier::crypto::NodeIdentity::generate();
    tier::net::Endpoint srv(sid, "127.0.0.1", 0);
    srv.set_admission_limits(1000, 1);
    int srv_handshakes = 0;
    srv.on_handshake([&](tier::net::ConnId, bool, const tier::net::PeerId&) { ++srv_handshakes; });
    std::vector<std::unique_ptr<tier::net::Endpoint>> silent;
    for (int k = 0; k < 3; ++k) {
      silent.push_back(std::make_unique<tier::net::Endpoint>(tier::crypto::NodeIdentity::generate(),
                                                             "127.0.0.1", 0));
      silent.back()->connect("127.0.0.1", srv.local_port());
      silent.back()->poll(0);  // its Initial goes out; it never answers again
    }
    for (int i = 0; i < 20; ++i) {
      srv.poll(5);
    }
    tier::net::Endpoint cli(tier::crypto::NodeIdentity::generate(), "127.0.0.1", 0);
    cli.connect("127.0.0.1", srv.local_port());
    for (int i = 0; i < 4000 && (cli.completed_handshakes() == 0 || srv_handshakes == 0); ++i) {
      cli.poll(5);
      srv.poll(5);
    }
    check(cli.completed_handshakes() == 1 && srv_handshakes == 1,
          "per source: half-open handshakes from the address do not use up its share");
    const auto retries_before = srv.retries_sent();
    tier::net::Endpoint cli2(tier::crypto::NodeIdentity::generate(), "127.0.0.1", 0);
    cli2.connect("127.0.0.1", srv.local_port());
    for (int i = 0; i < 400; ++i) {
      cli.poll(5);
      cli2.poll(5);
      srv.poll(5);
    }
    check(srv.retries_sent() > retries_before && cli2.completed_handshakes() == 0,
          "per source: past its share a source is asked to prove itself, then refused");
  }

  // A burst of handshakes from one host at once does not run past its share
  // before they complete: past it the rest are asked for a Retry, and then
  // refused or closed.
  {
    tier::net::Endpoint srv(tier::crypto::NodeIdentity::generate(), "127.0.0.1", 0);
    srv.set_admission_limits(1000, 2);
    int srv_handshakes = 0;
    srv.on_handshake([&](tier::net::ConnId, bool, const tier::net::PeerId&) { ++srv_handshakes; });
    std::vector<std::unique_ptr<tier::net::Endpoint>> burst;
    for (int k = 0; k < 6; ++k) {
      burst.push_back(std::make_unique<tier::net::Endpoint>(tier::crypto::NodeIdentity::generate(),
                                                            "127.0.0.1", 0));
      burst.back()->connect("127.0.0.1", srv.local_port());
    }
    for (int i = 0; i < 600; ++i) {
      for (auto& e : burst) {
        e->poll(0);
      }
      srv.poll(5);
    }
    std::printf("burst: %d of %zu handshakes taken with a share of 2\n", srv_handshakes,
                burst.size());
    check(srv_handshakes == 2 && srv.connections().size() == 2,
          "per source: a simultaneous burst stops at the share");
    check(srv.retries_sent() > 0,
          "per source: past the share of open ones, a burst is asked for a Retry first");
  }

  // A peer that stops reading: once its queue is full and it has acknowledged
  // nothing for the stall timeout, the connection is closed (its queued frames
  // reported undelivered), not kept as a hole that swallows every message.
  {
    tier::net::Endpoint srv(tier::crypto::NodeIdentity::generate(), "127.0.0.1", 0);
    tier::net::Endpoint cli(tier::crypto::NodeIdentity::generate(), "127.0.0.1", 0);
    cli.set_stall_timeout(std::chrono::milliseconds(300));
    tier::net::ConnId conn = 0;
    cli.on_handshake([&](tier::net::ConnId id, bool, const tier::net::PeerId&) { conn = id; });
    int srv_handshakes = 0;
    srv.on_handshake([&](tier::net::ConnId, bool, const tier::net::PeerId&) { ++srv_handshakes; });
    cli.connect("127.0.0.1", srv.local_port());
    for (int i = 0; i < 4000 && (conn == 0 || srv_handshakes == 0); ++i) {
      cli.poll(5);
      srv.poll(5);
    }
    check(conn != 0, "stall: connected");
    // From here the server never reads again.
    std::vector<std::uint8_t> frame(60000, 0);
    frame[0] = 7;  // app_sealed: kept once queued, held to the bulk budget
    std::uint64_t tag = 1;
    bool rejected = false;
    for (int i = 0; i < 200 && !rejected; ++i) {
      cli.send(conn, frame, tag++);
      cli.poll(0);
      for (const auto& o : cli.take_send_outcomes()) {
        rejected = rejected || !o.delivered;
      }
    }
    check(rejected, "stall: the queue fills and a frame is refused");
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    cli.send(conn, frame, tag++);
    bool first_reported = false;
    for (int i = 0; i < 100 && !first_reported; ++i) {
      cli.poll(5);
      for (const auto& o : cli.take_send_outcomes()) {
        first_reported = first_reported || (o.tag == 1 && !o.delivered);
      }
    }
    check(first_reported, "stall: a peer reading nothing is closed, its queued frames undelivered");
  }

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
