// Witness role over live Nodes: a witness probes a validator with real QUIC
// probe connections (Endpoint::probe), sees it reachable with its proven
// identity, keeps the probes out of the peer set, and reports the validator
// unreachable once it is gone. Also serves a request through HttpListener over
// a real TCP socket.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "tier/core/membership.hpp"
#include "tier/core/version.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/net/http_listener.hpp"
#include "tier/net/node.hpp"
#include "tier/net/witness_prober.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::core::Role;
using tier::core::role_bit;
using tier::core::RoleSet;

constexpr RoleSet kValidator = static_cast<RoleSet>(
    role_bit(Role::client) | role_bit(Role::validator) |
    role_bit(Role::transmitter) | role_bit(Role::communicator));

const tier::net::WitnessProber::PeerStatus* find_peer(
    const std::vector<tier::net::WitnessProber::PeerStatus>& all,
    const tier::core::PeerId& id) {
  for (const auto& p : all) {
    if (p.id == id) {
      return &p;
    }
  }
  return nullptr;
}

void test_probe_live_validator() {
  auto validator = std::make_unique<tier::net::Node>(
      tier::crypto::NodeIdentity::generate(), kValidator, "127.0.0.1", 0);
  tier::net::Node witness(tier::crypto::NodeIdentity::generate(),
                          tier::core::kAllRoles, "127.0.0.1", 0);
  tier::net::WitnessProber::Options o;
  o.interval = std::chrono::milliseconds(300);
  o.timeout = std::chrono::milliseconds(1500);
  o.sync_interval = std::chrono::milliseconds(50);
  witness.enable_witness(o);
  check(witness.witness() != nullptr, "witness enabled");

  const tier::core::PeerId vid = validator->peer_id();
  const std::string vaddr =
      "127.0.0.1:" + std::to_string(validator->local_port());
  witness.connect("127.0.0.1", validator->local_port());

  // Pump until the witness has completed a few successful rounds.
  bool seen = false;
  for (int i = 0; i < 3000 && !seen; ++i) {
    validator->poll(2);
    witness.poll(2);
    const auto st = witness.witness()->status();
    const auto* p = find_peer(st, vid);
    seen = p != nullptr && p->ok >= 3;
  }
  check(seen, "witness: validator probed reachable three times");
  {
    const auto st = witness.witness()->status();
    const auto* p = find_peer(st, vid);
    check(p != nullptr && p->reachable && p->in_membership,
          "witness: validator reachable and in membership");
    const bool addr_ok = p != nullptr && p->addresses.size() == 1 &&
                         p->addresses[0].address == vaddr &&
                         p->addresses[0].reachable &&
                         p->addresses[0].handshake.count() > 0 &&
                         p->addresses[0].error.empty();
    check(addr_ok, "witness: advertised address probed with a handshake time");
    check(p != nullptr && p->version == std::string(tier::core::version()),
          "witness: version taken from the membership record");
  }

  // Probe connections never surface as peers: the witness still holds exactly
  // its one regular link, and the validator drops each probe on its
  // CONNECTION_CLOSE instead of keeping it until the idle timeout.
  check(witness.connected_peers().size() == 1,
        "witness: probes are not peers on the witness side");
  bool drained = false;
  for (int i = 0; i < 500 && !drained; ++i) {
    validator->poll(2);
    witness.poll(2);
    drained = validator->connected_peers().size() == 1;
  }
  check(drained, "validator: probe connections closed promptly");

  // The validator goes away: the witness keeps it (by its last address) and
  // reports it unreachable after a timed-out probe.
  validator.reset();
  bool down = false;
  for (int i = 0; i < 3000 && !down; ++i) {
    witness.poll(2);
    const auto st = witness.witness()->status();
    const auto* p = find_peer(st, vid);
    down = p != nullptr && p->probed && !p->reachable &&
           !p->addresses.empty() && !p->addresses[0].error.empty();
  }
  check(down, "witness: departed validator reported unreachable");
}

// One HTTP exchange against `server`, pumped from this thread.
std::string http_exchange(tier::net::HttpListener& server,
                          const tier::net::HttpListener::Handler& handler,
                          const std::string& request) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(server.local_port());
  ::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) {
    ::close(fd);
    return {};
  }
  static_cast<void>(::send(fd, request.data(), request.size(), MSG_NOSIGNAL));
  timeval tv{0, 10000};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  std::string out;
  char buf[4096];
  for (int i = 0; i < 500; ++i) {
    server.serve(handler);
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0) {
      out.append(buf, static_cast<std::size_t>(n));
    } else if (n == 0) {
      break;  // server closed: response complete
    }
  }
  ::close(fd);
  return out;
}

void test_http_listener() {
  tier::net::HttpListener server("127.0.0.1", 0);
  check(server.local_port() != 0, "http: bound an ephemeral port");
  const tier::net::HttpListener::Handler handler =
      [](std::string_view path, std::string_view /*query*/)
      -> tier::net::HttpListener::Response {
    if (path == "/status") {
      return {200, "application/json", "{\"ok\":true}\n"};
    }
    return {404, "application/json", "{}\n"};
  };

  std::string r = http_exchange(server, handler,
                                "GET /status HTTP/1.1\r\nHost: x\r\n\r\n");
  check(r.rfind("HTTP/1.1 200 OK\r\n", 0) == 0, "http: GET /status -> 200");
  check(r.find("Access-Control-Allow-Origin: *") != std::string::npos,
        "http: CORS header on the wire");
  check(r.size() >= 12 && r.substr(r.size() - 12) == "{\"ok\":true}\n",
        "http: body on the wire");

  r = http_exchange(server, handler, "GET /nope HTTP/1.1\r\n\r\n");
  check(r.rfind("HTTP/1.1 404", 0) == 0, "http: unknown path -> 404");
  r = http_exchange(server, handler, "POST /status HTTP/1.1\r\n\r\n");
  check(r.rfind("HTTP/1.1 405", 0) == 0, "http: POST -> 405");
  r = http_exchange(server, handler, "OPTIONS /status HTTP/1.1\r\n\r\n");
  check(r.rfind("HTTP/1.1 204", 0) == 0, "http: preflight -> 204");
  r = http_exchange(server, handler, "HEAD /status HTTP/1.1\r\n\r\n");
  check(r.rfind("HTTP/1.1 200", 0) == 0 &&
            r.find("Content-Length: 12") != std::string::npos &&
            r.substr(r.size() - 4) == "\r\n\r\n",
        "http: HEAD -> headers only");
  r = http_exchange(server, handler,
                    "GET /" + std::string(10000, 'a') + " HTTP/1.1\r\n\r\n");
  check(r.rfind("HTTP/1.1 413", 0) == 0, "http: oversized request -> 413");
  check(server.open_connections() == 0, "http: connections closed");
}

}  // namespace

int main() {
  test_probe_live_validator();
  test_http_listener();
  if (g_failures == 0) {
    std::printf("witness_net: all checks passed\n");
  }
  return g_failures == 0 ? 0 : 1;
}
