// apps/node GatewayServer: the challenge-response handshake authenticates a
// client by key possession; a sealed message routes to an attached+subscribed
// recipient and queues in the mailbox for an offline one; the node never looks
// inside the sealed blob. A bad challenge signature is refused.
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "gateway_server.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/gateway/protocol.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using Byte = std::uint8_t;
using namespace tier::gateway;

int dial(const std::string& path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  timeval tv{};
  tv.tv_usec = 200000;  // 200ms recv timeout so a missing reply fails fast
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return fd;
}

void send_msg(int fd, const Message& m) {
  const auto body = encode(m);
  const auto n = static_cast<std::uint32_t>(body.size());
  std::vector<Byte> frame = {static_cast<Byte>((n >> 24) & 0xFF),
                             static_cast<Byte>((n >> 16) & 0xFF),
                             static_cast<Byte>((n >> 8) & 0xFF),
                             static_cast<Byte>(n & 0xFF)};
  frame.insert(frame.end(), body.begin(), body.end());
  std::size_t off = 0;
  while (off < frame.size()) {
    const ssize_t w = ::send(fd, frame.data() + off, frame.size() - off, 0);
    if (w <= 0) {
      return;
    }
    off += static_cast<std::size_t>(w);
  }
}

bool read_exact(int fd, Byte* p, std::size_t n) {
  std::size_t off = 0;
  while (off < n) {
    const ssize_t r = ::recv(fd, p + off, n - off, 0);
    if (r <= 0) {
      return false;
    }
    off += static_cast<std::size_t>(r);
  }
  return true;
}

// Pump the server, then read one framed message from the client (nullopt on
// timeout).
std::optional<Message> recv_msg(tier::node::GatewayServer& gw, int fd) {
  for (int i = 0; i < 20; ++i) {
    gw.poll();
  }
  std::array<Byte, 4> len{};
  if (!read_exact(fd, len.data(), 4)) {
    return std::nullopt;
  }
  const std::uint32_t n = (static_cast<std::uint32_t>(len[0]) << 24) |
                          (static_cast<std::uint32_t>(len[1]) << 16) |
                          (static_cast<std::uint32_t>(len[2]) << 8) |
                          static_cast<std::uint32_t>(len[3]);
  std::vector<Byte> body(n);
  if (n != 0 && !read_exact(fd, body.data(), n)) {
    return std::nullopt;
  }
  return decode(body);
}

// Full handshake: returns true if the identity authenticated.
bool handshake(tier::node::GatewayServer& gw, int fd,
               const tier::crypto::NodeIdentity& id, bool corrupt_sig) {
  Pubkey pk{};
  std::copy(id.public_key().begin(), id.public_key().end(), pk.begin());
  send_msg(fd, Hello{pk});
  const auto ch = recv_msg(gw, fd);
  if (!ch || !std::holds_alternative<Challenge>(*ch)) {
    return false;
  }
  const auto& nonce = std::get<Challenge>(*ch).nonce;
  const auto raw = id.signer().sign(
      tier::crypto::ByteSpan(nonce.data(), nonce.size()));
  Signature sig{};
  std::copy(raw.begin(), raw.end(), sig.begin());
  if (corrupt_sig) {
    sig[0] ^= 0xFF;
  }
  send_msg(fd, Auth{sig});
  const auto res = recv_msg(gw, fd);
  return res && std::holds_alternative<AuthOk>(*res);
}

void run() {
  const auto dir = std::filesystem::temp_directory_path();
  const std::string sock = (dir / "tier_gws_test.sock").string();
  const std::string mbox = (dir / "tier_gws_test_mb.db").string();
  std::filesystem::remove(sock);
  std::filesystem::remove(mbox);
  std::filesystem::remove(mbox + "-wal");
  std::filesystem::remove(mbox + "-shm");

  tier::node::GatewayServer gw(sock, mbox);

  const auto alice = tier::crypto::NodeIdentity::generate();
  const auto bob = tier::crypto::NodeIdentity::generate();
  const auto carol = tier::crypto::NodeIdentity::generate();

  Pubkey alice_pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(),
            alice_pk.begin());
  Pubkey carol_pk{};
  std::copy(carol.public_key().begin(), carol.public_key().end(),
            carol_pk.begin());

  // Bad signature is refused.
  {
    const int bad = dial(sock);
    check(bad >= 0, "bad client connected");
    check(!handshake(gw, bad, alice, /*corrupt_sig=*/true),
          "corrupt challenge signature refused");
    ::close(bad);
    for (int i = 0; i < 5; ++i) gw.poll();
  }

  // Alice attaches, authenticates and subscribes.
  const int a = dial(sock);
  check(a >= 0, "alice connected");
  check(handshake(gw, a, alice, false), "alice authenticated");
  send_msg(a, Subscribe{});
  for (int i = 0; i < 5; ++i) gw.poll();

  // Bob attaches, authenticates, and sends Alice a sealed blob.
  const int b = dial(sock);
  check(b >= 0, "bob connected");
  check(handshake(gw, b, bob, false), "bob authenticated");

  const std::vector<Byte> sealed = {0xAA, 0xBB, 0xCC, 0xDD};
  {
    SendSealed ss;
    ss.recipient = alice_pk;
    ss.sealed = sealed;
    send_msg(b, ss);
  }

  // Alice (online + subscribed) receives it verbatim.
  {
    const auto got = recv_msg(gw, a);
    check(got && std::holds_alternative<Deliver>(*got),
          "alice received a Deliver");
    if (got && std::holds_alternative<Deliver>(*got)) {
      const auto& d = std::get<Deliver>(*got);
      check(d.sealed == sealed, "sealed blob delivered byte-for-byte");
      send_msg(a, Ack{d.id});  // ack dequeues it
      for (int i = 0; i < 5; ++i) gw.poll();
    }
  }

  // Offline recipient: Bob sends to Carol (not attached) -> queued.
  {
    SendSealed ss;
    ss.recipient = carol_pk;
    ss.sealed = {0x01, 0x02};
    send_msg(b, ss);
    for (int i = 0; i < 5; ++i) gw.poll();
  }
  // Carol attaches later and gets the queued message on subscribe.
  {
    const int c = dial(sock);
    check(c >= 0, "carol connected");
    check(handshake(gw, c, carol, false), "carol authenticated");
    send_msg(c, Subscribe{});
    const auto got = recv_msg(gw, c);
    check(got && std::holds_alternative<Deliver>(*got),
          "carol received the queued message after subscribe");
    if (got && std::holds_alternative<Deliver>(*got)) {
      check(std::get<Deliver>(*got).sealed == std::vector<Byte>({0x01, 0x02}),
            "queued sealed blob intact");
    }
    ::close(c);
  }

  // Submit with no injected proxy -> an error result, not a crash.
  {
    SubmitTransfer st;
    st.transfer = {1, 2, 3};
    send_msg(b, st);
    const auto got = recv_msg(gw, b);
    check(got && std::holds_alternative<SubmitResult>(*got),
          "submit answered with a result");
    if (got && std::holds_alternative<SubmitResult>(*got)) {
      check(!std::get<SubmitResult>(*got).ok, "submit without proxy is not ok");
    }
  }

  ::close(a);
  ::close(b);
  for (int i = 0; i < 5; ++i) gw.poll();

  std::filesystem::remove(sock);
  std::filesystem::remove(mbox);
  std::filesystem::remove(mbox + "-wal");
  std::filesystem::remove(mbox + "-shm");
}

}  // namespace

int main() {
  run();
  if (g_failures == 0) {
    std::puts("gateway_server: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
