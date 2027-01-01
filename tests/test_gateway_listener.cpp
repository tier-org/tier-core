// libs/net GatewayListener: a persistent client connection round-trips framed
// messages (including two frames in one write and a frame split across writes),
// the daemon can push a frame back, and on_close fires when the peer goes away.
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "tier/net/gateway_listener.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using Byte = std::uint8_t;
using tier::net::GatewayListener;

int dial(const std::string& path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

std::vector<Byte> framed(const std::vector<Byte>& payload) {
  const auto n = static_cast<std::uint32_t>(payload.size());
  std::vector<Byte> out = {static_cast<Byte>((n >> 24) & 0xFF),
                           static_cast<Byte>((n >> 16) & 0xFF),
                           static_cast<Byte>((n >> 8) & 0xFF),
                           static_cast<Byte>(n & 0xFF)};
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

void write_all(int fd, const std::vector<Byte>& b) {
  std::size_t off = 0;
  while (off < b.size()) {
    const ssize_t n = ::send(fd, b.data() + off, b.size() - off, 0);
    if (n <= 0) {
      return;
    }
    off += static_cast<std::size_t>(n);
  }
}

void run() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_gw_test.sock").string();
  std::filesystem::remove(path);
  GatewayListener gw(path);

  std::vector<std::vector<Byte>> got;
  std::vector<GatewayListener::ConnId> closed;
  GatewayListener::ConnId last_id = 0;
  const auto on_msg = [&](GatewayListener::ConnId id, std::span<const Byte> p) {
    last_id = id;
    got.emplace_back(p.begin(), p.end());
  };
  const auto on_close = [&](GatewayListener::ConnId id) {
    closed.push_back(id);
  };

  const int cli = dial(path);
  check(cli >= 0, "client connected");

  // Two frames in a single write -> two dispatched messages, in order.
  {
    auto buf = framed({1, 2, 3});
    const auto f2 = framed({9, 9});
    buf.insert(buf.end(), f2.begin(), f2.end());
    write_all(cli, buf);
    for (int i = 0; i < 10 && got.size() < 2; ++i) {
      gw.poll(on_msg, on_close);
    }
    check(got.size() == 2, "two frames dispatched");
    if (got.size() == 2) {
      check(got[0] == std::vector<Byte>({1, 2, 3}), "first frame bytes");
      check(got[1] == std::vector<Byte>({9, 9}), "second frame bytes");
    }
  }

  // A frame split across two writes -> reassembled into one message.
  {
    got.clear();
    const auto f = framed({7, 7, 7, 7, 7});
    write_all(cli, std::vector<Byte>(f.begin(), f.begin() + 3));  // partial
    for (int i = 0; i < 3; ++i) {
      gw.poll(on_msg, on_close);
    }
    check(got.empty(), "partial frame not yet dispatched");
    write_all(cli, std::vector<Byte>(f.begin() + 3, f.end()));  // rest
    for (int i = 0; i < 10 && got.empty(); ++i) {
      gw.poll(on_msg, on_close);
    }
    check(got.size() == 1 && got[0] == std::vector<Byte>({7, 7, 7, 7, 7}),
          "split frame reassembled");
  }

  // Daemon pushes a frame to the client.
  {
    const std::vector<Byte> push = {0xDE, 0xAD, 0xBE, 0xEF};
    gw.send(last_id, push);
    gw.poll(on_msg, on_close);
    std::array<Byte, 64> rb{};
    const ssize_t n = ::recv(cli, rb.data(), rb.size(), 0);
    check(n == 8, "received 4-byte length + 4-byte payload");
    if (n == 8) {
      check(rb[3] == 4, "length prefix == 4");
      check(rb[4] == 0xDE && rb[7] == 0xEF, "pushed payload bytes");
    }
  }

  // Peer disconnects -> on_close fires.
  {
    ::close(cli);
    for (int i = 0; i < 10 && closed.empty(); ++i) {
      gw.poll(on_msg, on_close);
    }
    check(closed.size() == 1 && closed[0] == last_id, "on_close fired for peer");
    check(gw.connection_count() == 0, "no connections remain");
  }

  std::filesystem::remove(path);
}

// The socket is open to every local user: connections per uid are capped, and
// a connection that does not read is closed once kMaxQueued bytes wait for it,
// while one that reads gets any amount.
void run_limits() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_gw_lim.sock").string();
  std::filesystem::remove(path);
  GatewayListener gw(path);
  std::vector<GatewayListener::ConnId> ids;
  std::vector<GatewayListener::ConnId> closed;
  const auto on_msg = [&](GatewayListener::ConnId id, std::span<const Byte>) {
    ids.push_back(id);
  };
  const auto on_close = [&](GatewayListener::ConnId id) { closed.push_back(id); };

  // This process is one uid: kMaxConnectionsPerUid connections are kept.
  std::vector<int> fds;
  for (std::size_t i = 0; i < GatewayListener::kMaxConnectionsPerUid; ++i) {
    fds.push_back(dial(path));
    for (int k = 0; k < 3; ++k) {
      gw.poll(on_msg, on_close);
    }
    write_all(fds.back(), framed({static_cast<Byte>(i)}));  // learn its id
    for (int k = 0; k < 10 && ids.size() <= i; ++k) {
      gw.poll(on_msg, on_close);
    }
  }
  check(gw.connection_count() == GatewayListener::kMaxConnectionsPerUid &&
            ids.size() == fds.size(),
        "limits: connections up to the per-uid cap are kept");
  const int extra = dial(path);
  for (int k = 0; k < 10; ++k) {
    gw.poll(on_msg, on_close);
  }
  timeval tv{};
  tv.tv_sec = 1;
  ::setsockopt(extra, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  std::array<Byte, 8> rb{};
  check(extra >= 0 && ::recv(extra, rb.data(), rb.size(), 0) == 0 &&
            gw.connection_count() == GatewayListener::kMaxConnectionsPerUid &&
            closed.empty(),
        "limits: one more from the same uid is closed at once");
  ::close(extra);

  // A client that does not read: closed when kMaxQueued would be passed.
  const std::vector<Byte> mib(std::size_t{1} << 20, 0x5A);
  const GatewayListener::ConnId deaf = ids[0];
  std::size_t frames = 0;
  while (gw.queued(deaf) < GatewayListener::kMaxQueued) {
    gw.send(deaf, mib);
    ++frames;
  }
  check(frames == GatewayListener::kMaxQueued / (mib.size() + 4) + 1,
        "limits: frames are queued up to kMaxQueued");
  for (int k = 0; k < 3; ++k) {
    gw.poll(on_msg, on_close);
  }
  check(closed.size() == 1 && closed[0] == deaf &&
            gw.connection_count() == GatewayListener::kMaxConnectionsPerUid - 1,
        "limits: a client that does not read is closed past kMaxQueued");
  ::close(fds[0]);

  // A client that reads gets far more than kMaxQueued, kept topped up.
  const GatewayListener::ConnId reader = ids[1];
  // Three times kMaxQueued, in whole frames.
  const std::size_t want =
      (3 * GatewayListener::kMaxQueued / (mib.size() + 4) + 1) * (mib.size() + 4);
  std::size_t queued_total = 0;
  std::size_t read_total = 0;
  std::vector<Byte> buf(std::size_t{1} << 16);
  for (int round = 0; round < 100000 && read_total < want; ++round) {
    while (queued_total < want && gw.queued(reader) < GatewayListener::kMaxQueued / 2) {
      gw.send(reader, mib);
      queued_total += mib.size() + 4;
    }
    gw.poll(on_msg, on_close);
    for (;;) {
      const ssize_t n = ::recv(fds[1], buf.data(), buf.size(), MSG_DONTWAIT);
      if (n <= 0) {
        break;
      }
      read_total += static_cast<std::size_t>(n);
    }
  }
  check(read_total == want && closed.size() == 1,
        "limits: a reading client gets everything and stays connected");

  for (std::size_t i = 1; i < fds.size(); ++i) {
    ::close(fds[i]);
  }
  std::filesystem::remove(path);
}

}  // namespace

// A client that writes without pause is read a bounded amount per pass: a
// frame near kMaxFrame still arrives whole over several passes, and another
// client's frame is served in the meantime.
void run_read_budget() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_gw_read.sock").string();
  std::filesystem::remove(path);
  GatewayListener gw(path);
  std::vector<std::vector<Byte>> got;
  const auto on_msg = [&](GatewayListener::ConnId, std::span<const Byte> p) {
    got.emplace_back(p.begin(), p.end());
  };
  const auto on_close = [](GatewayListener::ConnId) {};
  const int big = dial(path);
  const int small = dial(path);
  check(big >= 0 && small >= 0, "two clients connected");
  ::fcntl(big, F_SETFL, ::fcntl(big, F_GETFL) | O_NONBLOCK);
  std::vector<Byte> payload(GatewayListener::kMaxFrame - 8, 0x5A);
  payload.front() = 1;
  payload.back() = 2;
  const auto frame = framed(payload);
  std::size_t sent = 0;
  int passes = 0;
  bool small_first = false;
  while ((sent < frame.size() || got.empty() ||
          (got.size() == 1 && got[0].size() != payload.size())) &&
         passes < 2000) {
    if (sent < frame.size()) {
      const ssize_t n = ::send(big, frame.data() + sent, frame.size() - sent, 0);
      if (n > 0) {
        sent += static_cast<std::size_t>(n);
      }
    }
    if (passes == 1) {
      write_all(small, framed({4, 2}));
    }
    gw.poll(on_msg, on_close);
    ++passes;
    if (!got.empty() && got[0] == std::vector<Byte>({4, 2})) {
      small_first = true;
    }
  }
  const bool whole = std::any_of(got.begin(), got.end(), [&](const std::vector<Byte>& g) {
    return g.size() == payload.size() && g.front() == 1 && g.back() == 2;
  });
  check(whole, "a frame near kMaxFrame arrives whole");
  check(passes > 8, "it took several passes (bounded reads)");
  check(small_first, "the other client's frame was served before it");
  ::close(big);
  ::close(small);
  std::filesystem::remove(path);
}

// A connection that does not authenticate within the auth timeout is closed
// (it would hold a slot forever); one the daemon trusted stays.
void run_auth_timeout() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_gw_auth.sock").string();
  std::filesystem::remove(path);
  GatewayListener gw(path);
  gw.set_auth_timeout(std::chrono::milliseconds(200));
  std::vector<GatewayListener::ConnId> ids;
  std::vector<GatewayListener::ConnId> closed;
  const auto on_msg = [&](GatewayListener::ConnId id, std::span<const Byte>) { ids.push_back(id); };
  const auto on_close = [&](GatewayListener::ConnId id) { closed.push_back(id); };
  const int silent = dial(path);
  const int authed = dial(path);
  for (int k = 0; k < 5; ++k) {
    gw.poll(on_msg, on_close);
  }
  write_all(authed, framed({1}));
  for (int k = 0; k < 20 && ids.empty(); ++k) {
    gw.poll(on_msg, on_close);
  }
  check(ids.size() == 1 && gw.connection_count() == 2, "auth timeout: both connections held");
  if (!ids.empty()) {
    gw.trust(ids[0]);
  }
  ::usleep(300 * 1000);
  for (int k = 0; k < 5; ++k) {
    gw.poll(on_msg, on_close);
  }
  check(closed.size() == 1 && gw.connection_count() == 1 && (ids.empty() || closed[0] != ids[0]),
        "auth timeout: the silent connection is closed, the trusted one stays");
  timeval tv{};
  tv.tv_sec = 1;
  ::setsockopt(silent, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  std::array<Byte, 8> rb{};
  check(::recv(silent, rb.data(), rb.size(), 0) == 0, "auth timeout: its peer sees the close");
  // Starting over (a new Hello) puts it back on the clock.
  if (!ids.empty()) {
    gw.untrust(ids[0]);
  }
  ::usleep(300 * 1000);
  for (int k = 0; k < 5; ++k) {
    gw.poll(on_msg, on_close);
  }
  check(closed.size() == 2 && gw.connection_count() == 0,
        "auth timeout: one that starts over and does not authenticate again is closed");
  ::close(silent);
  ::close(authed);

  // One never trusted does not buy time by starting over again and again.
  const int again = dial(path);
  ids.clear();
  write_all(again, framed({1}));
  for (int k = 0; k < 20 && ids.empty(); ++k) {
    gw.poll(on_msg, on_close);
  }
  const std::size_t closed_before = closed.size();
  for (int k = 0; k < 6; ++k) {
    ::usleep(50 * 1000);
    if (!ids.empty()) {
      gw.untrust(ids[0]);
    }
    gw.poll(on_msg, on_close);
  }
  for (int k = 0; k < 5; ++k) {
    gw.poll(on_msg, on_close);
  }
  check(closed.size() == closed_before + 1,
        "auth timeout: an untrusted one starting over keeps its deadline");
  ::close(again);
  std::filesystem::remove(path);
}

int main() {
  run();
  run_auth_timeout();
  run_limits();
  run_read_budget();
  if (g_failures == 0) {
    std::puts("gateway_listener: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
