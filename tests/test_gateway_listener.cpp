// libs/net GatewayListener: a persistent client connection round-trips framed
// messages (including two frames in one write and a frame split across writes),
// the daemon can push a frame back, and on_close fires when the peer goes away.
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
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

}  // namespace

int main() {
  run();
  if (g_failures == 0) {
    std::puts("gateway_listener: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
