#include <arpa/inet.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "config.hpp"
#include "store.hpp"
#include "web_server.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* message) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    ++g_failures;
  }
}

std::uint16_t available_port() {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    ::close(fd);
    return 0;
  }
  socklen_t length = sizeof(address);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
    ::close(fd);
    return 0;
  }
  const auto port = static_cast<std::uint16_t>(ntohs(address.sin_port));
  ::close(fd);
  return port;
}

std::uint16_t available_ipv6_port() {
  const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  constexpr int dual_stack = 0;
  if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &dual_stack, sizeof(dual_stack)) != 0) {
    ::close(fd);
    return 0;
  }
  sockaddr_in6 address{};
  address.sin6_family = AF_INET6;
  address.sin6_addr = in6addr_any;
  address.sin6_port = 0;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    ::close(fd);
    return 0;
  }
  socklen_t length = sizeof(address);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
    ::close(fd);
    return 0;
  }
  const auto port = static_cast<std::uint16_t>(ntohs(address.sin6_port));
  ::close(fd);
  return port;
}

std::string get_dashboard(std::uint16_t port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return {};
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  bool connected = false;
  for (int attempt = 0; attempt < 20; ++attempt) {
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0) {
      connected = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  if (!connected) {
    ::close(fd);
    return {};
  }
  constexpr std::string_view request =
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
  if (::send(fd, request.data(), request.size(), MSG_NOSIGNAL) !=
      static_cast<ssize_t>(request.size())) {
    ::close(fd);
    return {};
  }
  std::string response;
  char buffer[2048];
  while (true) {
    const ssize_t count = ::recv(fd, buffer, sizeof(buffer), 0);
    if (count <= 0) break;
    response.append(buffer, static_cast<std::size_t>(count));
  }
  ::close(fd);
  return response;
}

std::string get_ipv6_dashboard(std::uint16_t port) {
  const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return {};
  sockaddr_in6 address{};
  address.sin6_family = AF_INET6;
  address.sin6_addr = in6addr_loopback;
  address.sin6_port = htons(port);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    ::close(fd);
    return {};
  }
  const std::string request = "GET / HTTP/1.1\r\nHost: [::1]:" +
                              std::to_string(port) + "\r\nConnection: close\r\n\r\n";
  if (::send(fd, request.data(), request.size(), MSG_NOSIGNAL) !=
      static_cast<ssize_t>(request.size())) {
    ::close(fd);
    return {};
  }
  std::string response;
  char buffer[2048];
  while (true) {
    const ssize_t count = ::recv(fd, buffer, sizeof(buffer), 0);
    if (count <= 0) break;
    response.append(buffer, static_cast<std::size_t>(count));
  }
  ::close(fd);
  return response;
}

// W11: with no descriptor left, accept() fails (EMFILE) for a waiting
// client; once descriptors free up the server must still answer it, not have
// stopped serving for good.
void test_accept_survives_emfile(const tier::agent::Config& cfg, tier::agent::Store& store) {
  rlimit old{};
  if (::getrlimit(RLIMIT_NOFILE, &old) != 0) {
    std::puts("SKIP: no RLIMIT_NOFILE");
    return;
  }
  rlimit low = old;
  low.rlim_cur = std::min<rlim_t>(old.rlim_cur, 256);
  if (::setrlimit(RLIMIT_NOFILE, &low) != 0) {
    std::puts("SKIP: cannot lower RLIMIT_NOFILE");
    return;
  }
  tier::agent::WebServer server(cfg, store);
  std::string error;
  const bool started = server.start(error);
  check(started, "emfile: web server starts");
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  std::vector<int> filler;
  for (int d = ::dup(0); d >= 0; d = ::dup(0)) {
    filler.push_back(d);
  }
  std::printf("emfile: holding %zu descriptors\n", filler.size());
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(cfg.web_port);
  const bool connected =
      fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
  check(connected, "emfile: the client connects (kernel backlog)");
  std::this_thread::sleep_for(std::chrono::milliseconds(300));  // server hits EMFILE
  for (const int d : filler) {
    ::close(d);
  }
  std::string response;
  if (connected) {
    constexpr std::string_view request =
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    (void)::send(fd, request.data(), request.size(), MSG_NOSIGNAL);
    pollfd p{fd, POLLIN, 0};
    char buffer[2048];
    while (::poll(&p, 1, 5000) > 0) {
      const ssize_t count = ::recv(fd, buffer, sizeof(buffer), 0);
      if (count <= 0) break;
      response.append(buffer, static_cast<std::size_t>(count));
    }
  }
  if (fd >= 0) {
    ::close(fd);
  }
  check(response.find("200 OK") != std::string::npos,
        "emfile: after descriptors free up, the waiting client is served");
  if (started) {
    server.stop();
  }
  (void)::setrlimit(RLIMIT_NOFILE, &old);
}

}  // namespace

int main() {
  tier::agent::Store store("");
  tier::agent::Config disabled;
  tier::agent::WebServer disabled_server(disabled, store);
  std::string error;
  check(!disabled_server.start(error), "web server stays disabled without [web]");

  tier::agent::Config enabled;
  enabled.web_enabled = true;
  enabled.web_bind_address = "127.0.0.1";
  enabled.web_port = available_port();
  check(enabled.web_port != 0, "test obtains an available TCP port");
  if (enabled.web_port != 0) {
    tier::agent::WebServer server(enabled, store);
    error.clear();
    const bool started = server.start(error);
    check(started, "web server starts when configured");
    if (started) {
      const auto response = get_dashboard(enabled.web_port);
      check(response.find("200 OK") != std::string::npos,
            "configured web listener serves the dashboard");
      server.stop();
    }
  }

  enabled.web_port = available_port();
  if (enabled.web_port != 0) {
    test_accept_survives_emfile(enabled, store);
  }

  enabled.web_bind_address = "::";
  enabled.web_port = available_ipv6_port();
  if (enabled.web_port == 0) {
    std::puts("SKIP: dual-stack IPv6 is unavailable");
  } else {
    tier::agent::WebServer server(enabled, store);
    error.clear();
    const bool started = server.start(error);
    check(started, "web server starts on IPv6 loopback");
    if (started) {
      const auto response = get_ipv6_dashboard(enabled.web_port);
      check(response.find("200 OK") != std::string::npos,
            "IPv6 listener serves the dashboard");
      const auto ipv4_response = get_dashboard(enabled.web_port);
      check(ipv4_response.find("200 OK") != std::string::npos,
            "dual-stack IPv6 listener also serves IPv4");
      server.stop();
    }
  }
  return g_failures == 0 ? 0 : 1;
}
