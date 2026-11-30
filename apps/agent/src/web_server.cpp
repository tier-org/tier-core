#include <arpa/inet.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>

#include "config.hpp"
#include "socket_io.hpp"
#include "store.hpp"
#include "view_assets.hpp"
#include "web_server.hpp"

namespace {

using tier::agent::send_all;
using tier::agent::set_socket_timeout;
using namespace std::literals::string_view_literals;

constexpr std::size_t kMaxHeaders = std::size_t{16} * 1024;
constexpr std::size_t kMaxSnapshot = std::size_t{16} * 1024 * 1024;
constexpr std::size_t kMaxConfig = std::size_t{1024} * 1024;
constexpr auto kNodesPath = "/nodes/"sv;
constexpr auto kSenderQuery = "sender="sv;

class Socket {
 public:
  explicit Socket(int fd) : fd_(fd) {}
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  ~Socket() {
    if (fd_ >= 0) ::close(fd_);
  }
  [[nodiscard]] int fd() const { return fd_; }

 private:
  int fd_;
};

bool is_sender_id(std::string_view sender) {
  return sender.size() == 64 &&
         sender.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

std::optional<std::string> load_config(const std::string& path) {
  if (path.empty()) return "{}";
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec)) return std::nullopt;
  std::ifstream stream(path, std::ios::binary);
  if (!stream) return std::nullopt;
  std::string data(kMaxConfig + 1, '\0');
  stream.read(data.data(), static_cast<std::streamsize>(data.size()));
  const auto size = static_cast<std::size_t>(stream.gcount());
  if (size > kMaxConfig || stream.bad()) return std::nullopt;
  data.resize(size);
  const auto start = data.find_first_not_of(" \t\r\n");
  if (start == std::string::npos || data[start] != '{' ||
      data[data.find_last_not_of(" \t\r\n")] != '}') {
    return std::nullopt;
  }
  return data;
}

std::optional<std::string> read_headers(int fd) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  std::array<char, 2048> buffer{};
  std::string data;
  while (data.size() < kMaxHeaders && std::chrono::steady_clock::now() < deadline) {
    const auto size = std::min(buffer.size(), kMaxHeaders - data.size());
    const ssize_t n = ::recv(fd, buffer.data(), size, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    data.append(buffer.data(), static_cast<std::size_t>(n));
    if (const auto end = data.find("\r\n\r\n"); end != std::string::npos) {
      data.resize(end + 2);
      return data;
    }
  }
  return std::nullopt;
}

std::string_view next_line(std::string_view& headers) {
  const auto end = headers.find("\r\n");
  const auto line = headers.substr(0, end);
  headers.remove_prefix(end == std::string_view::npos ? headers.size() : end + 2);
  return line;
}

std::string_view host_header(std::string_view headers) {
  std::string_view host;
  bool seen = false;
  while (!headers.empty()) {
    const auto line = next_line(headers);
    const auto colon = line.find(':');
    if (colon != 4 || ::strncasecmp(line.data(), "Host", 4) != 0) continue;
    if (seen) return {};
    seen = true;
    const auto value = line.substr(colon + 1);
    const auto start = value.find_first_not_of(" \t");
    if (start == std::string_view::npos) return {};
    host = value.substr(start, value.find_last_not_of(" \t") - start + 1);
  }
  return host.substr(0, host.find(':'));
}

bool request_host_matches_local_address(int fd, std::string_view host) {
  sockaddr_in local_address{};
  socklen_t length = sizeof(local_address);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local_address), &length) != 0 ||
      length < sizeof(local_address)) {
    return false;
  }
  std::array<char, INET_ADDRSTRLEN> text{};
  if (::inet_ntop(AF_INET, &local_address.sin_addr, text.data(), text.size()) == nullptr) {
    return false;
  }
  if (host == text.data()) return true;
  const auto address = ntohl(local_address.sin_addr.s_addr);
  return (address >> 24U) == 127U && host == "localhost";
}

void reply(int fd, std::string_view status, std::string_view type, std::string_view body) {
  std::string headers = "HTTP/1.0 ";
  headers.append(status).append("\r\nContent-Type: ").append(type);
  headers.append("\r\nContent-Length: ").append(std::to_string(body.size()));
  headers.append("\r\nConnection: close\r\nCache-Control: no-store"
                 "\r\nX-Content-Type-Options: nosniff"
                 "\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; "
                 "connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\n\r\n");
  if (send_all(fd, headers)) send_all(fd, body);
}

void serve_request(int fd, tier::agent::Store& store, std::string_view config) {
  if (!set_socket_timeout(fd, timeval{2, 0})) return;
  constexpr auto text = "text/plain; charset=utf-8"sv;
  constexpr auto json = "application/json"sv;
  const auto request = read_headers(fd);
  if (!request) return;
  std::string_view headers(*request);
  const auto line = next_line(headers);
  const auto first = line.find(' ');
  const auto last = line.rfind(' ');
  const auto version = last == std::string_view::npos ? ""sv : line.substr(last + 1);
  if (first == last || (version != "HTTP/1.1" && version != "HTTP/1.0")) {
    reply(fd, "400 Bad Request", text, "Invalid request\n");
    return;
  }
  const auto host = host_header(headers);
  if (!request_host_matches_local_address(fd, host)) {
    reply(fd, "400 Bad Request", text, "Use the address this server is bound to\n");
    return;
  }
  if (line.substr(0, first) != "GET") {
    reply(fd, "405 Method Not Allowed", text, "Use GET\n");
    return;
  }
  const auto target = line.substr(first + 1, last - first - 1);
  const auto delimiter = target.find('?');
  const auto path = target.substr(0, delimiter);
  if (path == "/" || (path.starts_with(kNodesPath) && is_sender_id(path.substr(kNodesPath.size())))) {
    reply(fd, "200 OK", "text/html; charset=utf-8", tier::agent::view::kPage);
  } else if (path == "/view.js") {
    reply(fd, "200 OK", "text/javascript; charset=utf-8", tier::agent::view::kScript);
  } else if (path == "/api/config") {
    reply(fd, "200 OK", json, config);
  } else if (path == "/api/snapshot") {
    std::string_view sender;
    if (delimiter != std::string_view::npos) {
      const auto query = target.substr(delimiter + 1);
      if (!query.starts_with(kSenderQuery) || !is_sender_id(query.substr(kSenderQuery.size()))) {
        reply(fd, "400 Bad Request", text, "Invalid sender ID\n");
        return;
      }
      sender = query.substr(kSenderQuery.size());
    }
    const auto snapshot = store.snapshot_json(sender);
    if (snapshot.size() > kMaxSnapshot) {
      reply(fd, "503 Service Unavailable", text, "Snapshot exceeds the response limit\n");
      return;
    }
    reply(fd, "200 OK", json, snapshot);
  } else {
    reply(fd, "404 Not Found", text, "Page not found\n");
  }
}

}  // namespace

namespace tier::agent {

WebServer::WebServer(const Config& config, Store& store) : config_(config), store_(store) {}

WebServer::~WebServer() { stop(); }

bool WebServer::start(std::string& error) {
  if (!config_.web_enabled) {
    error = "web server is disabled because collector config has no [web] section";
    return false;
  }
  const auto dashboard_config = load_config(config_.web_dashboard_config);
  if (!dashboard_config) {
    error = "expected a JSON object in " + config_.web_dashboard_config + " (max 1 MiB)";
    return false;
  }
  dashboard_config_ = *dashboard_config;
  listener_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (listener_ < 0) {
    error = std::string("cannot create web listener: ") + std::strerror(errno);
    return false;
  }
  constexpr int reuse = 1;
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(config_.web_port);
  if (::inet_pton(AF_INET, config_.web_bind_address.c_str(), &address.sin_addr) != 1) {
    error = "invalid IPv4 bind address: " + config_.web_bind_address;
    ::close(listener_);
    listener_ = -1;
    return false;
  }
  if (::setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0 ||
      ::bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 ||
      ::listen(listener_, 8) < 0) {
    error = std::string("cannot listen on ") + config_.web_bind_address + ":" +
            std::to_string(config_.web_port) + ": " + std::strerror(errno);
    ::close(listener_);
    listener_ = -1;
    return false;
  }
  try {
    thread_ = std::thread(&WebServer::serve, this);
  } catch (const std::system_error& exception) {
    error = std::string("cannot start web server thread: ") + exception.what();
    ::close(listener_);
    listener_ = -1;
    return false;
  }
  std::fprintf(stderr, "web: listening on %s:%u\n", config_.web_bind_address.c_str(),
               static_cast<unsigned>(config_.web_port));
  return true;
}

void WebServer::serve() {
  pollfd listener_poll{};
  listener_poll.fd = listener_;
  listener_poll.events = POLLIN;
  while (!stop_requested_.load()) {
    const int ready = ::poll(&listener_poll, 1, 500);
    if (ready < 0) {
      if (errno == EINTR) continue;
      std::perror("web: poll");
      return;
    }
    if (ready == 0) continue;
    if ((listener_poll.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      std::fputs("web: listener poll reported an error\n", stderr);
      return;
    }
    if ((listener_poll.revents & POLLIN) == 0) continue;
    const Socket client(::accept(listener_, nullptr, nullptr));
    if (client.fd() < 0) {
      if (errno == EINTR) continue;
      std::perror("web: accept");
      return;
    }
    serve_request(client.fd(), store_, dashboard_config_);
  }
}

void WebServer::stop() {
  stop_requested_.store(true);
  if (thread_.joinable()) thread_.join();
  if (listener_ >= 0) {
    ::close(listener_);
    listener_ = -1;
  }
}

}  // namespace tier::agent
