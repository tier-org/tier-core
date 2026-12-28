#include "gateway_client.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <variant>

namespace tier::client {
namespace {

// Largest frame we accept: the biggest gateway message carries one kMaxBlob
// field plus a small fixed header.
constexpr std::uint32_t kMaxFrame =
    static_cast<std::uint32_t>(gateway::kMaxBlob) + 1024u;

}  // namespace

GatewayClient::GatewayClient(GatewayClient&& o) noexcept
    : fd_(o.fd_), eof_(o.eof_), buf_(std::move(o.buf_)) {
  o.fd_ = -1;
}

GatewayClient& GatewayClient::operator=(GatewayClient&& o) noexcept {
  if (this != &o) {
    reset();
    fd_ = o.fd_;
    eof_ = o.eof_;
    buf_ = std::move(o.buf_);
    o.fd_ = -1;
  }
  return *this;
}

GatewayClient::~GatewayClient() { reset(); }

void GatewayClient::reset() noexcept {
  if (fd_ >= 0) {
    ::close(fd_);
  }
  fd_ = -1;
  eof_ = false;
  buf_.clear();
}

bool GatewayClient::connect(const std::string& path, std::string& err) {
  reset();
  sockaddr_un addr{};
  if (path.size() + 1 > sizeof(addr.sun_path)) {
    err = "socket path too long: " + path;
    return false;
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    err = "cannot connect to tierd gateway " + path + ": " +
          std::strerror(errno);
    ::close(fd);
    return false;
  }
  fd_ = fd;
  return true;
}

bool GatewayClient::send(const gateway::Message& m) {
  if (closed()) {
    return false;
  }
  const auto body = gateway::encode(m);
  const auto n = static_cast<std::uint32_t>(body.size());
  std::vector<std::uint8_t> frame;
  frame.reserve(4 + body.size());
  frame.push_back(static_cast<std::uint8_t>((n >> 24) & 0xFFu));
  frame.push_back(static_cast<std::uint8_t>((n >> 16) & 0xFFu));
  frame.push_back(static_cast<std::uint8_t>((n >> 8) & 0xFFu));
  frame.push_back(static_cast<std::uint8_t>(n & 0xFFu));
  frame.insert(frame.end(), body.begin(), body.end());
  std::size_t off = 0;
  while (off < frame.size()) {
    const ssize_t w =
        ::send(fd_, frame.data() + off, frame.size() - off, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) {
      continue;
    }
    if (w <= 0) {
      eof_ = true;
      return false;
    }
    off += static_cast<std::size_t>(w);
  }
  return true;
}

std::optional<std::vector<std::uint8_t>> GatewayClient::take_frame() {
  if (buf_.size() < 4) {
    return std::nullopt;
  }
  const std::uint32_t n = (static_cast<std::uint32_t>(buf_[0]) << 24) |
                          (static_cast<std::uint32_t>(buf_[1]) << 16) |
                          (static_cast<std::uint32_t>(buf_[2]) << 8) |
                          static_cast<std::uint32_t>(buf_[3]);
  if (n > kMaxFrame) {
    eof_ = true;  // a hostile or broken peer: stop reading from it
    buf_.clear();
    return std::nullopt;
  }
  if (buf_.size() < 4 + static_cast<std::size_t>(n)) {
    return std::nullopt;
  }
  std::vector<std::uint8_t> frame(buf_.begin() + 4,
                                  buf_.begin() + 4 + static_cast<long>(n));
  buf_.erase(buf_.begin(), buf_.begin() + 4 + static_cast<long>(n));
  return frame;
}

std::optional<gateway::Message> GatewayClient::recv(int timeout_ms) {
  using Clock = std::chrono::steady_clock;
  const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  for (;;) {
    if (auto f = take_frame()) {
      return gateway::decode(*f);
    }
    if (closed()) {
      return std::nullopt;
    }
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                          deadline - Clock::now())
                          .count();
    if (left <= 0) {
      return std::nullopt;
    }
    pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = POLLIN;
    const int pr = ::poll(&pfd, 1, static_cast<int>(left));
    if (pr < 0 && errno == EINTR) {
      continue;
    }
    if (pr <= 0) {
      return std::nullopt;
    }
    std::uint8_t tmp[16384];
    const ssize_t r = ::recv(fd_, tmp, sizeof(tmp), 0);
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r <= 0) {
      eof_ = true;
      continue;  // a complete frame may still be buffered
    }
    buf_.insert(buf_.end(), tmp, tmp + r);
  }
}

bool GatewayClient::authenticate(const tier::crypto::NodeIdentity& id,
                                 int timeout_ms, std::string& err) {
  gateway::Hello hello;
  std::copy(id.public_key().begin(), id.public_key().end(),
            hello.pubkey.begin());
  if (!send(hello)) {
    err = "gateway connection closed";
    return false;
  }
  const auto ch = recv(timeout_ms);
  if (!ch || !std::holds_alternative<gateway::Challenge>(*ch)) {
    err = "no challenge from tierd";
    return false;
  }
  // Sign the domain-tagged digest, never the raw nonce (see auth_digest).
  const auto digest = gateway::auth_digest(std::get<gateway::Challenge>(*ch).nonce);
  const auto raw =
      id.signer().sign(tier::crypto::ByteSpan(digest.data(), digest.size()));
  gateway::Auth auth;
  if (raw.size() != auth.sig.size()) {
    err = "unexpected signature size";
    return false;
  }
  std::copy(raw.begin(), raw.end(), auth.sig.begin());
  if (!send(auth)) {
    err = "gateway connection closed";
    return false;
  }
  const auto res = recv(timeout_ms);
  if (res && std::holds_alternative<gateway::AuthOk>(*res)) {
    return true;
  }
  if (res && std::holds_alternative<gateway::Error>(*res)) {
    err = "tierd refused authentication: " +
          std::get<gateway::Error>(*res).message;
  } else {
    err = "no authentication reply from tierd";
  }
  return false;
}

}  // namespace tier::client
