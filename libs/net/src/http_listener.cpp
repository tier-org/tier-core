#include "tier/net/http_listener.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <utility>

namespace tier::net {
namespace {

const char* reason_phrase(int status) {
  switch (status) {
    case 200:
      return "OK";
    case 204:
      return "No Content";
    case 400:
      return "Bad Request";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 413:
      return "Content Too Large";
    case 500:
      return "Internal Server Error";
    case 503:
      return "Service Unavailable";
    default:
      return "Unknown";
  }
}

std::string error_body(int status) {
  return std::string("{\"error\":\"") + reason_phrase(status) + "\"}\n";
}

// Close after the response: half-close our side, then discard whatever the
// client sent that we did not read (an oversized request). Closing a socket
// with unread input makes the kernel answer with a RST, which can destroy the
// response before the client reads it. Bounded, non-blocking.
void close_gracefully(int fd) {
  ::shutdown(fd, SHUT_WR);
  std::array<char, 4096> sink{};
  for (int i = 0; i < 16; ++i) {
    if (::recv(fd, sink.data(), sink.size(), MSG_DONTWAIT) <= 0) {
      break;
    }
  }
  ::close(fd);
}

}  // namespace

std::string render_http_response(const HttpListener::Response& response,
                                 bool head_only) {
  std::string out;
  out.reserve(256 + (head_only ? 0 : response.body.size()));
  out += "HTTP/1.1 ";
  out += std::to_string(response.status);
  out += ' ';
  out += reason_phrase(response.status);
  out += "\r\n";
  if (response.status != 204) {
    out += "Content-Type: ";
    out += response.content_type;
    out += "\r\nContent-Length: ";
    out += std::to_string(response.body.size());
    out += "\r\n";
  }
  out +=
      "Access-Control-Allow-Origin: *\r\n"
      "Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n"
      "Cache-Control: no-store\r\n"
      "X-Content-Type-Options: nosniff\r\n"
      "Connection: close\r\n\r\n";
  if (!head_only && response.status != 204) {
    out += response.body;
  }
  return out;
}

bool parse_http_request_line(std::string_view head, std::string& method,
                             std::string& path, std::string& query) {
  const std::size_t eol = head.find("\r\n");
  const std::string_view line =
      eol == std::string_view::npos ? head : head.substr(0, eol);
  const std::size_t sp1 = line.find(' ');
  if (sp1 == std::string_view::npos || sp1 == 0) {
    return false;
  }
  const std::size_t sp2 = line.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos || sp2 == sp1 + 1) {
    return false;
  }
  const std::string_view version = line.substr(sp2 + 1);
  if (version.substr(0, 5) != "HTTP/") {
    return false;
  }
  std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
  if (target.front() != '/') {
    return false;  // origin-form only; no absolute-form or authority-form
  }
  if (const std::size_t f = target.find('#'); f != std::string_view::npos) {
    target = target.substr(0, f);
  }
  std::string_view q;
  if (const std::size_t at = target.find('?'); at != std::string_view::npos) {
    q = target.substr(at + 1);
    target = target.substr(0, at);
  }
  method.assign(line.substr(0, sp1));
  path.assign(target);
  query.assign(q);
  return true;
}

HttpListener::HttpListener(const std::string& ip, std::uint16_t port,
                           Limits limits)
    : limits_(limits) {
  sockaddr_storage ss{};
  socklen_t len = 0;
  bool v6 = false;
  auto* const sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
  auto* const sin = reinterpret_cast<sockaddr_in*>(&ss);
  if (::inet_pton(AF_INET6, ip.c_str(), &sin6->sin6_addr) == 1) {
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(port);
    len = sizeof(sockaddr_in6);
    v6 = true;
  } else if (::inet_pton(AF_INET, ip.c_str(), &sin->sin_addr) == 1) {
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    len = sizeof(sockaddr_in);
  } else {
    throw std::runtime_error("http listen address is not an IP address: " + ip);
  }

  fd_ = ::socket(v6 ? AF_INET6 : AF_INET,
                 SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd_ < 0) {
    throw std::runtime_error(std::string("http socket: ") + std::strerror(errno));
  }
  const int one = 1;
  ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (v6) {
    // "::" serves IPv4 too (as v4-mapped); a concrete v6 address is unaffected.
    const int zero = 0;
    ::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
  }
  if (::bind(fd_, reinterpret_cast<sockaddr*>(&ss), len) != 0 ||
      ::listen(fd_, 64) != 0) {
    const std::string err = std::strerror(errno);
    ::close(fd_);
    fd_ = -1;
    throw std::runtime_error("http bind " + ip + ":" + std::to_string(port) +
                             ": " + err);
  }
  sockaddr_storage bound{};
  socklen_t blen = sizeof(bound);
  if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
    port_ = ntohs(bound.ss_family == AF_INET6
                      ? reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port
                      : reinterpret_cast<sockaddr_in*>(&bound)->sin_port);
  }
}

HttpListener::~HttpListener() {
  for (const Conn& c : conns_) {
    ::close(c.fd);
  }
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

void HttpListener::accept_pending(std::chrono::steady_clock::time_point now) {
  for (;;) {
    const int fd = ::accept4(fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      return;  // EAGAIN: nothing pending (or a transient error: retry next poll)
    }
    if (conns_.size() >= limits_.max_connections) {
      // Over the cap: answer 503 best-effort and drop, so a flood cannot hold
      // file descriptors or memory.
      const std::string busy =
          render_http_response({503, "application/json", error_body(503)}, false);
      static_cast<void>(::send(fd, busy.data(), busy.size(), MSG_NOSIGNAL));
      ::close(fd);
      continue;
    }
    Conn c;
    c.fd = fd;
    c.deadline = now + limits_.timeout;
    conns_.push_back(std::move(c));
  }
}

bool HttpListener::advance(Conn& c, const Handler& handler) {
  if (!c.responding) {
    std::array<char, 2048> buf{};
    for (;;) {
      const ssize_t n = ::recv(c.fd, buf.data(), buf.size(), 0);
      if (n > 0) {
        c.in.append(buf.data(), static_cast<std::size_t>(n));
        if (c.in.size() > limits_.max_request_bytes) {
          break;
        }
        continue;
      }
      if (n == 0) {
        return false;  // peer closed before a full request
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      return false;
    }
    const std::size_t end = c.in.find("\r\n\r\n");
    Response response;
    bool head_only = false;
    if (c.in.size() > limits_.max_request_bytes &&
        (end == std::string::npos || end + 4 > limits_.max_request_bytes)) {
      response = {413, "application/json", error_body(413)};
    } else if (end == std::string::npos) {
      return true;  // keep reading
    } else {
      std::string method;
      std::string path;
      std::string query;
      if (!parse_http_request_line(std::string_view(c.in).substr(0, end),
                                   method, path, query)) {
        response = {400, "application/json", error_body(400)};
      } else if (method == "OPTIONS") {
        response = {204, "", ""};
      } else if (method == "GET" || method == "HEAD") {
        head_only = method == "HEAD";
        try {
          response = handler(path, query);
        } catch (const std::exception&) {
          response = {500, "application/json", error_body(500)};
        }
      } else {
        response = {405, "application/json", error_body(405)};
      }
    }
    c.out = render_http_response(response, head_only);
    c.responding = true;
    c.in.clear();
  }

  while (c.out_off < c.out.size()) {
    const ssize_t n = ::send(c.fd, c.out.data() + c.out_off,
                             c.out.size() - c.out_off, MSG_NOSIGNAL);
    if (n > 0) {
      c.out_off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return true;  // socket buffer full: continue on the next poll
    }
    return false;
  }
  return false;  // response fully written: close
}

void HttpListener::serve(const Handler& handler) {
  const auto now = std::chrono::steady_clock::now();
  accept_pending(now);
  for (auto it = conns_.begin(); it != conns_.end();) {
    const bool keep = now < it->deadline && advance(*it, handler);
    if (keep) {
      ++it;
    } else {
      close_gracefully(it->fd);
      it = conns_.erase(it);
    }
  }
}

}  // namespace tier::net
