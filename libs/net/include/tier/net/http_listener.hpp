#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace tier::net {

// A minimal, non-blocking HTTP/1.1 server for read-only status endpoints (the
// witness JSON). It is polled from the node's single-threaded loop like the
// admin socket, but never blocks it: every socket is non-blocking and each
// connection is a small state machine (read the request head, write one
// response, close).
//
// Deliberately narrow: GET and HEAD, no request bodies, no keep-alive, no TLS.
// It is meant to sit behind a reverse proxy that terminates TLS and serves the
// public name; the listen address and the firewall decide who reaches it. Every
// response carries "Access-Control-Allow-Origin: *" so a browser page on
// another origin can read it, and OPTIONS (a CORS preflight) is answered with
// 204.
class HttpListener {
 public:
  struct Response {
    int status = 200;
    std::string content_type = "application/json";
    std::string body;
  };

  // Called once per GET/HEAD request with the request path and its query
  // string (the part after '?', without it; empty when absent). For HEAD the
  // body is computed and only its length is sent.
  using Handler = std::function<Response(std::string_view path, std::string_view query)>;

  struct Limits {
    std::size_t max_connections = 64;
    std::size_t max_request_bytes = 8192;
    std::chrono::milliseconds timeout{5000};  // whole request/response budget
  };

  // Bind and listen on ip:port. "::" listens on every IPv6 and IPv4 address
  // (dual-stack), "0.0.0.0" on every IPv4 address. Port 0 picks a free port
  // (see local_port). Throws std::runtime_error on failure.
  HttpListener(const std::string& ip, std::uint16_t port, Limits limits);
  HttpListener(const std::string& ip, std::uint16_t port)
      : HttpListener(ip, port, Limits{}) {}
  ~HttpListener();

  HttpListener(const HttpListener&) = delete;
  HttpListener& operator=(const HttpListener&) = delete;
  HttpListener(HttpListener&&) = delete;
  HttpListener& operator=(HttpListener&&) = delete;

  [[nodiscard]] std::uint16_t local_port() const noexcept { return port_; }

  // Accept pending connections and advance every open one. Never blocks.
  void serve(const Handler& handler);

  [[nodiscard]] std::size_t open_connections() const noexcept {
    return conns_.size();
  }

 private:
  struct Conn {
    int fd = -1;
    std::string in;
    std::string out;
    std::size_t out_off = 0;
    bool responding = false;
    std::chrono::steady_clock::time_point deadline{};
  };

  void accept_pending(std::chrono::steady_clock::time_point now);
  // Returns false when the connection is finished (served or failed).
  bool advance(Conn& c, const Handler& handler);

  int fd_ = -1;
  std::uint16_t port_ = 0;
  Limits limits_;
  std::vector<Conn> conns_;
};

// Build the full response bytes (status line, headers, body). `head_only`
// omits the body but keeps its Content-Length. Exposed for tests.
[[nodiscard]] std::string render_http_response(
    const HttpListener::Response& response, bool head_only);

// Parse a request head ("GET /path?q HTTP/1.1\r\n...\r\n\r\n"): fills method,
// path and query (after '?', any '#' fragment dropped) and returns true when the
// request line is well-formed. Exposed for tests.
[[nodiscard]] bool parse_http_request_line(std::string_view head,
                                           std::string& method,
                                           std::string& path,
                                           std::string& query);

}  // namespace tier::net
