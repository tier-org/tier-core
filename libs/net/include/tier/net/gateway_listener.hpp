#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace tier::net {

// A local Unix-domain endpoint for thin clients (wallet/messenger) to attach to
// their tierd. Unlike AdminListener (one request, one response, admin-gated),
// this holds many persistent, stateful connections: a client authenticates once
// and then exchanges a stream of framed gateway messages. The socket is world-
// connectable on the host - the trust boundary is cryptographic (the client
// proves key possession), NOT the socket's file permissions, so several OS users
// can each attach their own identities.
//
// This class is transport only: it accepts connections, splits the byte stream
// into length-prefixed frames ([len:u32 big-endian][payload]), and lets the
// daemon push frames back. All protocol/session/routing logic lives in the
// daemon via the callbacks. Non-blocking; poll() is called once per node-loop
// iteration and never blocks the QUIC loop.
class GatewayListener {
 public:
  using ConnId = std::uint64_t;
  using Byte = std::uint8_t;

  // One complete inbound frame arrived on `id`. The handler may call send()/
  // close() on this listener during the callback.
  using OnMessage = std::function<void(ConnId id, std::span<const Byte>)>;
  // A connection went away (peer closed, error, or close() was requested and
  // its write buffer drained). Called exactly once per connection.
  using OnClose = std::function<void(ConnId id)>;

  // Largest single frame payload accepted; a larger declared length is a
  // protocol violation and drops the connection. Matches the gateway blob cap
  // plus header margin.
  static constexpr std::size_t kMaxFrame = (1u << 20) + 1024;

  explicit GatewayListener(std::string path);
  ~GatewayListener();
  GatewayListener(const GatewayListener&) = delete;
  GatewayListener& operator=(const GatewayListener&) = delete;
  GatewayListener(GatewayListener&&) = delete;
  GatewayListener& operator=(GatewayListener&&) = delete;

  // Accept new connections, read and dispatch any complete inbound frames, and
  // flush pending outbound frames. Non-blocking. Call once per loop iteration.
  void poll(const OnMessage& on_message, const OnClose& on_close);

  // Enqueue one frame to connection `id` (length-prefixed on the wire). No-op if
  // the connection is unknown. The bytes are copied.
  void send(ConnId id, std::span<const Byte> payload);

  // Request that connection `id` be closed once its pending writes have drained.
  void close(ConnId id);

  [[nodiscard]] std::size_t connection_count() const noexcept {
    return conns_.size();
  }

 private:
  struct Conn {
    int fd = -1;
    std::vector<Byte> rbuf;      // bytes read, not yet a full frame
    std::vector<Byte> wbuf;      // bytes queued to write
    std::size_t wsent = 0;       // how much of wbuf already written
    bool want_close = false;     // close after wbuf drains
  };

  void drop(ConnId id, const OnClose& on_close);

  int fd_ = -1;
  std::string path_;
  ConnId next_id_ = 1;
  std::unordered_map<ConnId, Conn> conns_;
};

}  // namespace tier::net
