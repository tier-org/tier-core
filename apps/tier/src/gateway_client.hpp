#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "tier/crypto/identity.hpp"
#include "tier/gateway/protocol.hpp"

namespace tier::client {

// Client end of the tierd gateway socket: [len:u32 BE][message] framing over a
// Unix stream socket, plus the Hello -> Challenge -> Auth handshake. Blocking
// with explicit timeouts; one connection per object. Move-only.
class GatewayClient {
 public:
  GatewayClient() = default;
  GatewayClient(const GatewayClient&) = delete;
  GatewayClient& operator=(const GatewayClient&) = delete;
  GatewayClient(GatewayClient&& o) noexcept;
  GatewayClient& operator=(GatewayClient&& o) noexcept;
  ~GatewayClient();

  // Connect to the gateway socket at `path`. false with `err` set on failure.
  bool connect(const std::string& path, std::string& err);

  // Send one message. false if the connection is gone.
  bool send(const gateway::Message& m);

  // Wait up to `timeout_ms` for the next message. nullopt on timeout, on a
  // closed connection (see closed()) or on a frame that does not decode.
  std::optional<gateway::Message> recv(int timeout_ms);

  // Prove possession of `id` (one round trip each way). false with `err` set
  // when the node refuses or does not answer within `timeout_ms`.
  bool authenticate(const tier::crypto::NodeIdentity& id, int timeout_ms,
                    std::string& err);

  [[nodiscard]] bool closed() const noexcept { return fd_ < 0 || eof_; }

 private:
  void reset() noexcept;
  // Pop one complete frame from buf_ if present.
  std::optional<std::vector<std::uint8_t>> take_frame();

  int fd_ = -1;
  bool eof_ = false;
  std::vector<std::uint8_t> buf_;
};

}  // namespace tier::client
