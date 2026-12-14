#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "mailbox.hpp"
#include "tier/gateway/protocol.hpp"
#include "tier/net/gateway_listener.hpp"

namespace tier::node {

// The server side of the thin-client gateway, run inside tierd. It owns the
// client socket and the mailbox and holds one session per attached client.
//
// Trust model: tierd never holds a client's private key and never reads a
// message. A client proves key possession once (Hello -> Challenge -> Auth over
// the challenge). After that every payload it moves is a pre-signed/pre-sealed
// opaque blob: a sealed message is routed by recipient pubkey to the attached
// session (or queued in the mailbox when the recipient is offline) WITHOUT being
// decrypted; a signed transfer / shard frame is handed to an injected proxy.
//
// This pass implements auth, sealed routing and the mailbox fully. Publishing a
// client's registration into the network directory and proxying a submission to
// the committee are injected callbacks the daemon supplies (both may be empty
// while that wiring lands); an empty submit proxy answers with an error.
class GatewayServer {
 public:
  using ConnId = net::GatewayListener::ConnId;
  using Byte = std::uint8_t;

  // Proxy a client-signed submission into the network. is_transfer=true: an
  // encoded ledger Transfer; false: a shard kSubmit control frame. Returns
  // (ok, detail) - detail is e.g. an encoded certificate or a reason string.
  using SubmitFn =
      std::function<std::pair<bool, std::vector<Byte>>(bool is_transfer,
                                                       std::span<const Byte>)>;

  // Publish a client's signed registration record (enc_keys announce +
  // enrollment) into the network/directory so senders can reach it.
  using RegisterFn =
      std::function<void(const gateway::Pubkey&, std::span<const Byte>)>;

  // Binds the client socket and opens the mailbox. Throws std::runtime_error if
  // either fails, so the daemon can decide to run without the gateway.
  GatewayServer(const std::string& socket_path, const std::string& mailbox_path,
                SubmitFn submit = {}, RegisterFn on_register = {});
  GatewayServer(const GatewayServer&) = delete;
  GatewayServer& operator=(const GatewayServer&) = delete;
  GatewayServer(GatewayServer&&) = delete;
  GatewayServer& operator=(GatewayServer&&) = delete;
  ~GatewayServer() = default;

  // Service the socket once (non-blocking). Call once per node-loop iteration.
  void poll();

  [[nodiscard]] std::size_t session_count() const { return sessions_.size(); }

 private:
  struct Session {
    gateway::Pubkey pubkey{};
    gateway::Nonce challenge{};
    bool authed = false;
    bool subscribed = false;
  };

  // Delegated-to by the public constructor: opens the mailbox (throwing on
  // failure) before binding anything, so mailbox_ is a value, never empty.
  GatewayServer(const std::string& socket_path, MailboxStore&& mailbox,
                SubmitFn submit, RegisterFn on_register);
  [[nodiscard]] static MailboxStore open_mailbox_or_throw(
      const std::string& mailbox_path);

  void handle(ConnId id, std::span<const Byte> frame);
  void on_close(ConnId id);
  void reply(ConnId id, const gateway::Message& m);
  void deliver_pending(ConnId id, const gateway::Pubkey& pubkey);

  net::GatewayListener listener_;
  MailboxStore mailbox_;
  SubmitFn submit_;
  RegisterFn on_register_;
  std::map<ConnId, Session> sessions_;
  std::map<gateway::Pubkey, ConnId> online_;  // authed pubkey -> its connection
};

}  // namespace tier::node
