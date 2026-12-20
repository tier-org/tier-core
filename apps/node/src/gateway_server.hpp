#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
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

  // Proxy a client-signed submission into the network. is_transfer=true: a
  // transfer_submit control message (tier::ledger::encode_transfer_submit);
  // false: a shard kSubmit control frame. Asynchronous: the proxy calls `done`
  // exactly once, possibly many loop iterations later, with (ok, detail) -
  // detail is e.g. the encoded transfer_commit or a reason string. The reply
  // is dropped if the client disconnected meanwhile.
  using SubmitDone = std::function<void(bool ok, std::vector<Byte> detail)>;
  using SubmitFn = std::function<void(bool is_transfer, std::span<const Byte>,
                                      SubmitDone done)>;

  // Publish a client's signed registration record (enc_keys announce +
  // enrollment) into the network/directory so senders can reach it, and mark it
  // reachable through this node.
  using RegisterFn =
      std::function<void(const gateway::Pubkey&, std::span<const Byte>)>;

  // Forward a sender's opaque sealed blob toward a recipient that is NOT a
  // client of this node, across the network. (recipient, sender, sealed) ->
  // true if handed off. Empty while cross-node relay is not wired; then an
  // off-node recipient is queued locally as a best-effort fallback.
  using ForwardFn = std::function<bool(const gateway::Pubkey& recipient,
                                       const gateway::Pubkey& sender,
                                       std::span<const Byte>)>;

  // Resolve a client that never registered on THIS node (its record lives in
  // the network directory). nullopt when unknown. Empty while directory publish
  // is not wired; then Lookup answers only for clients registered here.
  using LookupFn = std::function<std::optional<std::vector<Byte>>(
      const gateway::Pubkey&)>;

  // Binds the client socket and opens the mailbox. Throws std::runtime_error if
  // either fails, so the daemon can decide to run without the gateway.
  GatewayServer(const std::string& socket_path, const std::string& mailbox_path,
                SubmitFn submit = {}, RegisterFn on_register = {},
                ForwardFn forward = {}, LookupFn lookup = {});

  // Egress entry: a sealed blob arrived from the network for a client of this
  // node. Queue it and deliver now if that client is attached and subscribed.
  // The blob is opaque; the node never opened it.
  void accept_incoming(const gateway::Pubkey& recipient,
                       std::span<const Byte> sealed);
  GatewayServer(const GatewayServer&) = delete;
  GatewayServer& operator=(const GatewayServer&) = delete;
  GatewayServer(GatewayServer&&) = delete;
  GatewayServer& operator=(GatewayServer&&) = delete;
  ~GatewayServer() = default;

  // Service the socket once (non-blocking). Call once per node-loop iteration.
  void poll();

  [[nodiscard]] std::size_t session_count() const { return sessions_.size(); }

  // Clients that registered on this node, including those restored from the
  // mailbox at startup, so the daemon can re-announce them to the network
  // (add_local_client) after a restart.
  [[nodiscard]] std::vector<gateway::Pubkey> local_clients() const {
    return {local_registered_.begin(), local_registered_.end()};
  }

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
                SubmitFn submit, RegisterFn on_register, ForwardFn forward,
                LookupFn lookup);
  [[nodiscard]] static MailboxStore open_mailbox_or_throw(
      const std::string& mailbox_path);

  void handle(ConnId id, std::span<const Byte> frame);
  void on_close(ConnId id);
  void reply(ConnId id, const gateway::Message& m);
  void deliver_pending(ConnId id, const gateway::Pubkey& pubkey);
  // Queue a sealed blob for a recipient and flush it if that recipient is
  // attached and subscribed here.
  void queue_and_maybe_deliver(const gateway::Pubkey& recipient,
                               std::span<const Byte> sealed);

  net::GatewayListener listener_;
  MailboxStore mailbox_;
  SubmitFn submit_;
  RegisterFn on_register_;
  ForwardFn forward_;
  LookupFn lookup_;
  std::map<ConnId, Session> sessions_;
  std::map<gateway::Pubkey, ConnId> online_;  // authed pubkey -> its connection
  std::set<gateway::Pubkey> local_registered_;  // clients that registered here
};

}  // namespace tier::node
