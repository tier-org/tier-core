#pragma once

#include <chrono>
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
#include "registry_rate.hpp"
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

  // Resolve a client that never registered on THIS node: its record is fetched
  // from its home node, found through the network user directory. Asynchronous:
  // the resolver calls `done` exactly once (nullopt when not found in time). The
  // reply is dropped if the client disconnected meanwhile. Empty: Lookup
  // answers only for clients registered here.
  using LookupDone = std::function<void(std::optional<std::vector<Byte>>)>;
  using LookupFn = std::function<void(const gateway::Pubkey&, LookupDone)>;

  // A client delegated to this node (gateway Delegate): verify the credential
  // and start enrolling the client in the network directory with this node as
  // its home. Returns false for a credential that does not verify; then it is
  // not stored.
  // A query to a module instance (by MDA), answered asynchronously:
  // done(ok, seq, result-or-error-text).
  using ModuleStateDone =
      std::function<void(bool, std::uint64_t, std::vector<Byte>)>;
  using ModuleQueryFn = std::function<void(
      const gateway::Pubkey& mda, std::vector<Byte> query, ModuleStateDone)>;
  using DelegateFn = std::function<bool(const gateway::Pubkey&,
                                        std::span<const Byte> credential)>;
  // A keeper request (gateway::KeeperRequest), answered asynchronously with the
  // reply to send back (its tag set by the server).
  using KeeperDone = std::function<void(gateway::KeeperReply)>;
  using KeeperFn = std::function<void(const gateway::KeeperRequest&, KeeperDone)>;

  // Binds the client socket and opens the mailbox. Throws std::runtime_error if
  // either fails, so the daemon can decide to run without the gateway.
  GatewayServer(const std::string& socket_path, const std::string& mailbox_path,
                SubmitFn submit = {}, RegisterFn on_register = {},
                ForwardFn forward = {}, LookupFn lookup = {});

  // The mailbox limits (the [mailbox] table of the node config). Set before
  // the first poll(): the first poll drops what is older than ttl_seconds.
  void set_mailbox_limits(const MailboxLimits& limits) { mailbox_.set_limits(limits); }
  [[nodiscard]] const MailboxLimits& mailbox_limits() const { return mailbox_.limits(); }
  // Test-only: a shorter net::GatewayListener::kAuthTimeout.
  void set_auth_timeout(std::chrono::milliseconds t) noexcept { listener_.set_auth_timeout(t); }

  // Egress entry: a sealed blob arrived from the network for a client of this
  // node. Queue it and deliver now if that client is attached and subscribed.
  // The blob is opaque; the node never opened it. One that does not fit the
  // recipient's mailbox is dropped (counted, reported hourly in the log).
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

  // This node's device id, announced to each client after AuthOk (NodeInfo) so
  // it can delegate to us. Unset (tests): no NodeInfo is sent.
  void set_node_id(const gateway::Pubkey& node_id) { node_id_ = node_id; }
  void on_delegate(DelegateFn fn) { delegate_ = std::move(fn); }
  void on_module_query(ModuleQueryFn fn) { module_query_ = std::move(fn); }
  void on_keeper(KeeperFn fn) { keeper_ = std::move(fn); }
  // An idle client was forgotten (record and delegation removed): the daemon
  // stops routing and enrolling it here.
  using ForgetFn = std::function<void(const gateway::Pubkey&)>;
  void on_forget(ForgetFn fn) { forget_ = std::move(fn); }

  // Stored delegations, for re-enrolling the clients after a restart.
  [[nodiscard]] std::vector<MailboxStore::Delegation> delegations() const {
    return mailbox_.delegations();
  }
  // The record a client published here (Register), if any: what a remote node
  // asks for when one of its clients wants to seal to ours.
  [[nodiscard]] std::optional<std::vector<Byte>> record_of(
      const gateway::Pubkey& pubkey) const {
    return mailbox_.get_record(
        std::span<const Byte>(pubkey.data(), pubkey.size()));
  }

 private:
  struct Session {
    gateway::Pubkey pubkey{};
    gateway::Nonce challenge{};
    bool authed = false;
    bool subscribed = false;
    bool more = false;         // mailbox may hold mail not yet sent here
    std::int64_t cursor = 0;   // MailItem::seq of the last message sent here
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
  // Send a subscribed session queued mail it has not had yet, while its
  // connection holds less than a batch; poll() continues as the client reads.
  void pump(ConnId id, Session& s);
  // Queue a sealed blob for a recipient and flush it if that recipient is
  // attached and subscribed here.
  // attached and subscribed. false: the recipient's mailbox is full.
  [[nodiscard]] bool queue_and_maybe_deliver(const gateway::Pubkey& recipient,
                                             std::span<const Byte> sealed);
  // Once an hour (and on the first poll): drop expired mail, log what was
  // dropped or refused since the last time.
  void housekeep();

  net::GatewayListener listener_;
  MailboxStore mailbox_;
  SubmitFn submit_;
  RegisterFn on_register_;
  ForwardFn forward_;
  LookupFn lookup_;
  DelegateFn delegate_;
  ForgetFn forget_;
  ModuleQueryFn module_query_;
  KeeperFn keeper_;
  std::optional<gateway::Pubkey> node_id_;
  std::map<ConnId, Session> sessions_;
  // Authed pubkey -> its live connections. One identity may have several at
  // once (a receiver plus a one-shot sender, or a TUI); queued mail is pushed
  // to every subscribed one, so a short-lived extra session cannot steal it.
  // Connection `id` of `pubkey` is gone: forget it, and with the last one the
  // queue of a client that never registered.
  void release_session(ConnId id, const gateway::Pubkey& pubkey);
  std::map<gateway::Pubkey, std::set<ConnId>> online_;
  std::set<gateway::Pubkey> local_registered_;  // clients that registered here
  // Registry requests (SubmitShardEnvelope) per local user: a share of what a
  // replica takes from this node (registry_rate::kLocalShare), so no one user
  // of a shared node takes all of it. Past it the client is told to retry.
  using RateBucket = registry_rate::Bucket<std::chrono::steady_clock::time_point>;
  std::map<std::uint32_t, RateBucket> free_by_uid_;
  std::map<std::uint32_t, RateBucket> signed_by_uid_;
  std::chrono::steady_clock::time_point uid_buckets_pruned_{};
  // Take one registry request from local user `uid` within its share.
  [[nodiscard]] bool admit_registry(std::uint32_t uid, std::span<const Byte> frame);
  std::set<gateway::Pubkey> delegated_;  // clients that keep a delegation here
  std::chrono::steady_clock::time_point last_housekeep_{};
  bool housekept_ = false;
  std::uint64_t refused_mail_ = 0;  // since the last housekeep
};

}  // namespace tier::node
