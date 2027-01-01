#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "tier/core/membership.hpp"
#include "tier/core/swim.hpp"
#include "tier/core/version_range.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/msg/holepunch.hpp"
#include "tier/msg/presence.hpp"
#include "tier/msg/sealed.hpp"
#include "tier/msg/user.hpp"
#include "tier/net/endpoint.hpp"
#include "tier/net/presence_registry.hpp"
#include "tier/net/rendezvous.hpp"
#include "tier/net/user_directory.hpp"
#include "tier/net/witness_prober.hpp"

namespace tier::net {

// A network participant: a QUIC endpoint plus the membership view it maintains.
// On every connection the two peers exchange their membership snapshots and
// merge them (anti-entropy, one round for now). This is the control plane of
// the base layer; it carries node identities, roles and liveness, never user
// application messages.
class Node {
 public:
  // `roles` is the set of roles this node holds (tier::core::role_bit(...),
  // OR'd for several). A plain participant passes role_bit(Role::client).
  // `network` is the cluster this node joins (mainnet by default). It is folded
  // into the transport ALPN, so a node only ever connects to, and gossips with,
  // peers on the same network - even if they share a seed address.
  // `version_range` is this network's software-version policy: a gossiped peer
  // whose advertised version falls outside it is not admitted to membership.
  // Default (unconstrained) admits every version.
  Node(tier::crypto::NodeIdentity identity, tier::core::RoleSet roles,
       const std::string& ip, std::uint16_t port,
       tier::core::SwimConfig swim = {}, std::string network = "mainnet",
       tier::core::VersionRange version_range = {});

  [[nodiscard]] std::uint16_t local_port() const noexcept;

  // This node's membership id: SHA-256 of its public key.
  [[nodiscard]] const tier::core::PeerId& peer_id() const noexcept;

  // The network (cluster) this node joined. Node-wide, not carried per peer:
  // membership only ever holds peers on this same network.
  [[nodiscard]] const std::string& network() const noexcept;

  void connect(const std::string& ip, std::uint16_t port);

  // Dial a set of bootstrap addresses ("ip:port", IPv6 bracketed) once at
  // startup, typically tier::core::default_seed_addresses(). Addresses this
  // node already advertises (its own) are skipped so a seed does not dial
  // itself; any other address is fine even for an unknown peer, since peer
  // identities are learned from the handshake and membership fills in from
  // there. Malformed addresses are ignored.
  void bootstrap(const std::vector<std::string>& seeds);

  void poll(int timeout_ms);

  // Close every connection with a CONNECTION_CLOSE, so peers stop sending to
  // us at once instead of waiting out the idle timeout (tierd stopping).
  void close_all_connections();

  [[nodiscard]] const tier::core::Membership& membership() const noexcept;
  // Owner-signature checks run on gossiped membership records so far
  // (diagnostics and tests: unchanged records must not be re-checked).
  [[nodiscard]] std::uint64_t signature_checks() const noexcept {
    return signature_checks_;
  }

  // Peers this node currently holds a live connection to (handshake complete).
  [[nodiscard]] std::vector<tier::core::PeerId> connected_peers() const;

  // --- end-to-end encrypted application messages -------------------------
  // A decrypted, sender-authenticated message handed up from the control
  // plane. `sender` is the authenticated peer id (it hashes to the identity
  // key the message was signed with).
  struct ReceivedMessage {
    tier::core::PeerId sender{};  // authenticated sender device id
    tier::msg::Suite suite{};
    std::vector<tier::crypto::Byte> plaintext;
    // Both set when the message was a user message whose credential verified:
    // the authenticated sender user id, and which local user it was addressed to
    // (a device may host several users). Unset for a plain node (device-to-device)
    // message. See docs/messenger.md.
    std::optional<tier::core::PeerId> sender_user;
    std::optional<tier::core::PeerId> recipient_user;
  };

  // Outcome of a send_message call.
  enum class SendResult : std::uint8_t {
    sent,    // sealed and handed to the transport on an existing connection
    queued,  // held pending discovery/connection; delivered or dropped later
    failed,  // could not be accepted (e.g. no way to reach the peer at all)
    recipient_offline,  // user send refused: the recipient user has no online
                        // device (presence), so it could only be dropped
  };

  // A user's online status as this node currently knows it (see
  // set_user_presence and query_user_presence). For a locally hosted user this
  // is exact (its own subscriber state); for a remote user it is the latest
  // directory resolution - `unknown` until a lookup has answered.
  enum class Presence : std::uint8_t { unknown, online, offline };

  // Send an encrypted message to a peer under `suite`. If the peer is already
  // connected and its encryption keys are known, the message is sealed and sent
  // immediately (`sent`). Otherwise it is queued and the node resolves the peer
  // via a communicator (presence lookup), connects directly, and flushes the
  // message when ready (`queued`); it is dropped if that does not complete
  // before a timeout. `failed` means the send could not even be queued. Throws
  // only on an unexpected crypto backend failure. See docs/network.md.
  [[nodiscard]] SendResult send_message(
      const tier::core::PeerId& to, tier::msg::Suite suite,
      std::span<const tier::crypto::Byte> plaintext);

  // Whether this node currently holds the encryption keys for a peer (i.e. the
  // peer is reachable for send_message).
  [[nodiscard]] bool has_encryption_keys(const tier::core::PeerId& peer) const;

  // --- multi-identity (see docs/messenger.md) -----------------------
  // Host a user identity on this device (many may coexist, all added and removed
  // at runtime). The node self-issues this device's credential under the user
  // key and begins publishing a user-directory enrollment so the user is
  // addressable. Returns the user id. A node hosting no user identity still sends
  // and receives plain node (device-to-device) messages as before.
  tier::core::PeerId add_user(tier::crypto::NodeIdentity user);

  // Stop hosting a user identity. Its directory enrollment is left to expire.
  // Returns true if the user was hosted here.
  bool remove_user(const tier::core::PeerId& user_id);

  // The user ids currently hosted on this node.
  [[nodiscard]] std::vector<tier::core::PeerId> user_ids() const;

  // Whether a user id is hosted on this node.
  [[nodiscard]] bool has_user(const tier::core::PeerId& user_id) const;

  // Mark a hosted user online (a client subscribed) or offline (its last
  // subscriber went away). Online gates directory enrollment: the user is
  // enrolled with its responsible communicators while online and de-enrolled
  // when it goes offline, so remote lookups reflect reachability. No-op for a
  // user not hosted here. The daemon drives this from the subscriber hub (with
  // a short debounce on going offline, to absorb client restarts).
  void set_user_presence(const tier::core::PeerId& user_id, bool online);

  // Report a recipient user's online status, and register interest so the node
  // keeps it fresh by issuing directory lookups (for a remote user). A locally
  // hosted user is answered exactly from its own subscriber state. The messenger
  // calls this to show Online/Offline and to gate sending. Remote status is
  // `unknown` until the first lookup answers, then online/offline, and ages back
  // to unknown if interest lapses.
  Presence query_user_presence(const tier::core::PeerId& user_id);

  // Test-only: simulate a restricted NAT in front of this node (see
  // Endpoint::set_simulated_restricted_nat). Lets NAT traversal be tested
  // without a real NAT. Never call on a live node.
  void set_simulated_restricted_nat(bool on);

  // Test-only: simulate a symmetric NAT / CGNAT where peer-to-peer is impossible
  // but the node's own outbound connection to infrastructure still works. A
  // single in-process socket cannot do real per-destination port remapping, so
  // we model its observable consequence: the node advertises an unreachable
  // candidate (every direct dial and hole punch to it fails) while its outbound
  // link to a communicator stays up - which is what forces the relay fallback.
  // Never call on a live node.
  void set_simulated_symmetric_nat(bool on);

  // Test-only: simulate a lossy link in front of this node (see
  // Endpoint::set_link_loss). Each datagram is dropped with probability `prob`
  // (1 = full partition), seeded by `seed`. Lets presence, resolution, and
  // delivery be tested under loss and partition. Never call on a live node.
  void set_link_loss(double prob, std::uint64_t seed);

  // Send an encrypted message from a local user (`from_user`, which must be
  // hosted here) to `to_user` (all of whose currently-online devices receive
  // it). Resolves the recipient's devices through a communicator and fans the
  // message out as node-level sends, each carrying a user envelope that proves
  // the sending user and names the recipient user. A recipient device hosted on
  // this same node is delivered locally (loopback). With no storage, offline
  // devices simply miss it. Same sent/queued/failed contract as send_message.
  [[nodiscard]] SendResult send_as_user(
      const tier::core::PeerId& from_user, const tier::core::PeerId& to_user,
      tier::msg::Suite suite, std::span<const tier::crypto::Byte> plaintext);

  // Remove and return every plain node (device-to-device) message received
  // since the last call. User messages are not buffered here (online-only, see
  // docs/messenger.md); observe them through on_message_received.
  [[nodiscard]] std::vector<ReceivedMessage> take_inbox();

  // Invoked for each decrypted message as it arrives. This is the only delivery
  // path for user messages (which are not buffered); node messages also go to
  // take_inbox. Optional.
  void on_message_received(std::function<void(const ReceivedMessage&)> cb);

  // Invoked whenever a membership entry is newly learned or updated by a merge.
  void on_membership_change(std::function<void(const tier::core::PeerInfo&)> cb);

  // Owned-object payments (see docs-internal/payments-v0-design.md). A node
  // acting as a payment-committee member registers these; libs/net stays free
  // of the ledger - all coin logic lives in the callback (apps/node). The
  // caller decides whether to register based on role/config.
  //   on_transfer_submit - invoked for a received transfer_submit; returns the
  //     bytes to send back on the same connection (a serialized transfer_vote),
  //     or std::nullopt to stay silent (a refused, conflicting, or invalid
  //     transfer). The node handles the reply; the callback never sees the
  //     connection.
  //   on_transfer_commit - invoked for a received transfer_commit to finalize
  //     the spend. Sends nothing.
  void on_transfer_submit(
      std::function<std::optional<std::vector<tier::crypto::Byte>>(
          const tier::core::PeerId& from,
          std::span<const tier::crypto::Byte> payload)>
          cb);
  void on_transfer_commit(
      std::function<void(const tier::core::PeerId& from,
                         std::span<const tier::crypto::Byte> payload)>
          cb);
  //   on_transfer_vote - the client side: invoked when a transfer_vote arrives
  //     (a validator's reply to a submit this node sent). The payload is the
  //     serialized vote; the ledger lives in the callback, not in libs/net.
  void on_transfer_vote(
      std::function<void(const tier::core::PeerId& from,
                         std::span<const tier::crypto::Byte> payload)>
          cb);

  // Stateful-module shard traffic (see docs-internal/stateful-modules-shards-
  // design.md). A node that holds the shard role registers this; libs/net stays
  // free of the consensus codec - all shard logic lives in the callback
  // (apps/node shard_service). Invoked for every received ControlType::
  // shard_message with the authenticated sender and the opaque payload. One-way:
  // any reply (a sync response, a relayed PBFT message) is sent by the callback
  // via send_control, so this returns nothing.
  void on_shard_message(
      std::function<void(const tier::core::PeerId& from,
                         std::span<const tier::crypto::Byte> payload)>
          cb);

  // Keeper storage traffic (ControlType::keeper_message): the full frame with
  // its authenticated sender. The keeper codec lives in the callback (libs/keeper,
  // apps/node keeper_service); one-way like shard messages.
  void on_keeper_message(
      std::function<void(const tier::core::PeerId& from,
                         std::span<const tier::crypto::Byte> payload)>
          cb);

  // A gateway client's sealed blob (forward_client_sealed) that never reached
  // the recipient's home node before its deadline: the recipient user id and
  // the blob, so the node can leave it with the recipient's keepers instead of
  // dropping it.
  void on_client_blob_undelivered(
      std::function<void(const tier::core::PeerId& user,
                         std::span<const tier::crypto::Byte> blob)>
          cb);

  // Send pre-encoded control-plane bytes to a connected peer (the client uses
  // this to push a transfer_submit or transfer_commit; the bytes are opaque to
  // libs/net). Returns false if there is no live connection to `peer` - the
  // caller must have connected first. Not for sealed user/device messages
  // (use send_message / send_as_user).
  [[nodiscard]] bool send_control(const tier::core::PeerId& peer,
                                  std::span<const tier::crypto::Byte> bytes);

  // Thin-client relay support. A "local client" is a device that attaches to
  // this node out of band (the gateway socket) rather than over QUIC: the node
  // relays its traffic but never holds its key and never opens its sealed
  // messages. The device id is the client's Ed25519 identity public key.
  //
  // While a device is registered here, an inbound relay frame addressed to it is
  // handed to the on_relay_for_local_client callback (opaque, never opened)
  // instead of being forwarded over QUIC or decrypted as ours.
  void add_local_client(const tier::core::PeerId& device);
  void remove_local_client(const tier::core::PeerId& device);
  [[nodiscard]] bool has_local_client(const tier::core::PeerId& device) const;

  // Set the egress callback (device, sender-device-key, opaque sealed blob). The
  // node does not decrypt `sealed`; the attached client does.
  void on_relay_for_local_client(
      std::function<void(const tier::core::PeerId& device,
                         const tier::core::PeerId& src_key,
                         std::span<const tier::crypto::Byte> sealed)>
          cb);

  // Ingress: forward a client's already-sealed blob toward `dst`. The client did
  // the sealing (src_client is its device key, carried in the relay frame as the
  // inner-signature hint); the node seals and opens nothing. If `dst` is a
  // device registered locally the blob is looped straight back through the
  // egress callback; otherwise a relay frame is sent to one responsible
  // communicator for `dst`. Returns sent on delivery/handoff, failed when no
  // communicator for `dst` is reachable yet (the caller retries).
  [[nodiscard]] SendResult forward_client_sealed(
      const tier::core::PeerId& dst, const tier::core::PeerId& src_client,
      std::span<const tier::crypto::Byte> sealed);

  // Thin-client directory. A gateway client delegates to this node with a
  // device credential: its identity key authorizes THIS node's device id. The
  // node then enrolls the client's user id (= sha256 of its pubkey = its routing
  // id) in the network user directory, exactly as for a hosted user, so a sender
  // on any node resolves the client's home node and delivers to it. The client
  // stays enrolled while it is offline (its home node queues for it). Returns
  // false (and stores nothing) if the credential does not authorize this node.
  bool add_client_delegation(const tier::crypto::Ed25519PublicKey& client_pub,
                             std::vector<tier::crypto::Byte> credential);
  [[nodiscard]] bool has_client_delegation(const tier::core::PeerId& device) const;
  // Stop enrolling a delegated client (the gateway forgot it): it is no longer
  // refreshed in the directory, whose TTL then drops it. By user id.
  void remove_client_delegation(const tier::core::PeerId& device);

  // Fetch the record a client of ANOTHER node published there (its signed
  // enc_keys announce), so one of our clients can seal to it: resolve the
  // client's home node through the directory and ask it. `done` runs exactly
  // once, from poll(): with a record that verifies under `client_pub`, or
  // nullopt when none arrived in time. Answers are cached for a while; past
  // that the network is asked again, and if nobody answers in time the
  // record fetched earlier is given (its client's node may be down).
  using ClientRecordDone =
      std::function<void(std::optional<std::vector<tier::crypto::Byte>>)>;
  void lookup_client_record(const tier::crypto::Ed25519PublicKey& client_pub,
                            ClientRecordDone done);

  // Answer a remote node asking for the record of one of OUR clients (the
  // daemon reads it from the gateway mailbox). nullopt: not ours, stay silent.
  void on_client_record_request(
      std::function<std::optional<std::vector<tier::crypto::Byte>>(
          const tier::crypto::Ed25519PublicKey&)>
          cb);

  // Witness role: start probing every backbone node's addresses each poll (see
  // WitnessProber). Whether this node may do so (allowlist, config) is the
  // caller's decision - see tier::core::witness_activation. Calling it again
  // restarts the prober with fresh counters.
  void enable_witness(WitnessProber::Options options = {});

  // The running prober, or nullptr when the witness is not enabled.
  [[nodiscard]] const WitnessProber* witness() const noexcept;

  // Dial policy for one peer's candidate addresses (static and pure, exposed
  // for testing). Returns the address to attempt next, or std::nullopt when
  // nothing is dialable or an attempt is still within `retry`. IPv6 candidates
  // are preferred; attempts to a single peer are serialized (one in flight per
  // `retry` window) and rotate across candidates, so an unreachable family is
  // not retried forever before the next one is tried.
  static std::optional<std::string> select_dial_candidate(
      const std::vector<std::string>& candidates,
      const std::map<std::string, std::chrono::steady_clock::time_point>& dialed,
      std::chrono::steady_clock::time_point now,
      std::chrono::steady_clock::duration retry);

  // One reporting peer's view of where it sees us (observed_addr): at most one
  // address per family, each with the network it was reported from (a peer
  // sees our address of a family only over a connection of that family, so
  // that is the reporter's network in that family), a later report of a
  // family replacing the earlier one. `gone_since` is set while no connection
  // to the reporter is live; such a report is kept for kAddressReportTtl as a
  // fallback for a family no live peer reports, then dropped.
  struct AddressReport {
    std::string v4;          // empty: none reported
    std::string v4_network;  // the reporter's network, see address_network
    std::string v6;
    std::string v6_network;
    std::optional<std::chrono::steady_clock::time_point> gone_since;
  };
  // At most this many addresses of one family are advertised (two families
  // fill the record's limit of tier::core::kMaxAddressesPerPeer).
  static constexpr std::size_t kAddressesPerFamily = 4;
  // Once some address of a family is reported from this many distinct
  // networks, addresses of that family reported from fewer are not advertised.
  static constexpr std::size_t kAddressConfirmations = 2;
  // How long the report of a disconnected peer is kept.
  static constexpr std::chrono::hours kAddressReportTtl{1};
  // At most this many reports of disconnected peers are kept; past it the
  // oldest go first.
  static constexpr std::size_t kMaxGoneAddressReports = 64;

  // The network an "ip:port" belongs to, for counting address confirmations:
  // "4:" and the first 24 bits for IPv4, "6:" and the first 48 bits for IPv6.
  // Many peer ids from one host or one provider block count once. std::nullopt
  // if the host is not an IP literal or the port is invalid.
  static std::optional<std::string> address_network(const std::string& addr);

  // The addresses to advertise, from the reports (static and pure, exposed for
  // testing). Per family: only live reports count while there is one,
  // otherwise the kept reports of disconnected peers; each reporting network
  // backs one address, the one most of its peers report; past kAddressConfirmations, less-confirmed
  // addresses drop out; the rest go most-confirmed first, at most
  // kAddressesPerFamily. A dialable `bind` address leads its family. IPv4 first,
  // then IPv6. So one peer, or many ids from one network, cannot crowd the real
  // addresses out of the signed record.
  static std::vector<std::string> advertised_addresses(
      const std::map<tier::core::PeerId, AddressReport>& reports,
      const std::string& bind);

  // Mark the reports of peers with no live connection as gone, drop those gone
  // for kAddressReportTtl and the oldest past kMaxGoneAddressReports (static,
  // exposed for testing). True if any report changed.
  static bool age_address_reports(
      std::map<tier::core::PeerId, AddressReport>& reports,
      const std::set<tier::core::PeerId>& connected,
      std::chrono::steady_clock::time_point now);

  // Paces re-signing our record for a new address set, so a peer flipping the
  // address it reports cannot make us re-sign and gossip our record on every
  // message. A change that drops an advertised address, within kInterval of
  // the last such re-sign, is owed, not lost: it goes once the interval is
  // over. A change that only adds addresses goes at once (the second family
  // learned right after the first, at startup); a flip needs a drop, and the
  // set is bounded, so it stays paced. Pure state, exposed for testing.
  class AddressPacer {
   public:
    using Clock = std::chrono::steady_clock;
    static constexpr auto kInterval = std::chrono::seconds(10);
    // True if a re-sign from `advertised` to `next` may go at `now` (and it
    // is taken as done); otherwise the change is owed.
    bool try_now(Clock::time_point now, const std::vector<std::string>& advertised,
                 const std::vector<std::string>& next);
    // True once an owed re-sign may go.
    [[nodiscard]] bool owed_due(Clock::time_point now) const;
    // Nothing is owed any more (the set is advertised already).
    void settle() { owed_ = false; }

   private:
    std::optional<Clock::time_point> last_;
    bool owed_ = false;
  };

  // Limits on hole punching, so a punch signal or request cannot be used to
  // make nodes dial arbitrary addresses at will (a reflection of traffic onto
  // third parties). Pure state, exposed for testing.
  class PunchGuard {
   public:
    using Clock = std::chrono::steady_clock;
    // One initiate per origin per this interval, and one relayed request per
    // sender and target. An honest node retries a punch to one target every
    // 3 s (kPunchRetryInterval); the margin keeps a retry that arrives a little
    // early through network jitter from being dropped.
    static constexpr auto kRepeatInterval = std::chrono::seconds(2);
    // A respond is taken only within this long after our own initiate to its
    // origin.
    static constexpr auto kRespondWindow = std::chrono::seconds(10);
    // At most this many initiate signals per second make us dial (a respond
    // is bounded by our own initiates instead).
    static constexpr std::size_t kDialsPerSecond = 10;
    // Of those, at most this many from one sender: the communicator role is
    // self-asserted, so one peer claiming it must not take the whole budget.
    // An initiate toward us comes through our kPresenceReplicas responsible
    // communicators, which together still reach the full budget.
    static constexpr std::size_t kDialsPerSender = kDialsPerSecond / kPresenceReplicas;
    // A communicator relays at most this many requests per second per sender.
    static constexpr std::size_t kRelaysPerSecond = 10;

    // We sent an initiate toward `target`.
    void note_initiated(const tier::core::PeerId& target, Clock::time_point now);
    // Whether a signal (a respond if `respond`, else an initiate) naming
    // `origin`, relayed to us by `from`, may make us dial; `from_communicator`:
    // `from` is a communicator in our membership. Counts the dial when it says
    // yes.
    bool allow_signal(const tier::core::PeerId& from, const tier::core::PeerId& origin,
                      bool respond, bool from_communicator, Clock::time_point now);
    // Whether a communicator may relay `from`'s request toward `target`.
    // Counts the relay when it says yes.
    bool allow_relay(const tier::core::PeerId& from, const tier::core::PeerId& target,
                     Clock::time_point now);
    // Forget what no longer limits anything.
    void prune(Clock::time_point now);
    // Entries held, for testing that prune bounds them.
    [[nodiscard]] std::size_t size() const noexcept;

   private:
    struct Window {
      Clock::time_point start{};
      std::size_t count = 0;
    };
    static bool has_room(Window& w, std::size_t limit, Clock::time_point now);
    static bool take(Window& w, std::size_t limit, Clock::time_point now);
    std::map<tier::core::PeerId, Clock::time_point> initiated_;
    std::map<tier::core::PeerId, Clock::time_point> initiates_;
    Window dials_{};
    std::map<tier::core::PeerId, Window> sender_dials_;
    std::map<std::pair<tier::core::PeerId, tier::core::PeerId>, Clock::time_point>
        relays_;
    std::map<tier::core::PeerId, Window> relay_windows_;
  };
  // Dial history (dialed_) older than this is dropped.
  static constexpr auto kDialedTtl = std::chrono::minutes(10);

  // Which backbone peers this node should hold a connection to, given the sorted
  // list of live backbone ids (docs/network.md, Phase 2). Instead of a full
  // mesh among infrastructure, a backbone node connects to its ring neighbors -
  // the `k_backbone/2` successors and predecessors by id on the circular id
  // space - a connected, redundant graph whose degree does not grow with the
  // backbone size. The relation is symmetric (B is A's neighbor iff A is B's),
  // so the one-dials-the-other tie-break still yields a single connection. An
  // edge node instead targets `k_client` backbone nodes (its id-successors), a
  // small redundant set of entry points. `sorted_backbone` must be sorted,
  // unique, and include `self` iff `self_is_backbone`.
  static std::vector<tier::core::PeerId> ring_dial_targets(
      const std::vector<tier::core::PeerId>& sorted_backbone,
      const tier::core::PeerId& self, bool self_is_backbone,
      std::size_t k_backbone, std::size_t k_client);

 private:
  void push_membership(ConnId conn);
  void merge_message(std::span<const tier::crypto::Byte> payload);
  // Records that propagate network-wide: infrastructure (backbone) peers and
  // our own record. A plain-client (edge) record is held only by the backbone
  // it attaches to and is never re-gossiped, so the global membership stays the
  // small, stable backbone set (docs/network.md, Phase 3a).
  [[nodiscard]] bool should_propagate(const tier::core::PeerInfo& p) const noexcept;
  // The snapshot filtered to should_propagate records - what we gossip.
  [[nodiscard]] std::vector<tier::core::PeerInfo> gossip_records() const;
  // Queue a changed record for immediate rumor-push to neighbors this poll
  // (Phase 3b). Only propagated records are queued; the periodic full
  // anti-entropy is the backstop for anything a rumor missed.
  void queue_rumor(const tier::core::PeerInfo& p);
  // Whether an id is within its demotion-propagation window (see demoted_until_
  // and merge_message): a node that transitioned from an infrastructure role to
  // plain client. Such a record is not propagated by role (it is now a client),
  // but the revocation of its former backbone status must still reach the whole
  // network, so it is gossiped like a propagated record for a bounded window
  // (docs/network.md, A6). Without this, downstream peers keep the stale
  // infrastructure record and may still dial the node as backbone.
  [[nodiscard]] bool demotion_active(
      const tier::core::PeerId& id,
      std::chrono::steady_clock::time_point now) const;
  // Reconcile a gossiped record about ourselves. Our roles and version are
  // locally authoritative and our addresses are learned via observed_addr, so a
  // relayed self-record - even one validly signed by a previous run of this key
  // - is never merged over them. If it could supersede our current record
  // (incarnation at least ours) and differs from what we assert, we refute it
  // the SWIM way: raise our incarnation above it and re-broadcast our
  // authoritative record. This also recovers after a restart that reset our
  // incarnation or changed our configured role.
  void reconcile_self(const tier::core::PeerInfo& relayed);
  // Seal our own record: stamp our public key and sign the owner-asserted fields
  // for this network, so peers can verify the record we gossip is ours. Called
  // whenever our own id/roles/version/addresses/incarnation change.
  void seal_self(tier::core::PeerInfo& me) const;
  // Verify a gossiped record is authentic: its id is the hash of the public key
  // it carries, and its signature over the owner-asserted fields checks out
  // against that key for this network. A record that fails is dropped, not
  // merged, so no peer can forge another's roles, version, addresses or
  // incarnation. Liveness is not signed (it is a third-party SWIM assertion).
  [[nodiscard]] bool verify_owner(const tier::core::PeerInfo& p,
                                  std::span<const std::uint8_t> payload) const;
  // verify_owner behind a bounded cache of signed contents already found valid
  // (a digest of the signed payload and the signature). A copy of any record
  // version verified before - including an older version than the one held, or
  // one of a peer no longer in the table - is accepted without a new check.
  // Under churn most gossiped copies are such repeats (field incident
  // 2026-12-06: stale versions relayed back by every client cost ~7k Ed25519
  // verifications a second even with already_verified in place).
  [[nodiscard]] bool verify_cached(const tier::core::PeerInfo& p);
  // Whether a stale record for `id` may be answered by pushing our newer copy
  // now: at most once per kPushbackInterval per id, so N neighbors relaying the
  // same stale version do not trigger N broadcasts of ours, and at most
  // kMaxPushbacksPerSecond in all, so stale records for many ids do not either.
  [[nodiscard]] bool pushback_due(const tier::core::PeerId& id,
                                  std::chrono::steady_clock::time_point now);
  // True when `p` carries exactly the owner-signed content (key, signature and
  // signed fields) of the record we already hold for its id. That record was
  // verified when it was merged, and the only field `p` can still differ in is
  // liveness, which is unsigned anyway, so its signature need not be checked
  // again. This keeps periodic anti-entropy and liveness rumors (the same
  // signed record with a new liveness) from costing a signature check per
  // record per message.
  [[nodiscard]] bool already_verified(const tier::core::PeerInfo& p) const;
  // Record a peer's report of the address it observes us at (it came over
  // `conn`, whose remote address gives the reporter's network) and re-sign our
  // record if the advertised set changes (advertised_addresses).
  void handle_observed(const tier::core::PeerId& from, ConnId conn,
                       std::span<const tier::crypto::Byte> payload);
  // Advertise what the reports now confirm: re-sign our record if the set
  // differs from the one it carries.
  void adopt_observed_addresses();
  // Verify a peer's signed enc_keys announce (against the identity key it
  // authenticated with) and cache its encryption keys, so we can send it
  // encrypted messages. A failed verification is dropped.
  void handle_enc_keys(const tier::core::PeerId& from, const PeerId& sender_key,
                       std::span<const tier::crypto::Byte> payload);
  // Open a sealed application message and deliver it to the inbox. The sealed
  // layer authenticates the sender against `sender_key` and checks it is
  // addressed to us; a message that fails any check is dropped.
  void handle_sealed(const PeerId& sender_key,
                     std::span<const tier::crypto::Byte> payload);
  // --- client-to-client discovery (see docs/network.md) ---------------
  // Communicator side: verify and store a client's signed presence record.
  void handle_presence_register(std::span<const tier::crypto::Byte> payload,
                                std::uint64_t now_unix);
  // Communicator side: answer a lookup on `conn` with the stored record (or a
  // not-found marker).
  void handle_presence_lookup(ConnId conn,
                              std::span<const tier::crypto::Byte> payload,
                              std::uint64_t now_unix);
  // Resolver side: verify a returned record, cache the peer's keys/addresses,
  // and dial it so a queued message can flush.
  void handle_presence_result(std::span<const tier::crypto::Byte> payload,
                              std::chrono::steady_clock::time_point now);
  // Live communicator ids from the current membership (alive, communicator
  // role), used to compute rendezvous responsibility.
  [[nodiscard]] std::vector<tier::core::PeerId> live_communicators() const;
  // If this node is an edge client, (re)publish its presence record to the
  // communicators responsible for its id, dialing one if not yet connected.
  void register_presence(std::chrono::steady_clock::time_point now,
                         std::uint64_t now_unix);
  // Drive queued sends: flush any whose peer is now connected with known keys,
  // (re)issue a lookup or direct dial for the rest, and drop timed-out ones.
  void service_pending_sends(std::chrono::steady_clock::time_point now);
  // Seal and transmit one message to an already-connected peer whose keys are
  // known. Returns false if the peer is not currently reachable this way.
  bool deliver_sealed(const tier::core::PeerId& to, tier::msg::Suite suite,
                      std::span<const tier::crypto::Byte> plaintext);
  // Send already-framed application bytes (a kind tag + body) to a device: fast
  // path if connected with known keys, else queue for resolution. The public
  // send_message and the user fan-out both frame their payload and call this.
  SendResult send_framed(const tier::core::PeerId& to, tier::msg::Suite suite,
                         std::vector<tier::crypto::Byte> framed);
  // Dial the first dialable of `addresses` (rate-limited via dialed_), if not
  // already connected to `id`.
  void dial_addresses(const std::vector<std::string>& addresses,
                      std::chrono::steady_clock::time_point now);
  // --- multi-identity directory (see docs/messenger.md) ---------------
  // Communicator side: verify a device enrollment (its credential must bind the
  // connection's device id to the carried user key) and store it.
  void handle_user_register(const tier::core::PeerId& from_device,
                            std::span<const tier::crypto::Byte> payload,
                            std::uint64_t now_unix);
  // Communicator side: a device removes its own enrollment (it went offline).
  // Same credential check as register, then drop the (user, device) entry.
  void handle_user_deregister(const tier::core::PeerId& from_device,
                              std::span<const tier::crypto::Byte> payload,
                              std::uint64_t now_unix);
  // Communicator side: answer a user lookup on `conn` with the enrolled devices.
  void handle_user_lookup(ConnId conn,
                          std::span<const tier::crypto::Byte> payload,
                          std::uint64_t now_unix);
  // Sender side: on a user result from `from` (taken only from a communicator
  // responsible for the user; each device verified against the user key), fan
  // the queued message(s) for that user out to each returned device.
  void handle_user_result(const tier::core::PeerId& from,
                          std::span<const tier::crypto::Byte> payload,
                          std::chrono::steady_clock::time_point now);
  // Fan the queued message(s) for `user` out to each of `devices` (skipping the
  // local device and any already delivered to). Shared by handle_user_result
  // (devices from a communicator's reply) and the local-directory fast path in
  // service_user_sends used when this node is itself a responsible communicator.
  void deliver_resolved_user(const tier::core::PeerId& user,
                             const std::vector<tier::core::PeerId>& devices);
  // Enroll one identity (a hosted user or a delegated gateway client) with the
  // communicators responsible for `uid`, re-enrolling at once when that set
  // changed and otherwise on the refresh timer.
  void enroll_in_directory(const tier::core::PeerId& uid,
                           const tier::crypto::Ed25519PublicKey& pub,
                           const std::vector<tier::crypto::Byte>& credential,
                           std::vector<tier::core::PeerId>& enrolled_to,
                           std::chrono::steady_clock::time_point& next_register,
                           const std::vector<tier::core::PeerId>& comms,
                           std::chrono::steady_clock::time_point now,
                           std::uint64_t now_unix);
  // Node-to-node traffic on behalf of gateway clients (kinds client blob,
  // record request, record answer), arriving sealed from node `from`.
  void handle_client_app(tier::crypto::Byte kind, const tier::core::PeerId& from,
                         tier::crypto::ByteSpan body);
  // Expire record lookups nobody answered in time.
  void service_client_lookups(std::chrono::steady_clock::time_point now);
  // If a user identity is attached, (re)publish this device's enrollment to the
  // communicators responsible for the user id.
  void register_user(std::chrono::steady_clock::time_point now,
                     std::uint64_t now_unix);
  // Drive queued user-level sends: (re)issue a user lookup, drop timed-out ones.
  void service_user_sends(std::chrono::steady_clock::time_point now);
  // --- NAT hole punching (see docs/network.md, M-NAT) -----------------
  // Communicator side: relay a punch request to its target as a signal.
  void handle_hole_punch_request(ConnId conn, const tier::core::PeerId& from,
                                 std::span<const tier::crypto::Byte> payload);
  // Target side: dial the origin's candidates and, on an initiate, reply so the
  // origin dials ours too (coordinated simultaneous open).
  void handle_hole_punch_signal(ConnId conn, const tier::core::PeerId& from,
                                std::span<const tier::crypto::Byte> payload,
                                std::chrono::steady_clock::time_point now);
  // Our own candidate addresses (what we advertise), for a punch.
  [[nodiscard]] std::vector<std::string> self_candidates() const;
  // Ask the communicator responsible for `target` to coordinate a punch to it.
  void initiate_hole_punch(const tier::core::PeerId& target,
                           std::chrono::steady_clock::time_point now);
  // Relay fallback (see docs/network.md, M-NAT). Forward a relay frame to
  // its target when we are a communicator, or, when the frame is addressed to
  // us, open the carried sealed message as if it had arrived directly. One
  // handler serves both the forwarding hop and the terminal delivery.
  void handle_relay_data(const tier::core::PeerId& from,
                         std::span<const tier::crypto::Byte> payload);
  // Payments validator side: run the registered submit callback and, if it
  // returns a vote, send it back on `conn`; run the commit callback. Both are
  // no-ops when the corresponding callback is not registered.
  void handle_transfer_submit(ConnId conn, const tier::core::PeerId& from,
                              std::span<const tier::crypto::Byte> payload);
  void handle_transfer_vote(const tier::core::PeerId& from,
                            std::span<const tier::crypto::Byte> payload);
  void handle_transfer_commit(const tier::core::PeerId& from,
                              std::span<const tier::crypto::Byte> payload);
  void handle_shard_message(const tier::core::PeerId& from,
                            std::span<const tier::crypto::Byte> payload);
  // Seal `plaintext` to `to` and send it through a responsible communicator as a
  // relay frame, used when a direct connection and a hole punch both failed.
  // Best-effort: returns whether a relay frame was handed to a communicator.
  bool relay_sealed(const tier::core::PeerId& to, tier::msg::Suite suite,
                    std::span<const tier::crypto::Byte> plaintext);
  // Send a prebuilt relay frame to one responsible communicator for `to` that is
  // reachable over a shared address family (the shared tail of relay_sealed and
  // forward_client_sealed). The frame's ciphertext stays opaque to us.
  bool send_relay_frame(const tier::core::PeerId& to,
                        const std::vector<tier::crypto::Byte>& frame);
  // Dial known peers we have learned of but are not yet connected to, forming a
  // mesh out of transitive discovery.
  void autodial(std::chrono::steady_clock::time_point now);
  // Re-dial the bootstrap seeds we are not connected to while we hold fewer
  // backbone connections than the topology wants, with capped exponential
  // backoff and jitter, so a node that started before its seed, lost its
  // connections, or reattached to a peer that does not know the rest of the
  // network yet recovers without a restart or a manual bootstrap.
  void retry_seeds(std::chrono::steady_clock::time_point now);

  tier::crypto::NodeIdentity identity_;
  tier::core::PeerId self_id_;
  // Our configured roles: locally authoritative, never redefined by a gossiped
  // record (see reconcile_self). Version is likewise authoritative and always
  // tier::core::version().
  tier::core::RoleSet roles_;
  // The cluster this node joins; bound into each record's signature so a record
  // signed for one network cannot be replayed into another.
  std::string network_;
  tier::core::Membership membership_;
  Endpoint endpoint_;
  std::string self_address_;
  std::function<void(const tier::core::PeerInfo&)> on_change_;
  // Periodic full anti-entropy clock (Phase 3b backstop). Timely propagation is
  // driven by rumor-push on change; this full resync is the infrequent safety
  // net that heals anything a rumor missed.
  std::chrono::steady_clock::time_point last_full_sync_{};
  // How often that full resync runs (SwimConfig::full_sync_interval).
  std::chrono::milliseconds full_sync_interval_{30000};
  // Counted in verify_owner (const), hence mutable.
  mutable std::uint64_t signature_checks_ = 0;
  // Digests of signed record contents already verified (see verify_cached),
  // bounded FIFO: the set answers lookups, the deque evicts the oldest.
  std::set<tier::crypto::Digest256> verified_;
  std::deque<tier::crypto::Digest256> verified_order_;
  // Last time a stale record for an id was answered with our newer copy (see
  // pushback_due); entries older than the interval are pruned each poll.
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point>
      pushed_back_at_;
  // All pushbacks in the current one-second window (kMaxPushbacksPerSecond).
  std::chrono::steady_clock::time_point pushback_window_start_{};
  std::size_t pushbacks_in_window_ = 0;
  // Records changed this poll, flushed as a single rumor message to neighbors at
  // the end of poll() and then cleared.
  std::vector<tier::core::PeerInfo> rumor_queue_;
  // Peers that just dropped from an infrastructure role to plain client, mapped
  // to the time their demotion stops being gossiped network-wide. While present
  // and unexpired, the peer's (now client) record is included in gossip and
  // anti-entropy so the demotion reaches every node, not just the immediate
  // neighbor that received it; expired entries are pruned each poll. See
  // merge_message and demotion_active (docs/network.md, A6).
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point>
      demoted_until_;
  // Peer id -> live connection, rebuilt from the endpoint each poll; the failure
  // detector sends probes by peer id and this routes them.
  std::map<tier::core::PeerId, ConnId> conn_by_peer_;
  // Per peer id, the encryption keys it announced (enc_keys). Populated on
  // handshake; required to seal a message to that peer. Also filled from a
  // resolved presence record when reaching a peer we are not yet connected to.
  std::map<tier::core::PeerId, tier::msg::PeerEncKeys> peer_enc_keys_;
  // Devices attached out of band (gateway) that this node relays for. A relay
  // frame addressed to one is handed to on_relay_for_local_client_ verbatim.
  std::set<tier::core::PeerId> local_clients_;
  std::function<void(const tier::core::PeerId& device,
                     const tier::core::PeerId& src_key,
                     std::span<const tier::crypto::Byte> sealed)>
      on_relay_for_local_client_;
  // --- client-to-client discovery state (see docs/network.md) ---------
  // Communicator role only: the bounded store of client presence records.
  PresenceRegistry presence_registry_;
  // A message waiting for its peer to be reachable.
  struct PendingSend {
    tier::msg::Suite suite;
    std::vector<tier::crypto::Byte> plaintext;
    std::chrono::steady_clock::time_point deadline;
  };
  // Target peer id -> messages queued for it while discovery/connection is in
  // flight (send_message to an unconnected peer).
  std::map<tier::core::PeerId, std::vector<PendingSend>> pending_sends_;
  // Target peer id -> addresses learned from its resolved presence record, used
  // to dial it directly.
  std::map<tier::core::PeerId, std::vector<std::string>> resolved_addrs_;
  // Target peer id -> when we last sent a presence lookup for it, to rate-limit
  // repeated lookups while a resolution is pending.
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point>
      lookup_sent_;
  // When this (edge client) node may next publish its presence record.
  std::chrono::steady_clock::time_point next_presence_register_{};
  // Communicators this node last published its presence to. The responsible set
  // depends on the live communicator set, so it shifts as membership converges
  // or a communicator joins/leaves; a change must trigger an immediate re-publish
  // rather than waiting for the refresh timer.
  std::vector<tier::core::PeerId> presence_published_to_{};
  // --- multi-identity state (see docs/messenger.md) -------------------
  // User identities hosted on this device, keyed by user id. Each carries its
  // own self-issued device credential (this device signed by the user key) and
  // its own directory re-enrollment schedule. Added and removed at runtime; a
  // node may host zero, one, or many.
  struct LocalUser {
    tier::crypto::NodeIdentity identity;
    std::vector<tier::crypto::Byte> device_credential;
    std::chrono::steady_clock::time_point next_register{};
    // The responsible-communicator set this user was last enrolled against. When
    // it changes (membership converged, a communicator joined or left, so the
    // rendezvous shifted) we must re-enroll at once rather than wait out the
    // refresh interval - otherwise the entry sits on the wrong nodes and lookups
    // (which use the current set) miss it.
    std::vector<tier::core::PeerId> enrolled_to{};
    // Presence: a user is "online" (addressable) only while a client (messenger
    // or `tierctl stream`) is subscribed to it on this node. The daemon flips
    // this from the subscriber hub. Enrollment with the responsible
    // communicators is gated on it: an offline user is de-enrolled so lookups
    // (and therefore sends) see it as unreachable, instead of resolving to a
    // device with no live subscriber that would silently drop the message.
    bool present = false;
    // Set when presence drops to false: register_user owes the responsible
    // communicators a deregister (and a local directory removal) before it
    // stops refreshing. Cleared once that has been issued.
    bool deregister_pending = false;
  };
  std::map<tier::core::PeerId, LocalUser> users_;
  // Gateway clients delegated to this node (add_client_delegation), keyed by
  // user id. Enrolled like hosted users, but always (a client that is away is
  // still reachable here: the gateway queues for it).
  struct DelegatedClient {
    tier::crypto::Ed25519PublicKey pub{};
    std::vector<tier::crypto::Byte> credential;
    std::chrono::steady_clock::time_point next_register{};
    std::vector<tier::core::PeerId> enrolled_to{};
  };
  std::map<tier::core::PeerId, DelegatedClient> delegated_clients_;
  // Pending remote record lookups (lookup_client_record), keyed by user id.
  struct ClientRecordWait {
    std::vector<ClientRecordDone> done;
    std::chrono::steady_clock::time_point deadline;
  };
  std::map<tier::core::PeerId, ClientRecordWait> client_record_waits_;
  // Verified records fetched from other nodes, by user id, with fetch time.
  struct CachedClientRecord {
    std::vector<tier::crypto::Byte> record;
    std::chrono::steady_clock::time_point at;
  };
  std::map<tier::core::PeerId, CachedClientRecord> client_record_cache_;
  std::function<std::optional<std::vector<tier::crypto::Byte>>(
      const tier::crypto::Ed25519PublicKey&)>
      on_client_record_request_;
  // Communicator role only: user id -> enrolled device ids.
  UserDirectory user_directory_;
  // A user-level message waiting for the recipient user's devices to be
  // resolved. `from_user` is the local user it is sent on behalf of. The same
  // queue carries gateway-client traffic that needs the recipient's home node:
  // a client's sealed blob (`plaintext`, from `src_client`) or a record request
  // for `lookup_pub`.
  struct PendingUserSend {
    enum class Kind : std::uint8_t { user, client_blob, client_lookup };
    Kind kind = Kind::user;
    tier::core::PeerId src_client{};
    tier::crypto::Ed25519PublicKey lookup_pub{};
    tier::core::PeerId from_user{};
    tier::msg::Suite suite;
    std::vector<tier::crypto::Byte> plaintext;
    std::chrono::steady_clock::time_point deadline;
    // Devices this message has already been fanned out to. The user's device
    // set is resolved repeatedly (devices enroll asynchronously and a lookup
    // can land before a device has registered), so we deliver to each newly
    // seen device exactly once and keep the send alive until its deadline.
    std::set<tier::core::PeerId> delivered;
  };
  std::map<tier::core::PeerId, std::vector<PendingUserSend>> pending_user_sends_;
  // Target user id -> when we last sent a user lookup, to rate-limit lookups.
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point>
      user_lookup_sent_;
  // Presence cache for REMOTE users the app has asked about (query_user_presence).
  // Kept fresh by periodic directory lookups while interest lasts; dropped once
  // the app stops asking. A locally hosted user is never cached here (answered
  // from its own subscriber state).
  struct PresenceEntry {
    Presence state = Presence::unknown;
    std::chrono::steady_clock::time_point updated{};     // when `state` was set
    std::chrono::steady_clock::time_point last_query{};  // when the app last asked
    std::chrono::steady_clock::time_point last_lookup{}; // when we last looked up
    std::chrono::steady_clock::time_point last_online{}; // last time any replica reported online
  };
  std::map<tier::core::PeerId, PresenceEntry> presence_;
  // Issue directory lookups for watched remote users, refresh/expire the cache,
  // and drop users the app has stopped asking about.
  void service_presence(std::chrono::steady_clock::time_point now);
  // --- hole-punch state (see docs/network.md, M-NAT) ------------------
  // Target id -> earliest time to escalate a stuck direct dial to a hole punch
  // (set when we first resolve the peer's addresses), and -> when we last sent a
  // punch request for it (rate-limit).
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point> punch_grace_;
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point> punch_sent_;
  PunchGuard punch_guard_;
  AddressPacer address_pacer_;
  std::chrono::steady_clock::time_point last_punch_prune_{};
  // Target id -> earliest time to fall back to a relay through a communicator
  // when neither the direct dial nor the hole punch has connected (set when we
  // first initiate a punch). The floor under symmetric NAT / CGNAT.
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point> relay_after_;
  // Test-only: advertise an unreachable candidate so every punch to us fails
  // (see set_simulated_symmetric_nat).
  bool simulated_symmetric_nat_ = false;
  // Decrypted messages received and not yet drained by take_inbox().
  std::vector<ReceivedMessage> inbox_;
  std::function<void(const ReceivedMessage&)> on_message_received_;
  // Payments validator callbacks (owned-object layer); unset on a non-validator.
  std::function<std::optional<std::vector<tier::crypto::Byte>>(
      const tier::core::PeerId&, std::span<const tier::crypto::Byte>)>
      on_transfer_submit_;
  std::function<void(const tier::core::PeerId&,
                     std::span<const tier::crypto::Byte>)>
      on_transfer_commit_;
  // Client side: a validator's vote reply to a transfer_submit we sent.
  std::function<void(const tier::core::PeerId&,
                     std::span<const tier::crypto::Byte>)>
      on_transfer_vote_;
  // Shard traffic callback (stateful-module layer); unset unless the shard role
  // is held.
  std::function<void(const tier::core::PeerId&,
                     std::span<const tier::crypto::Byte>)>
      on_shard_message_;
  std::function<void(const tier::core::PeerId&, std::span<const tier::crypto::Byte>)>
      on_keeper_message_;
  std::function<void(const tier::core::PeerId&, std::span<const tier::crypto::Byte>)>
      on_client_blob_undelivered_;
  // Client blobs that timed out, handed to the hook after the queue walk.
  std::vector<std::pair<tier::core::PeerId, std::vector<tier::crypto::Byte>>> undelivered_;
  void flush_undelivered();
  // A gateway client's blob handed to a connection, kept until the peer's QUIC
  // stack acknowledges it (Endpoint::send's tag). If the connection dies first
  // (the peer's node stopped or crashed: we may write into a dead connection
  // until its idle timeout), the blob is sent again or kept by keepers.
  struct BlobInFlight {
    tier::core::PeerId to{};
    ConnId conn = 0;  // the connection it was handed to
    tier::msg::Suite suite{};
    std::vector<tier::crypto::Byte> plaintext;
  };
  std::map<std::uint64_t, BlobInFlight> blobs_in_flight_;
  std::uint64_t next_send_tag_ = 1;
  void service_send_outcomes();
  // [kAppKindClient][user][src][blob]: queue the blob for the undelivered hook.
  void note_undelivered_blob(const std::vector<tier::crypto::Byte>& plaintext);
  // Per reporting peer, where it observes us (observed_addr), see
  // AddressReport. Aged in poll (age_address_reports).
  std::map<tier::core::PeerId, AddressReport> observed_;
  // Per dialed "ip:port", when we last issued a connect, to rate-limit redials
  // and avoid a duplicate connection to a peer whose handshake is still pending.
  std::map<std::string, std::chrono::steady_clock::time_point> dialed_;
  // Bootstrap seed addresses kept for re-dialing (see retry_seeds), with per
  // seed backoff state: when it may next be attempted and how many attempts have
  // failed (to grow the delay).
  std::vector<std::string> seeds_;
  struct SeedRetry {
    std::chrono::steady_clock::time_point next{};
    unsigned attempts = 0;
  };
  std::map<std::string, SeedRetry> seed_retry_;
  std::mt19937 rng_;
  // This network's version policy; a gossiped peer outside it is not admitted
  // (see merge_message). Unconstrained by default.
  tier::core::VersionRange version_range_;
  tier::core::FailureDetector fd_;
  // Witness role only (enable_witness); empty otherwise.
  std::optional<WitnessProber> witness_;
};

}  // namespace tier::net
