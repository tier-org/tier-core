#include "tier/net/node.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <random>

#include "tier/core/control.hpp"
#include "tier/core/version.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/msg/presence.hpp"
#include "tier/msg/relay.hpp"
#include "tier/net/rendezvous.hpp"

#include "host_port.hpp"

namespace tier::net {
namespace {

using detail::split_host_port;

// Wall-clock unix seconds. Presence records carry an issue stamp and an expiry
// in wall-clock time (they are relayed and cached across nodes), unlike the
// steady_clock used for local timers.
std::uint64_t unix_now() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

// Presence record lifetime and how often an edge client republishes it (well
// before expiry, so a refresh always lands first). Also the per-target budget
// for resolving and the lookup re-issue interval.
constexpr auto kPresenceRegisterInterval = std::chrono::seconds(120);
constexpr auto kPendingSendTimeout = std::chrono::seconds(20);
constexpr auto kLookupRetryInterval = std::chrono::seconds(2);

// User-directory enrollment lifetime and republish cadence, and how long a
// self-issued device credential is valid. The credential is long-lived (the
// device holds the user key in the single-process case and re-issues on
// restart); the directory enrollment is a short presence LEASE.
//
// The lease is the correctness floor for "online": a host refreshes it every
// kUserRegisterInterval while the user has a live subscriber, and simply stops
// when it goes offline. A watcher therefore sees the user drop offline within at
// most kUserEnrollTtlSeconds even when the explicit de-enroll never lands - an
// old communicator that ignores user_deregister, a dropped frame, or the host
// node itself dying (a dead node sends no deregister). The de-enroll stays as a
// fast path that makes a clean close near-instant; the short TTL guarantees the
// slow path self-heals in seconds, not the 5 minutes a long registration took.
// The refresh is well under half the TTL so a single missed republish does not
// expire a still-online user.
constexpr std::uint64_t kUserEnrollTtlSeconds = 20;
constexpr auto kUserRegisterInterval = std::chrono::seconds(7);
// When some responsible communicator could not be reached this round (e.g. its
// connection is still forming, or it only just became responsible after a
// membership change), retry the enrollment/presence publish on this short
// cadence instead of waiting the full refresh interval - otherwise a freshly
// added user or node stays unreachable for up to the refresh interval. Shared
// by register_user and register_presence.
constexpr auto kRegisterRetry = std::chrono::seconds(2);
// Presence cache (sender side, for query_user_presence). A reading older than
// kPresenceTtl ages back to unknown; while the app keeps asking, a fresh lookup
// is issued no more often than kPresenceRefresh; a user the app has not asked
// about for kPresenceWatchIdle is dropped from the watch set. The TTL is kept
// short so a recipient that went offline stops showing as online quickly (it
// bounds how long a stale "online" reading, or a stale "offline" veto in
// send_as_user, survives); kPresenceRefresh still rate-limits the actual
// lookups, so a short TTL does not mean lookup spam.
constexpr auto kPresenceTtl = std::chrono::seconds(6);
constexpr auto kPresenceRefresh = std::chrono::seconds(2);
constexpr auto kPresenceWatchIdle = std::chrono::seconds(30);
constexpr std::uint64_t kDeviceCredentialTtlSeconds = 365ULL * 24 * 3600;

// Application-message kind, the first byte of the sealed transport plaintext.
// A node message is device-to-device with no user layer (unchanged behavior); a
// user message carries a user envelope (sender user, recipient user, inner).
// This framing is internal to the node: callers see only the inner payload.
constexpr tier::crypto::Byte kAppKindNode = 0x00;
constexpr tier::crypto::Byte kAppKindUser = 0x01;
// Gateway-client traffic between nodes (thin clients hold their own keys; the
// node only carries their sealed blobs and published records):
//   client        [dst device:32][src client key:32][sealed...]  -> dst's home
//   client_lookup [client pubkey:32]                              -> its home
//   client_record [client pubkey:32][record...]                  -> the asker
constexpr tier::crypto::Byte kAppKindClient = 0x02;
constexpr tier::crypto::Byte kAppKindClientLookup = 0x03;
constexpr tier::crypto::Byte kAppKindClientRecord = 0x04;
// The outer node-to-node suite for client traffic. The client blob inside is
// already end-to-end sealed under the client's own choice of suite.
constexpr tier::msg::Suite kClientCarrySuite = tier::msg::Suite::hybrid;
// How long a remote record lookup may take (directory lookup, dial the home
// node, ask, answer) before the asker is told "not found".
constexpr auto kClientLookupTimeout = std::chrono::seconds(8);
// How long a fetched record is reused before asking the home node again.
constexpr auto kClientRecordCacheTtl = std::chrono::minutes(10);

// Hole punch: how long to let a direct dial try before escalating to a
// coordinated punch, and how often to re-issue a punch request while a target
// stays unconnected (see docs/network.md, M-NAT).
constexpr auto kPunchGrace = std::chrono::seconds(3);
constexpr auto kPunchRetryInterval = std::chrono::seconds(3);

// Relay fallback: how long to keep trying a hole punch before routing a queued
// message through a communicator instead (see docs/network.md, M-NAT). The
// grace runs from the first punch attempt, so it covers a few punch retries -
// enough for an ordinary punch to land - before conceding that p2p is blocked
// (symmetric NAT / CGNAT) and relaying. The punch keeps retrying in parallel so
// a later success upgrades subsequent sends back to the direct path.
constexpr auto kRelayFallbackGrace = std::chrono::seconds(9);

// Minimum gap between dial attempts to the same address.
constexpr auto kDialRetry = std::chrono::seconds(2);

// Bounded backbone degree (docs/network.md, Phase 2). A backbone node holds a
// connection to its ring neighbors - this many in total (half successors, half
// predecessors by id), even rather than odd so the neighbor relation is
// symmetric. When the backbone is this small or smaller the window covers
// everyone and the graph is a full mesh, matching the pre-Phase-2 behavior.
constexpr std::size_t kBackboneDegree = 8;

// How many backbone entry points an edge (client) node dials for redundancy.
constexpr std::size_t kClientFanout = 3;

// How long a demotion (an infrastructure role dropping to plain client) keeps
// being gossiped network-wide (docs/network.md, A6). The scoping filter would
// otherwise stop forwarding the record the moment it becomes a client, so the
// revocation would reach only the owner's immediate neighbor. Holding it in
// anti-entropy for a window comfortably larger than convergence (several
// rounds of the full sync, SwimConfig::full_sync_interval, 30 s by default) lets
// the demotion reach every node and heals a dropped rumor. Assumes a node is
// not partitioned away for longer than this window across a role downgrade; a
// longer outage falls back to the record going client-local.
constexpr auto kDemotionGossipWindow = std::chrono::minutes(5);
// Bound of the verified-signature cache (Node::verify_cached). A record version
// is ~200 bytes of signed content; a few thousand covers several versions of
// every peer a node holds, for 32 bytes each.
constexpr std::size_t kVerifiedCacheSize = 8192;
// Minimum spacing of pushbacks of our newer copy of a record per id
// (Node::pushback_due). The first pushback always goes out; a sender that
// missed it gets the record again from the periodic full sync.
constexpr auto kPushbackInterval = std::chrono::seconds(1);
// And at most this many pushbacks a second in all: each one goes to every
// neighbor, so a peer replaying stale records for many ids (valid old
// signatures cost it nothing) must not turn one message into a broadcast per
// id. What is not pushed back now converges by the periodic full sync.
constexpr std::size_t kMaxPushbacksPerSecond = 32;

// Split a dialable "ip:port" (IPv6 bracketed as "[::1]:443") into host and
// port. Returns std::nullopt on anything malformed - these strings arrive over
// gossip and are untrusted.
// Addresses we never dial: unset, or a wildcard a peer has not yet corrected.
bool is_dialable(const std::string& addr) {
  // A real dial string starts with a host: an IPv4 digit or a bracketed "[".
  // Anything starting with ':' has no host - ":port" (empty bind) or ":::port"
  // (the "::" wildcard glued to a port) - and is never a reachable address.
  if (addr.empty() || addr.front() == ':') {
    return false;
  }
  return addr.rfind("0.0.0.0:", 0) != 0 && addr.rfind("[::]:", 0) != 0;
}

// An IPv6 "ip:port" is bracketed ("[::1]:443"); anything else is treated as
// IPv4. Used only to order dial candidates (prefer IPv6), never for parsing.
bool is_ipv6(const std::string& addr) {
  return !addr.empty() && addr.front() == '[';
}

// Seed a node's own incarnation from the wall clock (microseconds since the
// epoch) rather than a fixed 1, so a restarted node always re-enters the mesh
// with an incarnation above any record a peer still remembers from a previous
// run. Its fresh record (new role, version, addresses) then supersedes the
// stale one by the normal merge rule - crucial when the stale record is a
// scoped-out edge (client) record that would never be gossiped back for the
// owner to refute (docs/network.md). Assumes the clock does not move backward
// across a restart (NTP-synced hosts); microsecond resolution makes a
// same-tick restart effectively impossible, and reconcile_self remains the
// fallback if a stale record ever still outranks us.
std::uint64_t startup_incarnation() {
  const auto since_epoch =
      std::chrono::system_clock::now().time_since_epoch();
  const auto micros =
      std::chrono::duration_cast<std::chrono::microseconds>(since_epoch).count();
  return micros > 0 ? static_cast<std::uint64_t>(micros) : 1;
}


// seal() that reports instead of throwing: a peer's keys are validated when they
// are accepted (tier::msg::enc_keys_valid), so a throw here means an oversized
// plaintext or a backend failure. Either way the message is not sent; it must
// never take the node down.
std::optional<std::vector<tier::crypto::Byte>> try_seal(
    const tier::crypto::NodeIdentity& self, std::string_view network,
    tier::msg::Suite suite, const tier::msg::Recipient& recipient,
    std::span<const tier::crypto::Byte> plaintext) {
  try {
    return tier::msg::seal(self, network, suite, recipient, plaintext);
  } catch (const std::exception& e) {
    std::fprintf(stderr, "node: cannot seal a message to %02x%02x%02x%02x: %s\n",
                 recipient.id[0], recipient.id[1], recipient.id[2], recipient.id[3],
                 e.what());
    return std::nullopt;
  }
}

}  // namespace

Node::Node(tier::crypto::NodeIdentity identity, tier::core::RoleSet roles,
           const std::string& ip, std::uint16_t port,
           tier::core::SwimConfig swim, std::string network,
           tier::core::VersionRange version_range)
    : identity_(std::move(identity)),
      self_id_(tier::crypto::sha256(identity_.public_key())),
      roles_(roles),
      network_(std::move(network)),
      endpoint_(identity_, ip, port, network_),
      rng_(std::random_device{}()),
      version_range_(std::move(version_range)),
      fd_(self_id_, membership_, swim,
          [this](const tier::core::PeerId& to,
                 const std::vector<std::uint8_t>& msg) {
            const auto it = conn_by_peer_.find(to);
            if (it != conn_by_peer_.end()) {
              endpoint_.send(it->second, msg);
            }
          }) {
  self_address_ = ip + ":" + std::to_string(endpoint_.local_port());

  // Our own record must never be evicted when the table is full (A3 budget).
  membership_.set_pinned(self_id_);

  tier::core::PeerInfo me;
  me.id = self_id_;
  // Advertise a bind address only if it is concrete. On a wildcard bind ("::"
  // or "0.0.0.0") self_address_ is not a reachable address, so start with an
  // empty set and adopt the real one once a peer reports it (handle_observed).
  if (is_dialable(self_address_)) {
    me.addresses = {self_address_};
  }
  me.roles = roles;
  me.version = std::string(tier::core::version());
  me.incarnation = startup_incarnation();
  me.liveness = tier::core::Liveness::alive;
  seal_self(me);
  membership_.apply(me);

  // The failure detector refutes a suspicion of ourselves by raising our own
  // incarnation; that changes an owner-signed field, so it must re-seal the
  // record. Hand it a sealer rather than teach core about crypto.
  fd_.set_self_sealer([this](const tier::core::PeerInfo& p) {
    tier::core::PeerInfo sealed = p;
    // Roles and version are locally authoritative: re-stamp them so a refutation
    // can never re-sign a role a stale gossiped record briefly put on us.
    sealed.roles = roles_;
    sealed.version = std::string(tier::core::version());
    seal_self(sealed);
    return sealed;
  });
  // A suspect or dead mark the detector writes (or its refutation of a
  // suspicion of us) goes out as a rumor at once, like a change learned from
  // gossip: the accused peer must hear it within the suspicion timeout to
  // refute it, far sooner than the next full sync.
  fd_.set_on_update([this](const tier::core::PeerInfo& p) {
    queue_rumor(p);
    if (on_change_) {
      on_change_(p);
    }
  });
  full_sync_interval_ = swim.full_sync_interval;

  endpoint_.on_handshake([this](ConnId conn, bool, const PeerId&) {
    push_membership(conn);
    // Tell the peer where we see it: it binds a wildcard and otherwise cannot
    // learn its own reachable address.
    if (const auto addr = endpoint_.remote_address(conn)) {
      endpoint_.send(conn, tier::core::encode_observed_addr(*addr));
    }
    // Announce our encryption keys so the peer can send us sealed messages.
    endpoint_.send(conn, tier::msg::make_enc_keys_announce(identity_, network_));
  });
  endpoint_.on_message([this](ConnId conn, const PeerId& key,
                              std::span<const tier::crypto::Byte> payload) {
    const tier::core::PeerId from = tier::crypto::sha256(key);
    const auto ctype = tier::core::peek_control_type(payload);
    if (ctype == tier::core::ControlType::observed_addr) {
      handle_observed(from, conn, payload);
      return;
    }
    if (ctype == tier::core::ControlType::enc_keys) {
      handle_enc_keys(from, key, payload);
      return;
    }
    if (ctype == tier::core::ControlType::app_sealed) {
      handle_sealed(key, payload);
      return;
    }
    if (ctype == tier::core::ControlType::presence_register) {
      handle_presence_register(payload, unix_now());
      return;
    }
    if (ctype == tier::core::ControlType::presence_lookup) {
      handle_presence_lookup(conn, payload, unix_now());
      return;
    }
    if (ctype == tier::core::ControlType::presence_result) {
      handle_presence_result(payload, std::chrono::steady_clock::now());
      return;
    }
    if (ctype == tier::core::ControlType::user_register) {
      handle_user_register(from, payload, unix_now());
      return;
    }
    if (ctype == tier::core::ControlType::user_deregister) {
      handle_user_deregister(from, payload, unix_now());
      return;
    }
    if (ctype == tier::core::ControlType::user_lookup) {
      handle_user_lookup(conn, payload, unix_now());
      return;
    }
    if (ctype == tier::core::ControlType::user_result) {
      handle_user_result(from, payload, std::chrono::steady_clock::now());
      return;
    }
    if (ctype == tier::core::ControlType::hole_punch_request) {
      handle_hole_punch_request(conn, from, payload);
      return;
    }
    if (ctype == tier::core::ControlType::hole_punch_signal) {
      handle_hole_punch_signal(conn, from, payload, std::chrono::steady_clock::now());
      return;
    }
    if (ctype == tier::core::ControlType::relay_data) {
      handle_relay_data(from, payload);
      return;
    }
    if (ctype == tier::core::ControlType::transfer_submit) {
      handle_transfer_submit(conn, from, payload);
      return;
    }
    if (ctype == tier::core::ControlType::transfer_vote) {
      handle_transfer_vote(from, payload);
      return;
    }
    if (ctype == tier::core::ControlType::transfer_commit) {
      handle_transfer_commit(from, payload);
      return;
    }
    if (ctype == tier::core::ControlType::shard_message) {
      handle_shard_message(from, payload);
      return;
    }
    if (ctype == tier::core::ControlType::keeper_message) {
      if (on_keeper_message_) {
        on_keeper_message_(from, payload);
      }
      return;
    }
    if (fd_.handle(std::chrono::steady_clock::now(), from, payload)) {
      return;  // consumed as a SWIM probe message
    }
    merge_message(payload);
  });
}

std::uint16_t Node::local_port() const noexcept { return endpoint_.local_port(); }

const tier::core::PeerId& Node::peer_id() const noexcept { return self_id_; }

const std::string& Node::network() const noexcept { return network_; }

const tier::core::Membership& Node::membership() const noexcept {
  return membership_;
}

void Node::connect(const std::string& ip, std::uint16_t port) {
  endpoint_.connect(ip, port);
  // Record it so autodial does not open a second connection to the same peer
  // while this handshake is still in flight.
  dialed_[ip + ":" + std::to_string(port)] = std::chrono::steady_clock::now();
}

void Node::bootstrap(const std::vector<std::string>& seeds) {
  const auto now = std::chrono::steady_clock::now();
  // Keep the seed list for re-dialing: autodial only walks the membership, so a
  // seed that never completed a handshake leaves no entry to retry from. The
  // backoff clock starts after this first attempt (retry_seeds grows it).
  seeds_ = seeds;
  for (const std::string& addr : seeds_) {
    if (is_dialable(addr)) {
      seed_retry_[addr];  // default: next=now-epoch (eligible), attempts=0
    }
  }
  const auto self = membership_.find(self_id_);
  for (const std::string& addr : seeds) {
    if (!is_dialable(addr)) {
      continue;
    }
    // Do not dial ourselves. We only know our own address if we were bound to a
    // concrete IP (self_address_) or have already adopted advertised ones; on a
    // wildcard bind neither matches our public address yet, so a self-dial is
    // still possible here and is dropped later by the self guard in poll().
    if (addr == self_address_) {
      continue;
    }
    if (self.has_value()) {
      // Guarded by has_value() above; the checker loses the guard across the
      // loop's earlier continue branches, so suppress its false positive here.
      const auto& self_addrs =
          self->addresses;  // NOLINT(bugprone-unchecked-optional-access)
      if (std::find(self_addrs.begin(), self_addrs.end(), addr) !=
          self_addrs.end()) {
        continue;
      }
    }
    const auto hp = split_host_port(addr);
    if (!hp) {
      continue;
    }
    try {
      endpoint_.connect(hp->first, hp->second);
    } catch (const std::exception&) {
      continue;  // an unroutable seed must not take us down
    }
    // Key the backoff by the canonical bracketed address so a seed we later
    // learn over gossip is not immediately redialed by autodial.
    dialed_[addr] = now;
    // First attempt made: arm the seed retry clock so retry_seeds waits a
    // backoff before trying this seed again.
    if (const auto it = seed_retry_.find(addr); it != seed_retry_.end()) {
      it->second.attempts = 1;
      it->second.next = now + std::chrono::seconds(1);
    }
  }
}

std::vector<tier::core::PeerId> Node::connected_peers() const {
  std::vector<tier::core::PeerId> ids;
  ids.reserve(conn_by_peer_.size());
  for (const auto& [id, conn] : conn_by_peer_) {
    ids.push_back(id);
  }
  return ids;
}

void Node::on_membership_change(
    std::function<void(const tier::core::PeerInfo&)> cb) {
  on_change_ = std::move(cb);
}

void Node::poll(int timeout_ms) {
  endpoint_.poll(timeout_ms);

  // Refresh the peer->connection routing and the neighbor set from the live
  // connections; reaped connections drop out here on their own.
  conn_by_peer_.clear();
  std::vector<tier::core::PeerId> neighbors;
  for (const auto& [conn, key] : endpoint_.connections()) {
    const tier::core::PeerId id = tier::crypto::sha256(key);
    // Never route to or treat ourselves as a neighbor. A node that is itself a
    // seed can dial its own public address before it knows that address is its
    // own; drop any such self-connection here rather than probe or gossip to it.
    if (id == self_id_) {
      continue;
    }
    conn_by_peer_[id] = conn;
    neighbors.push_back(id);
  }
  service_send_outcomes();  // after the refresh: a dead connection is gone

  const auto now = std::chrono::steady_clock::now();
  if (!observed_.empty()) {
    const std::set<tier::core::PeerId> live(neighbors.begin(), neighbors.end());
    if (age_address_reports(observed_, live, now)) {
      adopt_observed_addresses();  // a reporter came or went: the set may move
    }
  }
  if (now - last_punch_prune_ >= std::chrono::seconds(1)) {
    last_punch_prune_ = now;
    punch_guard_.prune(now);
    std::erase_if(dialed_, [&](const auto& e) { return now - e.second >= kDialedTtl; });
  }
  if (address_pacer_.owed_due(now)) {
    adopt_observed_addresses();
  }
  autodial(now);
  fd_.tick(now, neighbors);

  // Witness role: hand completed probes to the prober, then let it refresh its
  // targets and start the rounds that are due.
  if (witness_) {
    const std::uint64_t wnow = unix_now();
    for (const auto& r : endpoint_.take_probe_results()) {
      witness_->on_outcome(wnow, r.conn, tier::crypto::sha256(r.peer),
                           r.handshake, r.rtt);
    }
    witness_->tick(now, wnow, [this] { return membership_.snapshot(); });
  }

  // Client-to-client discovery (docs/network.md): publish our presence (if
  // an edge client), drive queued sends toward resolution/flush, and age out
  // expired registry entries (a no-op unless we are a communicator).
  const std::uint64_t unow = unix_now();
  register_presence(now, unow);
  service_pending_sends(now);
  presence_registry_.prune(unow);
  // Multi-identity (docs/messenger.md): publish our user enrollment, drive
  // queued user-level sends, and age out the user directory (a no-op unless we
  // are a communicator).
  register_user(now, unow);
  service_user_sends(now);
  flush_undelivered();  // client blobs that timed out in either queue
  service_client_lookups(now);
  service_presence(now);
  user_directory_.prune(unow);

  // Expire demotion-propagation windows: once elapsed, a demoted peer's client
  // record falls back to local scope like any other client (docs/network.md,
  // A6). By now the network has converged on the demotion.
  for (auto it = demoted_until_.begin(); it != demoted_until_.end();) {
    if (now >= it->second) {
      it = demoted_until_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = pushed_back_at_.begin(); it != pushed_back_at_.end();) {
    if (now - it->second >= kPushbackInterval) {
      it = pushed_back_at_.erase(it);
    } else {
      ++it;
    }
  }

  // Dissemination (docs/network.md, Phase 3b). Timely propagation is driven by
  // rumor-push: records changed during this poll (new peers, incarnation bumps,
  // liveness and address changes the detector (set_on_update) or merge
  // produced) are flushed now
  // as one small message to every neighbor. Each node forwards a given version
  // once (apply() reports only genuinely newer records), so a change floods the
  // backbone in O(log N) rounds without resending the whole table every tick.
  // Several versions of one record may have been queued during this poll (a
  // liveness change, then a refutation); only the newest is worth sending, so
  // the batch is collapsed to one record per peer first.
  if (!rumor_queue_.empty()) {
    for (const auto& msg : tier::core::encode_membership_messages(
             tier::core::latest_per_id(std::move(rumor_queue_)))) {
      endpoint_.broadcast(msg);
    }
    rumor_queue_.clear();
  }

  // Periodic full anti-entropy: the infrequent backstop that heals anything a
  // rumor missed (a peer that was unreachable during the flood). Every
  // full_sync_interval_ the propagated (backbone + self) records go to ONE
  // random backbone neighbor, not to every connection: each node still gets a
  // full table about once an interval from its neighbors, at a cost that does
  // not grow with the number of connections. Edge clients are not sent it: a
  // client gets the table on connect (push_membership) and changes as rumors,
  // and a lost connection is re-established with a fresh push. Edge-client
  // records stay local to the backbone they attach to. A snapshot too large for
  // one frame is split into several self-contained messages.
  if (now - last_full_sync_ >= full_sync_interval_) {
    std::vector<ConnId> backbone;
    for (const auto& [conn, key] : endpoint_.connections()) {
      const auto peer = membership_.find(tier::crypto::sha256(key));
      if (peer && peer->id != self_id_ &&
          tier::core::is_infrastructure(peer->roles)) {
        backbone.push_back(conn);
      }
    }
    if (!backbone.empty()) {
      std::uniform_int_distribution<std::size_t> pick(0, backbone.size() - 1);
      const ConnId to = backbone[pick(rng_)];
      for (const auto& msg :
           tier::core::encode_membership_messages(gossip_records())) {
        endpoint_.send(to, msg);
      }
    }
    last_full_sync_ = now;
  }
}

void Node::enable_witness(WitnessProber::Options options) {
  WitnessProber::Transport transport;
  transport.dial = [this](const std::string& ip,
                          std::uint16_t port) -> std::optional<ConnId> {
    return endpoint_.probe(ip, port);
  };
  transport.abandon = [this](ConnId conn) { endpoint_.close(conn); };
  witness_.emplace(self_id_, options, std::move(transport));
}

const WitnessProber* Node::witness() const noexcept {
  return witness_ ? &*witness_ : nullptr;
}

void Node::push_membership(ConnId conn) {
  // Initial sync to a freshly connected peer: the propagated (backbone + self)
  // records, so a joiner converges immediately without waiting for the periodic
  // anti-entropy.
  for (const auto& msg :
       tier::core::encode_membership_messages(gossip_records())) {
    endpoint_.send(conn, msg);
  }
}

bool Node::should_propagate(const tier::core::PeerInfo& p) const noexcept {
  return tier::core::is_infrastructure(p.roles) || p.id == self_id_;
}

std::vector<tier::core::PeerInfo> Node::gossip_records() const {
  std::vector<tier::core::PeerInfo> out;
  const auto now = std::chrono::steady_clock::now();
  for (const auto& p : membership_.snapshot()) {
    // Propagate by role (backbone + self), plus any record inside its
    // demotion-propagation window so a just-revoked infrastructure status
    // reaches the whole network, not only the owner's neighbor (A6).
    if (should_propagate(p) || demotion_active(p.id, now)) {
      out.push_back(p);
    }
  }
  return out;
}

void Node::queue_rumor(const tier::core::PeerInfo& p) {
  if (should_propagate(p)) {
    rumor_queue_.push_back(p);
  }
}

bool Node::demotion_active(
    const tier::core::PeerId& id,
    std::chrono::steady_clock::time_point now) const {
  const auto it = demoted_until_.find(id);
  return it != demoted_until_.end() && now < it->second;
}

void Node::merge_message(std::span<const tier::crypto::Byte> payload) {
  const auto decoded = tier::core::decode_membership_message(payload);
  if (!decoded) {
    return;
  }
  for (const tier::core::PeerInfo& peer : *decoded) {
    // Authenticity first: a record is trusted only if it carries the owner's
    // public key (hashing to its id) and a valid signature over the owner's
    // fields for this network. This is the security boundary - a peer that
    // relays membership cannot forge another peer's roles, version, addresses or
    // incarnation, including the receiver's own record. An unverifiable record
    // is dropped, never merged. A record identical in its signed content to
    // the one we hold, or to any version verified recently, is not checked
    // again (see already_verified and verify_cached).
    if (!already_verified(peer) && !verify_cached(peer)) {
      continue;
    }
    // Our own record is never merged from gossip: a relayed copy (necessarily
    // signed by this key, since verify_owner dropped any forgery) may be stale -
    // an old role or incarnation from before a restart. Reconcile it against our
    // authoritative local state instead.
    if (peer.id == self_id_) {
      reconcile_self(peer);
      continue;
    }
    // Network version policy: do not admit a peer whose advertised version is
    // outside this network's window (an unconstrained range admits all; an
    // unknown/old version is admitted leniently). This gates membership only;
    // it is cooperative governance, not a security boundary.
    if (!tier::core::version_admitted(version_range_, peer.version)) {
      continue;
    }
    // Capture the prior record before applying, so a role transition can be
    // detected: a peer dropping from an infrastructure role to plain client is
    // a demotion whose propagation the scoping filter would otherwise suppress.
    const auto prev = membership_.find(peer.id);
    if (membership_.apply(peer)) {
      const bool was_infra =
          prev.has_value() && tier::core::is_infrastructure(prev->roles);
      const bool now_infra = tier::core::is_infrastructure(peer.roles);
      if (was_infra && !now_infra) {
        // Demotion (A6): the new record is a client and would not be gossiped by
        // role, but the revocation of the peer's former backbone status must
        // reach the whole network. Force this one forward and keep it in
        // anti-entropy for a bounded window (see gossip_records / demotion_active
        // and kDemotionGossipWindow).
        demoted_until_[peer.id] =
            std::chrono::steady_clock::now() + kDemotionGossipWindow;
        rumor_queue_.push_back(peer);
      } else {
        queue_rumor(peer);  // novel/newer: forward it once to our neighbors
      }
      if (on_change_) {
        on_change_(peer);
      }
    } else {
      // apply() rejected the incoming record as not newer than what we hold. If
      // we actually hold a strictly newer record for this id, push ours back so
      // the sender (and, via rumor, the rest of the network) converges onto it.
      // This is what carries a demotion's revocation to a node that never
      // witnessed the infrastructure->client transition (A6 remainder): a node
      // that learned the fresh client record first, then receives a stale
      // infrastructure announcement, re-gossips the client record instead of
      // silently dropping the stale one and leaving the sender to keep dialing a
      // now-demoted peer as backbone.
      const auto cur = membership_.find(peer.id);
      if (cur && cur->incarnation > peer.incarnation &&
          pushback_due(peer.id, std::chrono::steady_clock::now())) {
        const bool peer_infra = tier::core::is_infrastructure(peer.roles);
        const bool cur_infra = tier::core::is_infrastructure(cur->roles);
        if (peer_infra && !cur_infra) {
          // The stale record still asserts the backbone status our newer record
          // revokes: propagate the revocation network-wide for the demotion
          // window, exactly as the node that witnessed the transition does.
          demoted_until_[peer.id] =
              std::chrono::steady_clock::now() + kDemotionGossipWindow;
          rumor_queue_.push_back(*cur);
        } else {
          // Otherwise ours propagates by the normal scoping rule (a backbone
          // record is re-gossiped; a client record stays local, which is fine -
          // a client is only ever held by the backbone it attaches to).
          queue_rumor(*cur);
        }
      }
    }
  }
}

void Node::reconcile_self(const tier::core::PeerInfo& relayed) {
  const auto self = membership_.find(self_id_);
  if (!self) {
    return;  // self is seeded at construction and never removed
  }
  // Can the relayed record win over ours anywhere it is gossiped? Only if its
  // incarnation is at least ours. And does it actually disagree with what we
  // authoritatively assert? A plain echo of our current record (same fields,
  // same incarnation, alive) must not trigger a refutation, or every gossip
  // round would ratchet our incarnation upward forever.
  const bool could_supersede = relayed.incarnation >= self->incarnation;
  const bool differs = relayed.roles != roles_ ||
                       relayed.version != tier::core::version() ||
                       relayed.addresses != self->addresses ||
                       relayed.incarnation != self->incarnation ||
                       relayed.liveness != tier::core::Liveness::alive;
  if (!could_supersede || !differs) {
    return;
  }
  // Refute: re-assert our authoritative record at an incarnation above the stale
  // one. Roles and version come from local config, addresses from what we have
  // learned so far (observed_addr re-confirms them); the relayed record dictates
  // none of it.
  tier::core::PeerInfo me = *self;
  me.roles = roles_;
  me.version = std::string(tier::core::version());
  me.liveness = tier::core::Liveness::alive;
  // Saturate at the ceiling rather than wrap to zero (which would lose to the
  // stale record); unreachable in practice, defined at the edge.
  me.incarnation =
      relayed.incarnation == UINT64_MAX ? UINT64_MAX : relayed.incarnation + 1;
  seal_self(me);
  if (membership_.apply(me)) {
    queue_rumor(me);
    if (on_change_) {
      on_change_(me);
    }
  }
}

void Node::seal_self(tier::core::PeerInfo& me) const {
  const auto& pk = identity_.public_key();
  std::copy(pk.begin(), pk.end(), me.public_key.begin());
  me.signature =
      identity_.signer().sign(tier::core::membership_signing_payload(network_, me));
}

bool Node::already_verified(const tier::core::PeerInfo& p) const {
  if (p.signature.empty()) {
    return false;  // unsigned: never trusted, whatever we hold
  }
  const auto known = membership_.find(p.id);
  if (!known || known->public_key != p.public_key ||
      known->signature != p.signature) {
    return false;
  }
  // Same key and signature: the signed fields must match too. Compare the exact
  // bytes the signature covers, so no field can slip through.
  return tier::core::membership_signing_payload(network_, *known) ==
         tier::core::membership_signing_payload(network_, p);
}

bool Node::verify_owner(const tier::core::PeerInfo& p,
                        std::span<const std::uint8_t> payload) const {
  ++signature_checks_;
  // The id must be the hash of the key the record carries, or the key is not
  // the owner's and the signature below would be meaningless.
  const tier::core::PeerId derived = tier::crypto::sha256(p.public_key);
  if (derived != p.id) {
    return false;
  }
  const tier::crypto::Ed25519Verifier verifier(p.public_key);
  return verifier.verify(payload, p.signature);
}

bool Node::verify_cached(const tier::core::PeerInfo& p) {
  if (p.signature.empty()) {
    return false;  // unsigned: never trusted
  }
  // The payload covers id, key and every owner-signed field; digesting it with
  // the signature identifies exactly one signed content, so a hit means this
  // very content passed verify_owner before (id/key binding included).
  const auto payload = tier::core::membership_signing_payload(network_, p);
  std::vector<std::uint8_t> keyed(payload.begin(), payload.end());
  keyed.insert(keyed.end(), p.signature.begin(), p.signature.end());
  const tier::crypto::Digest256 digest = tier::crypto::sha256(keyed);
  if (verified_.count(digest) != 0) {
    return true;
  }
  if (!verify_owner(p, payload)) {
    return false;  // never cached: a forgery is checked (and dropped) each time
  }
  verified_.insert(digest);
  verified_order_.push_back(digest);
  if (verified_order_.size() > kVerifiedCacheSize) {
    verified_.erase(verified_order_.front());
    verified_order_.pop_front();
  }
  return true;
}

bool Node::pushback_due(const tier::core::PeerId& id,
                        std::chrono::steady_clock::time_point now) {
  if (now - pushback_window_start_ >= std::chrono::seconds(1)) {
    pushback_window_start_ = now;
    pushbacks_in_window_ = 0;
  }
  if (pushbacks_in_window_ >= kMaxPushbacksPerSecond) {
    return false;
  }
  const auto it = pushed_back_at_.find(id);
  if (it != pushed_back_at_.end() && now - it->second < kPushbackInterval) {
    return false;
  }
  pushed_back_at_[id] = now;
  ++pushbacks_in_window_;
  return true;
}

std::optional<std::string> Node::address_network(const std::string& addr) {
  const auto hp = split_host_port(addr);
  if (!hp) {
    return std::nullopt;
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::array<unsigned char, 16> raw{};
  std::string out;
  if (inet_pton(AF_INET, hp->first.c_str(), raw.data()) == 1) {
    out = "4:";
    for (std::size_t i = 0; i < 3; ++i) {  // the /24
      out += kHex[raw[i] >> 4U];
      out += kHex[raw[i] & 0x0FU];
    }
    return out;
  }
  if (inet_pton(AF_INET6, hp->first.c_str(), raw.data()) == 1) {
    out = "6:";
    for (std::size_t i = 0; i < 6; ++i) {  // the /48
      out += kHex[raw[i] >> 4U];
      out += kHex[raw[i] & 0x0FU];
    }
    return out;
  }
  return std::nullopt;
}

std::vector<std::string> Node::advertised_addresses(
    const std::map<tier::core::PeerId, AddressReport>& reports,
    const std::string& bind) {
  std::vector<std::string> out;
  for (const bool v6 : {false, true}) {
    const auto pick = [v6](const AddressReport& r) -> const std::string& {
      return v6 ? r.v6 : r.v4;
    };
    // Live reports decide while a live peer reports this family; the kept
    // reports of gone peers only stand in when none does.
    bool any_live = false;
    for (const auto& [peer, r] : reports) {
      if (!r.gone_since && !pick(r).empty()) {
        any_live = true;
        break;
      }
    }
    // Per network, how many of its peers report each address.
    std::map<std::string, std::map<std::string, std::size_t>> by_network;
    for (const auto& [peer, r] : reports) {
      if (r.gone_since.has_value() == any_live || pick(r).empty()) {
        continue;
      }
      ++by_network[v6 ? r.v6_network : r.v4_network][pick(r)];
    }
    // Each network backs one address: the one most of its peers report (the
    // smaller string on a tie). Many ids in one network naming many addresses
    // still back only one.
    std::map<std::string, std::size_t> tally;
    for (const auto& [net, counts] : by_network) {
      const auto top = std::max_element(
          counts.begin(), counts.end(),
          [](const auto& x, const auto& y) { return x.second < y.second; });
      ++tally[top->first];
    }
    std::size_t best = 0;
    for (const auto& [addr, n] : tally) {
      best = std::max(best, n);
    }
    const std::size_t threshold =
        best >= kAddressConfirmations ? kAddressConfirmations : 1;
    std::vector<std::pair<std::size_t, std::string>> ranked;
    for (const auto& [addr, n] : tally) {
      if (n >= threshold && addr != bind) {
        ranked.emplace_back(n, addr);
      }
    }
    // Most-confirmed first; the address string only breaks ties.
    std::sort(ranked.begin(), ranked.end(), [](const auto& x, const auto& y) {
      return x.first != y.first ? x.first > y.first : x.second < y.second;
    });
    std::vector<std::string> family;
    if (is_dialable(bind) && is_ipv6(bind) == v6) {
      family.push_back(bind);
    }
    for (auto& [n, addr] : ranked) {
      if (family.size() >= kAddressesPerFamily) {
        break;
      }
      family.push_back(std::move(addr));
    }
    out.insert(out.end(), family.begin(), family.end());
  }
  return out;
}

bool Node::age_address_reports(std::map<tier::core::PeerId, AddressReport>& reports,
                               const std::set<tier::core::PeerId>& connected,
                               std::chrono::steady_clock::time_point now) {
  bool changed = false;
  std::size_t gone = 0;
  for (auto it = reports.begin(); it != reports.end();) {
    AddressReport& r = it->second;
    if (connected.count(it->first) != 0) {
      changed = changed || r.gone_since.has_value();
      r.gone_since.reset();
    } else if (!r.gone_since) {
      r.gone_since = now;
      changed = true;
    } else if (now - *r.gone_since >= kAddressReportTtl) {
      it = reports.erase(it);
      changed = true;
      continue;
    }
    if (r.gone_since) {
      ++gone;
    }
    ++it;
  }
  while (gone > kMaxGoneAddressReports) {
    auto oldest = reports.end();
    for (auto it = reports.begin(); it != reports.end(); ++it) {
      const auto& since = it->second.gone_since;
      if (!since.has_value()) {
        continue;
      }
      if (oldest == reports.end() ||
          since.value() < oldest->second.gone_since.value_or(since.value())) {
        oldest = it;
      }
    }
    reports.erase(oldest);
    --gone;
    changed = true;
  }
  return changed;
}

bool Node::AddressPacer::try_now(Clock::time_point now,
                                 const std::vector<std::string>& advertised,
                                 const std::vector<std::string>& next) {
  const bool adds_only = std::all_of(advertised.begin(), advertised.end(), [&](const auto& a) {
    return std::find(next.begin(), next.end(), a) != next.end();
  });
  if (adds_only) {
    owed_ = false;
    return true;
  }
  if (last_ && now - *last_ < kInterval) {
    owed_ = true;
    return false;
  }
  last_ = now;
  owed_ = false;
  return true;
}

bool Node::AddressPacer::owed_due(Clock::time_point now) const {
  return owed_ && (!last_ || now - *last_ >= kInterval);
}

bool Node::PunchGuard::has_room(Window& w, std::size_t limit, Clock::time_point now) {
  if (now - w.start >= std::chrono::seconds(1)) {
    w.start = now;
    w.count = 0;
  }
  return w.count < limit;
}

bool Node::PunchGuard::take(Window& w, std::size_t limit, Clock::time_point now) {
  if (!has_room(w, limit, now)) {
    return false;
  }
  ++w.count;
  return true;
}

void Node::PunchGuard::note_initiated(const tier::core::PeerId& target,
                                      Clock::time_point now) {
  initiated_[target] = now;
}

bool Node::PunchGuard::allow_signal(const tier::core::PeerId& from,
                                    const tier::core::PeerId& origin, bool respond,
                                    bool from_communicator, Clock::time_point now) {
  if (!from_communicator) {
    return false;
  }
  if (respond) {
    const auto it = initiated_.find(origin);
    if (it == initiated_.end() || now - it->second > kRespondWindow) {
      return false;  // we did not ask this peer to punch
    }
  } else {
    const auto it = initiates_.find(origin);
    if (it != initiates_.end() && now - it->second < kRepeatInterval) {
      return false;
    }
  }
  if (respond) {
    // Bounded by our own initiates (one respond each), so it takes nothing
    // from the budget below: initiates relayed by a peer claiming the
    // communicator role cannot crowd out the answers to our own punches.
    initiated_.erase(origin);
    return true;
  }
  // The sender's share first, so a refused dial takes from neither budget.
  Window& mine = sender_dials_[from];
  if (!has_room(mine, kDialsPerSender, now) || !take(dials_, kDialsPerSecond, now)) {
    return false;
  }
  ++mine.count;
  initiates_[origin] = now;
  return true;
}

bool Node::PunchGuard::allow_relay(const tier::core::PeerId& from,
                                   const tier::core::PeerId& target,
                                   Clock::time_point now) {
  const auto key = std::make_pair(from, target);
  const auto it = relays_.find(key);
  if (it != relays_.end() && now - it->second < kRepeatInterval) {
    return false;
  }
  if (!take(relay_windows_[from], kRelaysPerSecond, now)) {
    return false;
  }
  relays_[key] = now;
  return true;
}

void Node::PunchGuard::prune(Clock::time_point now) {
  // Each entry is dropped once past the time it limits anything.
  std::erase_if(initiated_,
                [&](const auto& e) { return now - e.second > kRespondWindow; });
  std::erase_if(initiates_,
                [&](const auto& e) { return now - e.second >= kRepeatInterval; });
  std::erase_if(relays_,
                [&](const auto& e) { return now - e.second >= kRepeatInterval; });
  std::erase_if(relay_windows_, [&](const auto& e) {
    return now - e.second.start >= std::chrono::seconds(1);
  });
  std::erase_if(sender_dials_, [&](const auto& e) {
    return now - e.second.start >= std::chrono::seconds(1);
  });
}

std::size_t Node::PunchGuard::size() const noexcept {
  return initiated_.size() + initiates_.size() + relays_.size() +
         relay_windows_.size() + sender_dials_.size();
}

std::vector<tier::core::PeerId> Node::ring_dial_targets(
    const std::vector<tier::core::PeerId>& sorted_backbone,
    const tier::core::PeerId& self, bool self_is_backbone,
    std::size_t k_backbone, std::size_t k_client) {
  std::vector<tier::core::PeerId> out;
  const std::size_t n = sorted_backbone.size();
  if (n == 0) {
    return out;
  }
  // Insertion index of self on the sorted ring (also self's own index when it is
  // a backbone member).
  const std::size_t p = static_cast<std::size_t>(
      std::lower_bound(sorted_backbone.begin(), sorted_backbone.end(), self) -
      sorted_backbone.begin());

  if (self_is_backbone) {
    // self must be present; if not, nothing to anchor on.
    if (p >= n || !(sorted_backbone[p] == self)) {
      return out;
    }
    // The half-successors and half-predecessors by circular index. With n-1
    // others and a window of up to k_backbone, this covers everyone (full mesh)
    // once the backbone is small.
    const std::size_t half = k_backbone / 2;
    std::vector<std::size_t> idx;
    for (std::size_t j = 1; j <= half && idx.size() < n - 1; ++j) {
      idx.push_back((p + j) % n);          // successor
      if (idx.size() < n - 1) {
        idx.push_back((p + n - j) % n);    // predecessor
      }
    }
    std::set<std::size_t> uniq(idx.begin(), idx.end());
    uniq.erase(p);
    for (const std::size_t i : uniq) {
      out.push_back(sorted_backbone[i]);
    }
  } else {
    // Edge node: self is not a backbone member. Take the k_client id-successors
    // (wrapping) as a small, stable, redundant set of entry points. The edge
    // always initiates toward backbone, so no symmetry is required.
    const std::size_t take = std::min(k_client, n);
    std::set<std::size_t> uniq;
    for (std::size_t j = 0; j < take; ++j) {
      uniq.insert((p + j) % n);
    }
    for (const std::size_t i : uniq) {
      out.push_back(sorted_backbone[i]);
    }
  }
  return out;
}

void Node::handle_observed(const tier::core::PeerId& from, ConnId conn,
                           std::span<const tier::crypto::Byte> payload) {
  const auto msg = tier::core::decode_observed_addr(payload);
  if (!msg || !is_dialable(msg->address) ||
      !address_network(msg->address).has_value()) {
    return;
  }
  const auto remote = endpoint_.remote_address(conn);
  if (!remote) {
    return;  // cannot tell where the report comes from: do not count it
  }
  const auto network = address_network(*remote);
  if (!network) {
    return;
  }
  // A peer sees our address of a family only over a connection of that
  // family: an IPv6 address reported over IPv4 (or the reverse) is not an
  // observation, and would count under a network of the other family.
  const bool v6 = is_ipv6(msg->address);
  if (v6 != is_ipv6(*remote)) {
    return;
  }
  // One address per family per peer, the latest winning: a dual-stack peer
  // backs both families, and a peer sending many addresses holds two slots.
  AddressReport& report = observed_[from];
  report.gone_since.reset();
  (v6 ? report.v6 : report.v4) = msg->address;
  (v6 ? report.v6_network : report.v4_network) = *network;
  adopt_observed_addresses();
}

void Node::adopt_observed_addresses() {
  std::vector<std::string> confirmed =
      advertised_addresses(observed_, self_address_);
  if (confirmed.empty()) {
    address_pacer_.settle();
    return;
  }

  const auto self = membership_.find(self_id_);
  if (!self || self->addresses == confirmed) {
    address_pacer_.settle();
    return;  // already advertising exactly this set
  }
  if (!address_pacer_.try_now(std::chrono::steady_clock::now(), self->addresses,
                              confirmed)) {
    return;  // owed: poll adopts it once the interval is over
  }
  // Adopt it: raise our incarnation so the new address set supersedes the old
  // one everywhere (the same mechanism SWIM uses to refute a stale report).
  tier::core::PeerInfo me = *self;
  me.addresses = std::move(confirmed);
  me.incarnation += 1;
  me.liveness = tier::core::Liveness::alive;
  me.roles = roles_;  // roles and version are locally authoritative, never
  me.version = std::string(tier::core::version());  // taken from a merged record
  seal_self(me);  // addresses and incarnation changed: re-sign
  if (membership_.apply(me)) {
    queue_rumor(me);
    if (on_change_) {
      on_change_(me);
    }
  }
}

void Node::handle_enc_keys(const tier::core::PeerId& from, const PeerId& sender_key,
                           std::span<const tier::crypto::Byte> payload) {
  auto keys = tier::msg::open_enc_keys_announce(network_, sender_key, payload);
  if (!keys) {
    return;  // malformed or signature did not verify: not this peer's keys
  }
  peer_enc_keys_[from] = *keys;
}

void Node::handle_sealed(const PeerId& sender_key,
                         std::span<const tier::crypto::Byte> payload) {
  auto opened = tier::msg::open(identity_, network_, sender_key, payload);
  if (!opened) {
    return;  // not for us, forged, or undecryptable: drop silently
  }
  // The first byte of the plaintext is the application-message kind (see
  // kAppKindNode/kAppKindUser). An empty or unknown-kind message is dropped.
  if (opened->plaintext.empty()) {
    return;
  }
  const tier::crypto::Byte kind = opened->plaintext.front();
  const tier::crypto::ByteSpan body(opened->plaintext.data() + 1,
                                    opened->plaintext.size() - 1);
  if (kind == kAppKindClient || kind == kAppKindClientLookup ||
      kind == kAppKindClientRecord) {
    // Carried for gateway clients: never surfaced as a message of ours.
    handle_client_app(kind, opened->sender_id, body);
    return;
  }

  ReceivedMessage rx;
  rx.sender = opened->sender_id;
  rx.suite = opened->suite;

  if (kind == kAppKindNode) {
    // Plain device-to-device message: no user layer.
    rx.plaintext.assign(body.begin(), body.end());
  } else if (kind == kAppKindUser) {
    // User message: authenticate the sender user and route to the addressed
    // local user. Drop a forged envelope or one not addressed to a user we host.
    auto u = tier::msg::open_user_envelope(network_, rx.sender, unix_now(), body);
    if (!u) {
      return;
    }
    if (users_.find(u->recipient_user_id) == users_.end()) {
      return;  // not addressed to any user hosted here
    }
    rx.sender_user = u->sender_user_id;
    rx.recipient_user = u->recipient_user_id;
    rx.plaintext = std::move(u->plaintext);
  } else {
    return;  // unknown kind
  }

  if (on_message_received_) {
    on_message_received_(rx);
  }
  // Only plain node (device-to-device) messages are buffered for `tierctl
  // inbox`. A user message is not stored on the node: it is emitted via the
  // callback to the application layer, which delivers it to a live subscriber
  // or drops it (online-only - see docs/messenger.md).
  if (kind == kAppKindNode) {
    inbox_.push_back(std::move(rx));
  }
}

std::vector<tier::core::PeerId> Node::live_communicators() const {
  std::vector<tier::core::PeerId> out;
  for (const tier::core::PeerInfo& p : membership_.snapshot()) {
    if (tier::core::has_role(p.roles, tier::core::Role::communicator) &&
        p.liveness != tier::core::Liveness::dead) {
      out.push_back(p.id);
    }
  }
  return out;
}

void Node::dial_addresses(const std::vector<std::string>& addresses,
                          std::chrono::steady_clock::time_point now) {
  const auto chosen = select_dial_candidate(addresses, dialed_, now, kDialRetry);
  if (!chosen) {
    return;
  }
  const auto hp = split_host_port(*chosen);
  if (!hp) {
    return;
  }
  dialed_[*chosen] = now;
  try {
    endpoint_.connect(hp->first, hp->second);
  } catch (const std::exception&) {  // NOLINT(bugprone-empty-catch)
    // A malformed or unroutable address must not take us down; the dialed_
    // rate-limit keeps us from retrying it in a tight loop.
  }
}

void Node::handle_presence_register(std::span<const tier::crypto::Byte> payload,
                                    std::uint64_t now_unix) {
  // Only a communicator keeps a registry; others ignore registrations.
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto rec = tier::msg::open_presence_register(network_, payload);
  if (!rec) {
    return;  // malformed or signature did not verify
  }
  presence_registry_.store(rec->id, rec->record_bytes, rec->issued_unix,
                           rec->expiry_unix, now_unix);
}

void Node::handle_presence_lookup(ConnId conn,
                                  std::span<const tier::crypto::Byte> payload,
                                  std::uint64_t now_unix) {
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto target = tier::msg::open_presence_lookup(payload);
  if (!target) {
    return;
  }
  const auto found = presence_registry_.lookup(*target, now_unix);
  const tier::crypto::ByteSpan bytes =
      found ? tier::crypto::ByteSpan(found->data(), found->size())
            : tier::crypto::ByteSpan();
  endpoint_.send(conn, tier::msg::make_presence_result(*target, bytes));
}

void Node::handle_presence_result(std::span<const tier::crypto::Byte> payload,
                                  std::chrono::steady_clock::time_point now) {
  // We only trust a result for a target we actually have pending work for, and
  // we re-verify the record ourselves (never on the communicator's word).
  tier::core::PeerId target{};
  bool matched = false;
  for (const auto& [id, queue] : pending_sends_) {
    const auto out = tier::msg::open_presence_result(network_, id, payload);
    if (out.has_value()) {
      target = id;
      matched = true;
      if (out->has_value()) {
        peer_enc_keys_[id] = (*out)->enc_keys;
        resolved_addrs_[id] = (*out)->addresses;
      }
      break;
    }
  }
  if (!matched) {
    return;  // not a result for anything we are resolving
  }
  // Dial the resolved peer directly so the queued message can flush once the
  // handshake completes.
  const auto addrs = resolved_addrs_.find(target);
  if (addrs != resolved_addrs_.end() && conn_by_peer_.count(target) == 0) {
    dial_addresses(addrs->second, now);
    // Start the clock on escalating to a hole punch if the direct dial does not
    // connect (the peer may be behind a NAT that drops our unsolicited dial).
    punch_grace_.try_emplace(target, now + kPunchGrace);
  }
}

void Node::register_presence(std::chrono::steady_clock::time_point now,
                             std::uint64_t now_unix) {
  // Only edge clients publish presence; infrastructure is already reachable and
  // gossiped.
  if (tier::core::is_infrastructure(roles_)) {
    return;
  }

  const auto comms = live_communicators();
  if (comms.empty()) {
    return;  // no communicator known yet; try again next tick
  }
  const auto self = membership_.find(self_id_);
  if (!self || self->addresses.empty()) {
    return;  // no reachable address to advertise yet
  }

  // The responsible set is recomputed every tick: it depends on the live
  // communicator set, which grows as membership converges and shifts when a
  // communicator joins or leaves, so we must re-publish immediately on a change
  // rather than only on the refresh timer (mirrors register_user).
  const auto responsible =
      responsible_communicators(self_id_, comms, kPresenceReplicas);
  const bool set_changed = responsible != presence_published_to_;
  if (!set_changed && now < next_presence_register_) {
    return;
  }

  const std::vector<tier::crypto::Byte> frame = tier::msg::make_presence_register(
      identity_, network_, roles_, self->addresses, now_unix,
      now_unix + kPresenceTtlSeconds);

  bool reached_all = true;
  for (const auto& c : responsible) {
    const auto conn = conn_by_peer_.find(c);
    if (conn != conn_by_peer_.end()) {
      endpoint_.send(conn->second, frame);
    } else {
      // Not connected yet: dial now and retry publication soon rather than
      // leaving this replica unwritten for a full refresh interval.
      reached_all = false;
      if (const auto info = membership_.find(c); info) {
        dial_addresses(info->addresses, now);
      }
    }
  }
  presence_published_to_ = responsible;
  next_presence_register_ =
      now + (reached_all ? kPresenceRegisterInterval : kRegisterRetry);
}

void Node::service_pending_sends(std::chrono::steady_clock::time_point now) {
  for (auto it = pending_sends_.begin(); it != pending_sends_.end();) {
    const tier::core::PeerId& to = it->first;
    auto& queue = it->second;

    // Flush anything deliverable now (connected + keys known).
    if (conn_by_peer_.count(to) != 0 && peer_enc_keys_.count(to) != 0) {
      for (const auto& m : queue) {
        deliver_sealed(to, m.suite, tier::crypto::ByteSpan(m.plaintext.data(),
                                                           m.plaintext.size()));
      }
      queue.clear();
    }

    // Drop timed-out messages. A gateway client's blob
    // ([kAppKindClient][user][src][blob]) goes to the undelivered hook first.
    queue.erase(std::remove_if(queue.begin(), queue.end(),
                               [&](const PendingSend& m) {
                                 if (now < m.deadline) {
                                   return false;
                                 }
                                 note_undelivered_blob(m.plaintext);
                                 return true;
                               }),
                queue.end());

    if (queue.empty()) {
      lookup_sent_.erase(to);
      punch_grace_.erase(to);
      punch_sent_.erase(to);
      // resolved_addrs_ and relay_after_ are kept (cached like peer_enc_keys_):
      // a peer reachable only through the relay has no persistent connection, so
      // a later send must be able to re-dial and re-relay promptly instead of
      // re-running the whole resolve-and-punch grace from scratch.
      it = pending_sends_.erase(it);
      continue;
    }

    // Still pending: drive resolution. If we already resolved addresses, keep
    // dialing the peer directly; otherwise ask a responsible communicator.
    if (const auto addrs = resolved_addrs_.find(to);
        addrs != resolved_addrs_.end() && conn_by_peer_.count(to) == 0) {
      dial_addresses(addrs->second, now);
      // If the direct dial has not connected within the grace window, the peer
      // may be behind a NAT; escalate to a coordinated hole punch (rate-limited).
      const auto grace = punch_grace_.find(to);
      if (grace != punch_grace_.end() && now >= grace->second) {
        const auto last = punch_sent_.find(to);
        if (last == punch_sent_.end() || now - last->second >= kPunchRetryInterval) {
          initiate_hole_punch(to, now);
        }
        // Start the relay-fallback clock from the first punch attempt.
        relay_after_.try_emplace(to, now + kRelayFallbackGrace);
      }
      // If neither the direct dial nor the punch has connected us within the
      // fallback window, concede that p2p is blocked (symmetric NAT / CGNAT) and
      // route the queued messages through a communicator. Best-effort: a cleared
      // queue means "handed to a relay", not "acknowledged" - the client-level
      // receipt confirms end-to-end delivery (or shows a cross on timeout). The
      // punch keeps retrying, so a later direct connection upgrades future sends.
      if (const auto ra = relay_after_.find(to);
          ra != relay_after_.end() && now >= ra->second &&
          peer_enc_keys_.count(to) != 0) {
        bool relayed_any = false;
        for (const auto& m : queue) {
          if (relay_sealed(to, m.suite,
                           tier::crypto::ByteSpan(m.plaintext.data(),
                                                  m.plaintext.size()))) {
            relayed_any = true;
          }
        }
        if (relayed_any) {
          queue.clear();
        }
      }
    } else if (peer_enc_keys_.count(to) == 0) {
      const auto last = lookup_sent_.find(to);
      if (last == lookup_sent_.end() || now - last->second >= kLookupRetryInterval) {
        const auto comms = live_communicators();
        const auto responsible =
            responsible_communicators(to, comms, kPresenceReplicas);
        bool asked = false;
        for (const auto& c : responsible) {
          const auto conn = conn_by_peer_.find(c);
          if (conn != conn_by_peer_.end()) {
            endpoint_.send(conn->second, tier::msg::make_presence_lookup(to));
            asked = true;
          } else if (const auto info = membership_.find(c); info) {
            dial_addresses(info->addresses, now);  // connect to ask next tick
          }
        }
        if (asked) {
          lookup_sent_[to] = now;
        }
      }
    }
    ++it;
  }
}

tier::core::PeerId Node::add_user(tier::crypto::NodeIdentity user) {
  const tier::core::PeerId uid = tier::msg::user_id_of(user.public_key());
  // Self-issue this device's credential under the user key held here. Every user
  // envelope sent on behalf of this user carries it. Build it before moving the
  // identity into the record (LocalUser holds a non-default-constructible key).
  std::vector<tier::crypto::Byte> cred = tier::msg::make_device_credential(
      user, network_, self_id_, unix_now() + kDeviceCredentialTtlSeconds);
  LocalUser lu{std::move(user), std::move(cred),
               std::chrono::steady_clock::time_point{}};
  users_.insert_or_assign(uid, std::move(lu));
  return uid;
}

bool Node::remove_user(const tier::core::PeerId& user_id) {
  return users_.erase(user_id) > 0;
}

std::vector<tier::core::PeerId> Node::user_ids() const {
  std::vector<tier::core::PeerId> out;
  out.reserve(users_.size());
  for (const auto& [uid, lu] : users_) {
    out.push_back(uid);
  }
  return out;
}

bool Node::has_user(const tier::core::PeerId& user_id) const {
  return users_.find(user_id) != users_.end();
}

void Node::set_user_presence(const tier::core::PeerId& user_id, bool online) {
  const auto it = users_.find(user_id);
  if (it == users_.end()) {
    return;  // not hosted here
  }
  LocalUser& lu = it->second;
  if (lu.present == online) {
    return;  // no change
  }
  lu.present = online;
  if (online) {
    // Coming online: enroll promptly, and cancel any pending de-enroll.
    lu.deregister_pending = false;
    lu.next_register = std::chrono::steady_clock::time_point{};
  } else {
    // Going offline: register_user owes a deregister to the responsible set.
    lu.deregister_pending = true;
  }
}

Node::Presence Node::query_user_presence(const tier::core::PeerId& user_id) {
  // A locally hosted user is answered exactly from its own subscriber state;
  // nothing to resolve over the network.
  if (const auto it = users_.find(user_id); it != users_.end()) {
    return it->second.present ? Presence::online : Presence::offline;
  }
  const auto now = std::chrono::steady_clock::now();
  auto& e = presence_[user_id];
  e.last_query = now;
  // Force a fresh lookup on this query (the app asks at its own cadence, ~1.5s,
  // so this is not spammy) rather than waiting out the background refresh gate,
  // then expire a stale reading back to unknown.
  e.last_lookup = {};
  service_presence(now);
  if (e.state != Presence::unknown && now - e.updated > kPresenceTtl) {
    e.state = Presence::unknown;
  }
  return e.state;
}

void Node::service_presence(std::chrono::steady_clock::time_point now) {
  if (presence_.empty()) {
    return;
  }
  const auto comms = live_communicators();
  const std::uint64_t now_unix = unix_now();
  for (auto it = presence_.begin(); it != presence_.end();) {
    const tier::core::PeerId& user = it->first;
    PresenceEntry& e = it->second;
    // Drop users the app has stopped asking about.
    if (now - e.last_query > kPresenceWatchIdle) {
      it = presence_.erase(it);
      continue;
    }
    // Expire a stale reading.
    if (e.state != Presence::unknown && now - e.updated > kPresenceTtl) {
      e.state = Presence::unknown;
    }
    if (now - e.last_lookup < kPresenceRefresh) {
      ++it;
      continue;
    }
    e.last_lookup = now;
    // Fast path: this node may itself be a responsible communicator - consult the
    // local directory, which answers presence without a round trip.
    if (is_responsible_for(self_id_, user, comms, kPresenceReplicas)) {
      const bool online = user_directory_.lookup(user, now_unix).has_value();
      e.state = online ? Presence::online : Presence::offline;
      e.updated = now;
    }
    // Also ask the remote responsible communicators (a replica may hold the entry
    // when the local one does not, and vice versa); the result updates the cache.
    const auto responsible =
        responsible_communicators(user, comms, kPresenceReplicas);
    for (const auto& c : responsible) {
      if (c == self_id_) {
        continue;
      }
      if (const auto conn = conn_by_peer_.find(c); conn != conn_by_peer_.end()) {
        endpoint_.send(conn->second, tier::msg::make_user_lookup(user));
      } else if (const auto info = membership_.find(c); info) {
        dial_addresses(info->addresses, now);
      }
    }
    ++it;
  }
}

void Node::set_simulated_restricted_nat(bool on) {
  endpoint_.set_simulated_restricted_nat(on);
}

void Node::set_simulated_symmetric_nat(bool on) {
  simulated_symmetric_nat_ = on;
  // A symmetric NAT drops any unsolicited inbound, like a restricted one; what
  // additionally breaks p2p is that the advertised candidate is unreachable
  // (mangled in self_candidates), so a punch to it never lands.
  endpoint_.set_simulated_restricted_nat(on);
}

void Node::set_link_loss(double prob, std::uint64_t seed) {
  endpoint_.set_link_loss(prob, seed);
}

std::vector<std::string> Node::self_candidates() const {
  std::vector<std::string> addrs;
  if (const auto self = membership_.find(self_id_); self) {
    addrs = self->addresses;
  }
  // Test-only symmetric-NAT model: advertise an unreachable port so every direct
  // dial and hole punch to us fails, forcing the relay fallback (the real socket
  // and its outbound link to a communicator are untouched).
  if (simulated_symmetric_nat_) {
    for (auto& a : addrs) {
      const auto colon = a.rfind(':');
      if (colon != std::string::npos) {
        a.replace(colon + 1, std::string::npos, "1");  // port 1: nothing listens
      }
    }
  }
  return addrs;
}

void Node::handle_hole_punch_request(ConnId conn, const tier::core::PeerId& from,
                                     std::span<const tier::crypto::Byte> payload) {
  // Only a communicator relays punches.
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto req = tier::msg::open_hole_punch_request(payload);
  if (!req) {
    return;
  }
  // Relay to the target as a signal naming the originator (read from the
  // connection, so it cannot be spoofed). If the target is not connected here,
  // the punch simply cannot be coordinated and is dropped.
  const auto target_conn = conn_by_peer_.find(req->target);
  if (target_conn == conn_by_peer_.end()) {
    return;
  }
  if (!punch_guard_.allow_relay(from, req->target, std::chrono::steady_clock::now())) {
    return;  // this sender asks too often
  }
  (void)conn;  // the originator's connection; the origin id is `from`
  endpoint_.send(target_conn->second,
                 tier::msg::make_hole_punch_signal(from, req->phase, req->addresses));
}

void Node::handle_hole_punch_signal(ConnId conn, const tier::core::PeerId& from,
                                    std::span<const tier::crypto::Byte> payload,
                                    std::chrono::steady_clock::time_point now) {
  const auto sig = tier::msg::open_hole_punch_signal(payload);
  if (!sig) {
    return;
  }
  // Only a communicator relays punches, a respond answers only our own recent
  // initiate, and the dials are rate limited: otherwise any peer could make us
  // dial addresses of its choosing.
  const auto sender = membership_.find(from);
  const bool from_communicator =
      sender && tier::core::has_role(sender->roles, tier::core::Role::communicator);
  if (!punch_guard_.allow_signal(from, sig->origin,
                                 sig->phase == tier::msg::PunchPhase::respond,
                                 from_communicator, now)) {
    return;
  }
  // Dial the origin's candidates now: our outbound opens our NAT for it, and it
  // is doing the same toward us, so the handshake gets through.
  dial_addresses(sig->addresses, now);
  // On an initiate, reply through the same communicator so the origin dials our
  // candidates too. A respond is terminal (no reply), so there is no ping-pong.
  if (sig->phase == tier::msg::PunchPhase::initiate) {
    endpoint_.send(conn, tier::msg::make_hole_punch_request(
                             sig->origin, tier::msg::PunchPhase::respond,
                             self_candidates()));
  }
}

void Node::initiate_hole_punch(const tier::core::PeerId& target,
                               std::chrono::steady_clock::time_point now) {
  const auto candidates = self_candidates();
  if (candidates.empty()) {
    return;  // we have no reachable address to offer yet
  }
  const auto comms = live_communicators();
  const auto responsible = responsible_communicators(target, comms, kPresenceReplicas);
  for (const auto& c : responsible) {
    const auto conn = conn_by_peer_.find(c);
    if (conn != conn_by_peer_.end()) {
      endpoint_.send(conn->second,
                     tier::msg::make_hole_punch_request(
                         target, tier::msg::PunchPhase::initiate, candidates));
    }
  }
  punch_sent_[target] = now;
  punch_guard_.note_initiated(target, now);
}

void Node::handle_relay_data(const tier::core::PeerId& from,
                             std::span<const tier::crypto::Byte> payload) {
  const auto frame = tier::msg::open_relay_frame(payload);
  if (!frame) {
    return;  // malformed
  }
  // Addressed to us: open the carried sealed message exactly as if it had
  // arrived over a direct connection. The sender key travels in the frame
  // because our QUIC peer here is the relaying communicator, not the sender; the
  // inner signature still authenticates the sender end-to-end (open() checks the
  // claimed sender id hashes to this key and the signature verifies under it).
  if (frame->dst == self_id_) {
    handle_sealed(frame->src_key, frame->sealed);
    return;
  }
  // Addressed to a device that attached to us out of band (a gateway client):
  // hand the opaque blob to the egress callback. We never open it, and this is
  // checked before the communicator-role gate so a node can serve clients
  // whether or not it relays for the wider mesh.
  if (local_clients_.find(frame->dst) != local_clients_.end()) {
    if (on_relay_for_local_client_) {
      on_relay_for_local_client_(frame->dst, frame->src_key, frame->sealed);
    }
    return;
  }
  // Otherwise forward it, but only a communicator relays, and only to a target
  // already connected here. We re-send the frame verbatim (dst and src_key are
  // unchanged); the ciphertext stays opaque to us throughout.
  (void)from;  // the originator, authenticated by QUIC; unused in v1 (no limit)
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto conn = conn_by_peer_.find(frame->dst);
  if (conn == conn_by_peer_.end()) {
    return;  // target not reachable through us: drop (the send will time out)
  }
  endpoint_.send(conn->second, payload);
}

void Node::handle_transfer_submit(ConnId conn, const tier::core::PeerId& from,
                                  std::span<const tier::crypto::Byte> payload) {
  if (!on_transfer_submit_) {
    return;  // not a payment-committee member
  }
  // The callback (apps/node) validates, locks, and produces the vote; we send
  // its reply back on the same connection. No reply means it refused.
  if (auto reply = on_transfer_submit_(from, payload)) {
    endpoint_.send(conn, *reply);
  }
}

void Node::handle_transfer_vote(const tier::core::PeerId& from,
                                std::span<const tier::crypto::Byte> payload) {
  if (on_transfer_vote_) {
    on_transfer_vote_(from, payload);
  }
}

void Node::handle_transfer_commit(const tier::core::PeerId& from,
                                  std::span<const tier::crypto::Byte> payload) {
  if (on_transfer_commit_) {
    on_transfer_commit_(from, payload);
  }
}

void Node::handle_shard_message(const tier::core::PeerId& from,
                                std::span<const tier::crypto::Byte> payload) {
  if (on_shard_message_) {
    on_shard_message_(from, payload);
  }
}

bool Node::send_control(const tier::core::PeerId& peer,
                        std::span<const tier::crypto::Byte> bytes) {
  const auto it = conn_by_peer_.find(peer);
  if (it == conn_by_peer_.end()) {
    return false;  // not connected - the caller must connect first
  }
  endpoint_.send(it->second, bytes);
  return true;
}

bool Node::relay_sealed(const tier::core::PeerId& to, tier::msg::Suite suite,
                        std::span<const tier::crypto::Byte> plaintext) {
  const auto keys = peer_enc_keys_.find(to);
  if (keys == peer_enc_keys_.end()) {
    return false;  // no encryption keys: cannot seal (should not happen here)
  }
  tier::msg::Recipient recipient;
  recipient.id = to;
  recipient.keys = keys->second;
  const auto sealed = try_seal(identity_, network_, suite, recipient, plaintext);
  if (!sealed) {
    return false;
  }
  const auto frame = tier::msg::make_relay_frame(
      to, identity_.public_key(),
      tier::crypto::ByteSpan(sealed->data(), sealed->size()));
  return send_relay_frame(to, frame);
}

bool Node::send_relay_frame(const tier::core::PeerId& to,
                            const std::vector<tier::crypto::Byte>& frame) {
  // Hand the frame to one communicator responsible for `to` that the target can
  // also reach. The target enrolls its presence only with the responsible
  // communicators it can connect to, so a communicator reachable only over an
  // address family the target lacks (e.g. a v6-only communicator for a v4-only
  // peer) holds no connection to it and would silently drop the frame. So prefer
  // a responsible communicator whose advertised addresses share a family with
  // the target's resolved addresses; fall back to any connected one when we
  // cannot tell. Still exactly one send, not all replicas: a data relay is not
  // idempotent (the recipient has no msg-id dedup yet), so fanning out would
  // deliver twice.
  const auto responsible =
      responsible_communicators(to, live_communicators(), kPresenceReplicas);

  // The address families the target is reachable over, from its resolved
  // presence record (may be unknown -> both false, in which case the choice
  // degrades to "first connected responsible").
  const auto families_of = [&](const std::vector<std::string>& addrs) {
    AddrFamily f;
    for (const auto& a : addrs) {
      if (is_ipv6(a)) {
        f.v6 = true;
      } else {
        f.v4 = true;
      }
    }
    return f;
  };
  AddrFamily target_family;
  if (const auto ra = resolved_addrs_.find(to); ra != resolved_addrs_.end()) {
    target_family = families_of(ra->second);
  }

  const auto chosen = choose_relay_communicator(
      responsible,
      [&](const tier::core::PeerId& c) { return conn_by_peer_.count(c) != 0; },
      [&](const tier::core::PeerId& c) -> AddrFamily {
        if (const auto info = membership_.find(c); info) {
          return families_of(info->addresses);
        }
        return {};
      },
      target_family);
  if (!chosen) {
    return false;
  }
  const auto conn = conn_by_peer_.find(*chosen);
  if (conn == conn_by_peer_.end()) {
    return false;  // raced away since the choice; nothing to send on
  }
  endpoint_.send(conn->second,
                 std::span<const tier::crypto::Byte>(frame.data(), frame.size()));
  return true;
}

void Node::add_local_client(const tier::core::PeerId& device) {
  local_clients_.insert(device);
}

void Node::remove_local_client(const tier::core::PeerId& device) {
  local_clients_.erase(device);
}

bool Node::has_local_client(const tier::core::PeerId& device) const {
  return local_clients_.find(device) != local_clients_.end();
}

void Node::on_relay_for_local_client(
    std::function<void(const tier::core::PeerId& device,
                       const tier::core::PeerId& src_key,
                       std::span<const tier::crypto::Byte> sealed)>
        cb) {
  on_relay_for_local_client_ = std::move(cb);
}

Node::SendResult Node::forward_client_sealed(
    const tier::core::PeerId& dst, const tier::core::PeerId& src_client,
    std::span<const tier::crypto::Byte> sealed) {
  // Recipient attached to this same node: loop the opaque blob straight back to
  // the egress callback, no network hop.
  if (local_clients_.find(dst) != local_clients_.end()) {
    if (on_relay_for_local_client_) {
      on_relay_for_local_client_(dst, src_client, sealed);
    }
    return SendResult::sent;
  }
  // Otherwise find the recipient's home node through the user directory (a
  // client's user id is its routing id) and carry the blob there node-to-node;
  // send_framed handles dialing, hole punching and the relay fallback. The
  // client already sealed the blob; we neither seal nor open it.
  PendingUserSend pending;
  pending.kind = PendingUserSend::Kind::client_blob;
  pending.src_client = src_client;
  pending.suite = kClientCarrySuite;
  pending.plaintext.assign(sealed.begin(), sealed.end());
  pending.deadline = std::chrono::steady_clock::now() + kPendingSendTimeout;
  pending_user_sends_[dst].push_back(std::move(pending));
  service_user_sends(std::chrono::steady_clock::now());
  return SendResult::queued;
}

bool Node::add_client_delegation(const tier::crypto::Ed25519PublicKey& client_pub,
                                 std::vector<tier::crypto::Byte> credential) {
  if (!tier::msg::verify_device_credential(
          network_, client_pub, self_id_, unix_now(),
          tier::crypto::ByteSpan(credential.data(), credential.size()))) {
    return false;
  }
  const tier::core::PeerId uid = tier::msg::user_id_of(client_pub);
  DelegatedClient& dc = delegated_clients_[uid];
  dc.pub = client_pub;
  dc.credential = std::move(credential);
  dc.next_register = std::chrono::steady_clock::time_point{};  // enroll now
  return true;
}

bool Node::has_client_delegation(const tier::core::PeerId& device) const {
  return delegated_clients_.find(device) != delegated_clients_.end();
}

void Node::remove_client_delegation(const tier::core::PeerId& device) {
  delegated_clients_.erase(device);
}

void Node::on_client_record_request(
    std::function<std::optional<std::vector<tier::crypto::Byte>>(
        const tier::crypto::Ed25519PublicKey&)>
        cb) {
  on_client_record_request_ = std::move(cb);
}

void Node::lookup_client_record(const tier::crypto::Ed25519PublicKey& client_pub,
                                ClientRecordDone done) {
  const auto now = std::chrono::steady_clock::now();
  const tier::core::PeerId uid = tier::msg::user_id_of(client_pub);
  if (const auto c = client_record_cache_.find(uid);
      c != client_record_cache_.end()) {
    if (now - c->second.at < kClientRecordCacheTtl) {
      done(c->second.record);
      return;
    }
    // Stale: ask the network again, but keep the entry. If no home node
    // answers (the client's node is down), the lookup falls back to it, so a
    // message to an offline client still gets sealed and left with keepers.
  }
  auto& wait = client_record_waits_[uid];
  const bool first = wait.done.empty();
  wait.done.push_back(std::move(done));
  if (!first) {
    return;  // a request for this client is already in flight
  }
  wait.deadline = now + kClientLookupTimeout;
  PendingUserSend pending;
  pending.kind = PendingUserSend::Kind::client_lookup;
  pending.lookup_pub = client_pub;
  pending.suite = kClientCarrySuite;
  pending.deadline = wait.deadline;
  pending_user_sends_[uid].push_back(std::move(pending));
  service_user_sends(now);
}

void Node::handle_client_app(tier::crypto::Byte kind,
                             const tier::core::PeerId& from,
                             tier::crypto::ByteSpan body) {
  constexpr std::size_t kKey = 32;
  if (kind == kAppKindClient) {
    // A blob for one of our gateway clients, from another node's client.
    if (body.size() <= 2 * kKey) {
      return;
    }
    tier::core::PeerId dst{};
    tier::core::PeerId src{};
    const auto dst_bytes = body.first(kKey);
    const auto src_bytes = body.subspan(kKey, kKey);
    std::copy(dst_bytes.begin(), dst_bytes.end(), dst.begin());
    std::copy(src_bytes.begin(), src_bytes.end(), src.begin());
    if (local_clients_.find(dst) == local_clients_.end()) {
      return;  // not a client of ours (any more)
    }
    if (on_relay_for_local_client_) {
      on_relay_for_local_client_(dst, src, body.subspan(2 * kKey));
    }
    return;
  }
  if (kind == kAppKindClientLookup) {
    // Another node wants the record one of our clients published here.
    if (body.size() != kKey || !on_client_record_request_) {
      return;
    }
    tier::crypto::Ed25519PublicKey pub{};
    std::copy(body.begin(), body.end(), pub.begin());
    const auto record = on_client_record_request_(pub);
    if (!record || record->empty()) {
      return;  // not ours: stay silent, another home may answer
    }
    std::vector<tier::crypto::Byte> framed;
    framed.reserve(1 + kKey + record->size());
    framed.push_back(kAppKindClientRecord);
    framed.insert(framed.end(), pub.begin(), pub.end());
    framed.insert(framed.end(), record->begin(), record->end());
    (void)send_framed(from, kClientCarrySuite, std::move(framed));
    return;
  }
  if (kind == kAppKindClientRecord) {
    // An answer to a lookup we sent. Keep it only if we asked and it verifies
    // under the client's key, so a node cannot plant a record for someone else.
    if (body.size() <= kKey) {
      return;
    }
    tier::crypto::Ed25519PublicKey pub{};
    const auto pub_bytes = body.first(kKey);
    std::copy(pub_bytes.begin(), pub_bytes.end(), pub.begin());
    const tier::core::PeerId uid = tier::msg::user_id_of(pub);
    const auto wait = client_record_waits_.find(uid);
    if (wait == client_record_waits_.end()) {
      return;  // unsolicited or late
    }
    const auto record = body.subspan(kKey);
    if (!tier::msg::open_enc_keys_announce(network_, pub, record)) {
      return;  // does not verify: ignore, keep waiting for a real one
    }
    std::vector<tier::crypto::Byte> rec(record.begin(), record.end());
    client_record_cache_[uid] =
        CachedClientRecord{rec, std::chrono::steady_clock::now()};
    auto callbacks = std::move(wait->second.done);
    client_record_waits_.erase(wait);
    // Stop asking further home nodes for it.
    if (const auto q = pending_user_sends_.find(uid);
        q != pending_user_sends_.end()) {
      auto& v = q->second;
      v.erase(std::remove_if(v.begin(), v.end(),
                             [](const PendingUserSend& m) {
                               return m.kind ==
                                      PendingUserSend::Kind::client_lookup;
                             }),
              v.end());
    }
    for (auto& cb : callbacks) {
      cb(rec);
    }
  }
}

void Node::service_client_lookups(std::chrono::steady_clock::time_point now) {
  std::vector<std::pair<ClientRecordDone, std::optional<std::vector<tier::crypto::Byte>>>>
      expired;
  for (auto it = client_record_waits_.begin(); it != client_record_waits_.end();) {
    if (now >= it->second.deadline) {
      // No home node answered: a record fetched earlier (stale, but signed by
      // the client) beats "unknown".
      std::optional<std::vector<tier::crypto::Byte>> stale;
      if (const auto c = client_record_cache_.find(it->first);
          c != client_record_cache_.end()) {
        stale = c->second.record;
      }
      for (auto& cb : it->second.done) {
        expired.emplace_back(std::move(cb), stale);
      }
      it = client_record_waits_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto& [cb, rec] : expired) {
    cb(std::move(rec));
  }
}

void Node::handle_user_register(const tier::core::PeerId& from_device,
                                std::span<const tier::crypto::Byte> payload,
                                std::uint64_t now_unix) {
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto reg = tier::msg::open_user_register(payload);
  if (!reg) {
    return;
  }
  // The credential must authorize exactly the device on the other end of this
  // connection, so an enrollment cannot claim a device it does not control.
  if (!tier::msg::verify_device_credential(
          network_, reg->user_pub, from_device, now_unix,
          tier::crypto::ByteSpan(reg->credential.data(), reg->credential.size()))) {
    return;
  }
  // Cap the directory TTL so a device cannot pin an entry indefinitely.
  const std::uint64_t expiry =
      std::min(reg->expiry_unix, now_unix + kUserEnrollTtlSeconds);
  user_directory_.enroll(
      reg->user_pub, from_device,
      tier::crypto::ByteSpan(reg->credential.data(), reg->credential.size()),
      reg->issued_unix, expiry, now_unix);
}

void Node::handle_user_deregister(const tier::core::PeerId& from_device,
                                  std::span<const tier::crypto::Byte> payload,
                                  std::uint64_t now_unix) {
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto reg = tier::msg::open_user_deregister(payload);
  if (!reg) {
    return;
  }
  // The credential must still authorize exactly the device on the other end, so
  // only the enrolled device itself can remove its entry (not a third party).
  if (!tier::msg::verify_device_credential(
          network_, reg->user_pub, from_device, now_unix,
          tier::crypto::ByteSpan(reg->credential.data(), reg->credential.size()))) {
    return;
  }
  (void)user_directory_.remove(tier::msg::user_id_of(reg->user_pub), from_device);
}

void Node::handle_user_lookup(ConnId conn,
                              std::span<const tier::crypto::Byte> payload,
                              std::uint64_t now_unix) {
  if (!tier::core::has_role(roles_, tier::core::Role::communicator)) {
    return;
  }
  const auto user = tier::msg::open_user_lookup(payload);
  if (!user) {
    return;
  }
  // Each device goes out with its user-signed credential, so the asker can
  // verify it rather than take this communicator's word.
  const auto entry = user_directory_.lookup(*user, now_unix);
  endpoint_.send(conn, entry ? tier::msg::make_user_result(*user, entry->user_pub,
                                                           entry->devices)
                             : tier::msg::make_user_result(*user, {}, {}));
}

void Node::handle_user_result(const tier::core::PeerId& from,
                              std::span<const tier::crypto::Byte> payload,
                              std::chrono::steady_clock::time_point now) {
  // Match the result to a user we are resolving - a queued send or a watched
  // presence. The frame carries one user id and open_user_result needs it as the
  // expected id, so try each candidate (pending sends first, then presence).
  // Each device is verified against the user's key (open_user_result), and the
  // answer is taken only from a communicator responsible for that user - the
  // ones a lookup goes to - so no other peer can feed a fake "offline".
  // The frame names its user right after the type byte: only that user can
  // match (open_user_result checks it), so look that one up before any work.
  const std::uint64_t now_unix = unix_now();
  constexpr std::size_t kUserIdAt = 1;
  tier::core::PeerId user{};
  if (payload.size() < kUserIdAt + user.size()) {
    return;
  }
  std::memcpy(user.data(), payload.data() + kUserIdAt, user.size());
  if (pending_user_sends_.count(user) == 0 && presence_.count(user) == 0) {
    return;
  }
  const auto comms = live_communicators();
  const auto responsible = responsible_communicators(user, comms, kPresenceReplicas);
  if (std::find(responsible.begin(), responsible.end(), from) == responsible.end()) {
    return;
  }
  const auto res = tier::msg::open_user_result(network_, user, now_unix, payload);
  if (!res) {
    return;
  }
  const std::vector<tier::core::PeerId> devices = res->device_ids;
  // Update the presence cache. A non-empty device set means online. An empty set
  // means offline ONLY if no responsible replica has reported this user online
  // within kPresenceTtl: the replicas do NOT always agree. A user enrolls only
  // with the responsible communicators it can actually reach, so a communicator
  // reachable only over an address family the user lacks (e.g. a v6-only
  // communicator for a v4-only peer) holds no record and answers empty. That
  // empty must not clobber a peer replica that does hold the record, or the user
  // reads as stuck-offline. "Online" from any replica wins and is re-asserted
  // every refresh round; a genuine offline (every replica empty) then settles
  // once the last online reading ages past the hold.
  if (const auto pit = presence_.find(user); pit != presence_.end()) {
    if (!devices.empty()) {
      pit->second.state = Presence::online;
      pit->second.last_online = now;
      pit->second.updated = now;
    } else if (now - pit->second.last_online > kPresenceTtl) {
      pit->second.state = Presence::offline;
      pit->second.updated = now;
    }
  }
  if (!devices.empty()) {
    deliver_resolved_user(user, devices);
  }
}

void Node::deliver_resolved_user(
    const tier::core::PeerId& user,
    const std::vector<tier::core::PeerId>& devices) {
  const auto it = pending_user_sends_.find(user);
  if (it == pending_user_sends_.end()) {
    return;
  }
  // Fan each queued message out to every returned device not yet delivered to,
  // as a node-level send carrying a user envelope (send_framed resolves /
  // connects on demand). The device set is resolved repeatedly rather than once:
  // a user's devices enroll asynchronously, and a lookup can be answered (even
  // from a replica) before a device has registered, so a single result may list
  // only some devices. We therefore do NOT erase the pending send here - each new
  // device seen on a later result is delivered to once (deduplicated by
  // m.delivered), and service_user_sends drops the message when its deadline
  // passes. A device hosted on this same node (self) is skipped: that copy was
  // delivered synchronously by send_as_user (loopback).
  for (auto& m : it->second) {
    if (m.kind != PendingUserSend::Kind::user) {
      // Gateway-client traffic: carry it to each home node of the recipient.
      for (const auto& device : devices) {
        if (device == self_id_ || !m.delivered.insert(device).second) {
          continue;  // ours is handled locally; each home once
        }
        std::vector<tier::crypto::Byte> framed;
        if (m.kind == PendingUserSend::Kind::client_blob) {
          framed.reserve(1 + 2 * user.size() + m.plaintext.size());
          framed.push_back(kAppKindClient);
          framed.insert(framed.end(), user.begin(), user.end());
          framed.insert(framed.end(), m.src_client.begin(), m.src_client.end());
          framed.insert(framed.end(), m.plaintext.begin(), m.plaintext.end());
        } else {
          framed.reserve(1 + m.lookup_pub.size());
          framed.push_back(kAppKindClientLookup);
          framed.insert(framed.end(), m.lookup_pub.begin(), m.lookup_pub.end());
        }
        (void)send_framed(device, m.suite, std::move(framed));
      }
      continue;
    }
    const auto from = users_.find(m.from_user);
    if (from == users_.end()) {
      continue;  // the sending user was removed since this was queued
    }
    for (const auto& device : devices) {
      if (device == self_id_) {
        continue;  // local recipient already delivered by loopback
      }
      if (!m.delivered.insert(device).second) {
        continue;  // already fanned out to this device
      }
      const std::vector<tier::crypto::Byte> envelope = tier::msg::make_user_envelope(
          from->second.identity.public_key(),
          tier::crypto::ByteSpan(from->second.device_credential.data(),
                                 from->second.device_credential.size()),
          user,  // recipient user id (the directory key we resolved)
          tier::crypto::ByteSpan(m.plaintext.data(), m.plaintext.size()));
      std::vector<tier::crypto::Byte> framed;
      framed.reserve(envelope.size() + 1);
      framed.push_back(kAppKindUser);
      framed.insert(framed.end(), envelope.begin(), envelope.end());
      (void)send_framed(device, m.suite, std::move(framed));
    }
  }
}

void Node::register_user(std::chrono::steady_clock::time_point now,
                         std::uint64_t now_unix) {
  if (users_.empty() && delegated_clients_.empty()) {
    return;
  }
  const auto comms = live_communicators();
  // Gateway clients delegated to us: always enrolled, with this node as the
  // device. Their credential (signed by the client) authorizes exactly us, so
  // the responsible communicators accept the enrollment from our connection.
  if (!comms.empty()) {
    for (auto& [uid, dc] : delegated_clients_) {
      enroll_in_directory(uid, dc.pub, dc.credential, dc.enrolled_to,
                          dc.next_register, comms, now, now_unix);
    }
  }
  // Enroll each ONLINE hosted user with the communicators responsible for its
  // id, and de-enroll any that went offline. The responsible set is recomputed
  // every tick: it depends on the live communicator set, which grows as
  // membership converges and shifts when a communicator joins or leaves, so we
  // react to a change immediately rather than only on the refresh timer.
  for (auto& [uid, lu] : users_) {
    // Offline: de-enroll from wherever it was last enrolled, then stop
    // refreshing. The directory TTL is the backstop if a responsible
    // communicator is unreachable right now.
    if (!lu.present) {
      if (lu.deregister_pending || !lu.enrolled_to.empty()) {
        const std::vector<tier::crypto::Byte> dereg =
            tier::msg::make_user_deregister(
                lu.identity.public_key(),
                tier::crypto::ByteSpan(lu.device_credential.data(),
                                       lu.device_credential.size()),
                now_unix);
        for (const auto& c : lu.enrolled_to) {
          if (c == self_id_) {
            (void)user_directory_.remove(uid, self_id_);
            continue;
          }
          if (const auto conn = conn_by_peer_.find(c);
              conn != conn_by_peer_.end()) {
            endpoint_.send(conn->second, dereg);
          }
        }
        lu.enrolled_to.clear();
        lu.deregister_pending = false;
      }
      continue;
    }

    if (comms.empty()) {
      continue;  // online, but no communicator known yet; retry next tick
    }
    enroll_in_directory(uid, lu.identity.public_key(), lu.device_credential,
                        lu.enrolled_to, lu.next_register, comms, now, now_unix);
  }
}

void Node::enroll_in_directory(
    const tier::core::PeerId& uid, const tier::crypto::Ed25519PublicKey& pub,
    const std::vector<tier::crypto::Byte>& credential,
    std::vector<tier::core::PeerId>& enrolled_to,
    std::chrono::steady_clock::time_point& next_register,
    const std::vector<tier::core::PeerId>& comms,
    std::chrono::steady_clock::time_point now, std::uint64_t now_unix) {
  const auto responsible =
      responsible_communicators(uid, comms, kPresenceReplicas);
  const bool set_changed = responsible != enrolled_to;
  if (!set_changed && now < next_register) {
    return;
  }
  const std::vector<tier::crypto::Byte> frame = tier::msg::make_user_register(
      pub, tier::crypto::ByteSpan(credential.data(), credential.size()),
      now_unix, now_unix + kUserEnrollTtlSeconds);
  bool reached_all = true;
  for (const auto& c : responsible) {
    if (c == self_id_) {
      // This node is itself a responsible communicator for the identity. We
      // never open a connection to ourselves, so storing the entry locally (as
      // handle_user_register does for a wire enrollment) is the only way this
      // replica exists - otherwise a remote node whose lookup lands on us would
      // get "not found" and could never reach the identity.
      (void)user_directory_.enroll(
          pub, self_id_, tier::crypto::ByteSpan(credential.data(), credential.size()),
          now_unix, now_unix + kUserEnrollTtlSeconds, now_unix);
      continue;
    }
    const auto conn = conn_by_peer_.find(c);
    if (conn != conn_by_peer_.end()) {
      endpoint_.send(conn->second, frame);
    } else {
      // Not connected yet: dial now and retry enrollment soon rather than
      // leaving this replica unwritten for a full refresh interval.
      reached_all = false;
      if (const auto info = membership_.find(c); info) {
        dial_addresses(info->addresses, now);
      }
    }
  }
  enrolled_to = responsible;
  next_register = now + (reached_all ? kUserRegisterInterval : kRegisterRetry);
}

void Node::service_user_sends(std::chrono::steady_clock::time_point now) {
  for (auto it = pending_user_sends_.begin(); it != pending_user_sends_.end();) {
    const tier::core::PeerId user = it->first;
    auto& queue = it->second;

    queue.erase(std::remove_if(queue.begin(), queue.end(),
                               [&](const PendingUserSend& m) {
                                 if (now < m.deadline) {
                                   return false;
                                 }
                                 // A client blob whose recipient was never
                                 // found: the undelivered hook (keepers).
                                 if (m.kind == PendingUserSend::Kind::client_blob &&
                                     m.delivered.empty() && on_client_blob_undelivered_) {
                                   undelivered_.emplace_back(user, m.plaintext);
                                 }
                                 return true;
                               }),
                queue.end());
    if (queue.empty()) {
      user_lookup_sent_.erase(user);
      it = pending_user_sends_.erase(it);
      continue;
    }

    const auto comms = live_communicators();

    // Fast path: this node may itself be a responsible communicator for `user`.
    // A lookup is never sent to ourselves, so without this a locally-held
    // directory entry would be invisible to our own sends. Consult it every
    // tick (cheap) and fan out directly on a hit.
    if (is_responsible_for(self_id_, user, comms, kPresenceReplicas)) {
      if (const auto entry = user_directory_.lookup(user, unix_now())) {
        std::vector<tier::core::PeerId> devices;
        devices.reserve(entry->devices.size());
        for (const auto& d : entry->devices) {
          devices.push_back(d.device_id);
        }
        deliver_resolved_user(user, devices);
      }
    }

    const auto last = user_lookup_sent_.find(user);
    if (last == user_lookup_sent_.end() ||
        now - last->second >= kLookupRetryInterval) {
      const auto responsible =
          responsible_communicators(user, comms, kPresenceReplicas);
      bool asked = false;
      for (const auto& c : responsible) {
        if (c == self_id_) {
          continue;  // answered locally above; never a wire self-lookup
        }
        const auto conn = conn_by_peer_.find(c);
        if (conn != conn_by_peer_.end()) {
          endpoint_.send(conn->second, tier::msg::make_user_lookup(user));
          asked = true;
        } else if (const auto info = membership_.find(c); info) {
          dial_addresses(info->addresses, now);
        }
      }
      if (asked) {
        user_lookup_sent_[user] = now;
      }
    }
    ++it;
  }
}

Node::SendResult Node::send_as_user(const tier::core::PeerId& from_user,
                                    const tier::core::PeerId& to_user,
                                    tier::msg::Suite suite,
                                    std::span<const tier::crypto::Byte> plaintext) {
  if (users_.find(from_user) == users_.end()) {
    return SendResult::failed;  // from_user is not hosted here
  }
  // Presence gate: refuse rather than silently drop when the recipient has no
  // online device. A locally hosted recipient is exact (its own subscriber
  // state); a remote one is refused only on positive, fresh evidence of offline
  // (a not-yet-resolved `unknown` still queues and resolves as before, so a
  // client that has not consulted presence is not newly broken).
  if (const auto local = users_.find(to_user); local != users_.end()) {
    if (!local->second.present) {
      return SendResult::recipient_offline;
    }
  } else if (const auto p = presence_.find(to_user);
             p != presence_.end() && p->second.state == Presence::offline &&
             std::chrono::steady_clock::now() - p->second.updated <= kPresenceTtl) {
    return SendResult::recipient_offline;
  }
  PendingUserSend pending;
  pending.from_user = from_user;
  pending.suite = suite;
  pending.plaintext.assign(plaintext.begin(), plaintext.end());
  pending.deadline = std::chrono::steady_clock::now() + kPendingSendTimeout;

  // If the recipient user is hosted on this same node, deliver that copy locally
  // right away (loopback) and mark our own device done so the network fan-out
  // skips it. The user may also have remote devices, so we still resolve + queue.
  if (users_.find(to_user) != users_.end()) {
    ReceivedMessage rx;
    rx.sender = self_id_;
    rx.suite = suite;
    rx.sender_user = from_user;
    rx.recipient_user = to_user;
    rx.plaintext.assign(plaintext.begin(), plaintext.end());
    // User messages are not buffered on the node; the loopback copy is emitted
    // via the callback to the application layer, same as a networked one.
    if (on_message_received_) {
      on_message_received_(rx);
    }
    pending.delivered.insert(self_id_);
  }

  pending_user_sends_[to_user].push_back(std::move(pending));
  service_user_sends(std::chrono::steady_clock::now());
  return SendResult::queued;
}

bool Node::deliver_sealed(const tier::core::PeerId& to, tier::msg::Suite suite,
                          std::span<const tier::crypto::Byte> plaintext) {
  const auto conn = conn_by_peer_.find(to);
  if (conn == conn_by_peer_.end()) {
    return false;  // not connected
  }
  const auto keys = peer_enc_keys_.find(to);
  if (keys == peer_enc_keys_.end()) {
    return false;  // encryption keys not known
  }
  tier::msg::Recipient recipient;
  recipient.id = to;
  recipient.keys = keys->second;
  const auto opt_sealed = try_seal(identity_, network_, suite, recipient, plaintext);
  if (!opt_sealed) {
    return false;
  }
  const std::vector<tier::crypto::Byte>& sealed = *opt_sealed;
  // A gateway client's blob is kept until the peer acknowledges it.
  constexpr std::size_t kHead = 1 + 2 * sizeof(tier::core::PeerId);
  std::uint64_t tag = 0;
  if (plaintext.size() > kHead && plaintext[0] == kAppKindClient) {
    tag = next_send_tag_++;
    blobs_in_flight_.emplace(
        tag, BlobInFlight{to, conn->second, suite, std::vector<tier::crypto::Byte>(plaintext.begin(),
                                                                     plaintext.end())});
  }
  endpoint_.send(conn->second, sealed, tag);
  return true;
}

void Node::service_send_outcomes() {
  for (const auto& o : endpoint_.take_send_outcomes()) {
    const auto it = blobs_in_flight_.find(o.tag);
    if (it == blobs_in_flight_.end()) {
      continue;
    }
    BlobInFlight b = std::move(it->second);
    blobs_in_flight_.erase(it);
    if (o.delivered) {
      continue;
    }
    if (const auto c = conn_by_peer_.find(b.to); c != conn_by_peer_.end() && c->second == b.conn) {
      // The connection lives on but refused this frame: sending it again
      // would be refused again, so the keepers take it.
      std::fprintf(stderr, "node: a client message (%zu bytes) to %02x%02x%02x%02x was "
                   "refused by the connection; handing it to the keepers\n",
                   b.plaintext.size(), b.to[0], b.to[1], b.to[2], b.to[3]);
      note_undelivered_blob(b.plaintext);
      continue;
    }
    // The connection died before the peer acknowledged it (its node stopped
    // or crashed). Queue it again: delivered if the peer comes back in time,
    // else the undelivered hook (keepers) when the queue times out.
    std::fprintf(stderr, "node: a client message (%zu bytes) to %02x%02x%02x%02x was lost "
                 "with its connection; sending it again\n",
                 b.plaintext.size(), b.to[0], b.to[1], b.to[2], b.to[3]);
    (void)send_framed(b.to, b.suite, std::move(b.plaintext));
  }
}

void Node::note_undelivered_blob(const std::vector<tier::crypto::Byte>& plaintext) {
  constexpr std::size_t kHead = 1 + 2 * sizeof(tier::core::PeerId);
  if (!on_client_blob_undelivered_ || plaintext.size() <= kHead ||
      plaintext[0] != kAppKindClient) {
    return;
  }
  tier::core::PeerId user{};
  std::copy_n(plaintext.begin() + 1, user.size(), user.begin());
  undelivered_.emplace_back(
      user, std::vector<tier::crypto::Byte>(
                plaintext.begin() + static_cast<std::ptrdiff_t>(kHead), plaintext.end()));
}

void Node::close_all_connections() {
  endpoint_.close_all();
  conn_by_peer_.clear();
}

Node::SendResult Node::send_framed(const tier::core::PeerId& to,
                                   tier::msg::Suite suite,
                                   std::vector<tier::crypto::Byte> framed) {
  // Fast path: already connected with known keys.
  if (deliver_sealed(to, suite,
                     std::span<const tier::crypto::Byte>(framed.data(), framed.size()))) {
    return SendResult::sent;
  }
  // Cannot reach a plain client without a communicator to resolve it through,
  // and never route to ourselves.
  if (to == self_id_) {
    return SendResult::failed;
  }
  // Queue it; the poll loop resolves the peer (presence lookup), connects, and
  // flushes. seal() copies the plaintext at delivery, so keep our own copy now.
  PendingSend pending;
  pending.suite = suite;
  pending.plaintext = std::move(framed);
  pending.deadline = std::chrono::steady_clock::now() + kPendingSendTimeout;
  pending_sends_[to].push_back(std::move(pending));
  // Kick resolution immediately so a reachable peer flushes on the next poll.
  service_pending_sends(std::chrono::steady_clock::now());
  return SendResult::queued;
}

Node::SendResult Node::send_message(
    const tier::core::PeerId& to, tier::msg::Suite suite,
    std::span<const tier::crypto::Byte> plaintext) {
  // Frame as a plain node (device-to-device) message and hand to the common
  // path. The kind tag is stripped by the receiver; callers see only the body.
  std::vector<tier::crypto::Byte> framed;
  framed.reserve(plaintext.size() + 1);
  framed.push_back(kAppKindNode);
  framed.insert(framed.end(), plaintext.begin(), plaintext.end());
  return send_framed(to, suite, std::move(framed));
}

bool Node::has_encryption_keys(const tier::core::PeerId& peer) const {
  return peer_enc_keys_.find(peer) != peer_enc_keys_.end();
}

std::vector<Node::ReceivedMessage> Node::take_inbox() {
  std::vector<ReceivedMessage> out;
  out.swap(inbox_);
  return out;
}

void Node::on_message_received(std::function<void(const ReceivedMessage&)> cb) {
  on_message_received_ = std::move(cb);
}

void Node::on_transfer_submit(
    std::function<std::optional<std::vector<tier::crypto::Byte>>(
        const tier::core::PeerId&, std::span<const tier::crypto::Byte>)>
        cb) {
  on_transfer_submit_ = std::move(cb);
}

void Node::on_transfer_commit(
    std::function<void(const tier::core::PeerId&,
                       std::span<const tier::crypto::Byte>)>
        cb) {
  on_transfer_commit_ = std::move(cb);
}

void Node::on_transfer_vote(
    std::function<void(const tier::core::PeerId&,
                       std::span<const tier::crypto::Byte>)>
        cb) {
  on_transfer_vote_ = std::move(cb);
}

void Node::on_shard_message(
    std::function<void(const tier::core::PeerId&,
                       std::span<const tier::crypto::Byte>)>
        cb) {
  on_shard_message_ = std::move(cb);
}

void Node::flush_undelivered() {
  // Called after the queues are walked: the hook may send (keepers), which
  // must not touch a queue being iterated.
  std::vector<std::pair<tier::core::PeerId, std::vector<tier::crypto::Byte>>> batch;
  batch.swap(undelivered_);
  for (const auto& [user, blob] : batch) {
    if (on_client_blob_undelivered_) {
      on_client_blob_undelivered_(user, std::span<const tier::crypto::Byte>(blob));
    }
  }
}

void Node::on_client_blob_undelivered(
    std::function<void(const tier::core::PeerId&, std::span<const tier::crypto::Byte>)> cb) {
  on_client_blob_undelivered_ = std::move(cb);
}

void Node::on_keeper_message(
    std::function<void(const tier::core::PeerId&,
                       std::span<const tier::crypto::Byte>)>
        cb) {
  on_keeper_message_ = std::move(cb);
}

std::optional<std::string> Node::select_dial_candidate(
    const std::vector<std::string>& candidates,
    const std::map<std::string, std::chrono::steady_clock::time_point>& dialed,
    std::chrono::steady_clock::time_point now,
    std::chrono::steady_clock::duration retry) {
  using Clock = std::chrono::steady_clock;

  std::vector<const std::string*> dialable;
  for (const std::string& addr : candidates) {
    if (is_dialable(addr)) {
      dialable.push_back(&addr);
    }
  }
  if (dialable.empty()) {
    return std::nullopt;
  }

  // Serialize attempts to this peer: if any candidate was tried within `retry`,
  // wait for it rather than opening a second connection to the same peer.
  Clock::time_point last_attempt = Clock::time_point::min();
  for (const std::string* addr : dialable) {
    const auto it = dialed.find(*addr);
    if (it != dialed.end()) {
      last_attempt = std::max(last_attempt, it->second);
    }
  }
  if (last_attempt != Clock::time_point::min() && now - last_attempt < retry) {
    return std::nullopt;
  }

  // Pick the least-recently dialed candidate (never-dialed sorts oldest), so
  // attempts rotate across families; prefer IPv6 on a tie.
  const std::string* best = nullptr;
  Clock::time_point best_when{};
  for (const std::string* addr : dialable) {
    const auto it = dialed.find(*addr);
    const Clock::time_point when =
        it != dialed.end() ? it->second : Clock::time_point::min();
    bool better = false;
    if (best == nullptr) {
      better = true;
    } else if (when != best_when) {
      better = when < best_when;
    } else {
      better = is_ipv6(*addr) && !is_ipv6(*best);  // tie: prefer IPv6
    }
    if (better) {
      best = addr;
      best_when = when;
    }
  }
  return *best;
}

void Node::retry_seeds(std::chrono::steady_clock::time_point now) {
  // Keep going back to the seeds until we hold as many backbone connections as
  // our topology wants (kClientFanout entry points for an edge node, the ring
  // degree for backbone), not merely until we hold any connection. Gossip only
  // teaches us what our neighbors know: a node that reattached to a single peer
  // which itself has not found the rest of the network yet (say, the first
  // backbone node back after a restart of the whole backbone) would otherwise
  // never learn anybody else. Connections from edge clients do not count, so a
  // backbone node that only has its clients back keeps looking for backbone.
  const std::size_t wanted = tier::core::is_infrastructure(roles_)
                                 ? kBackboneDegree
                                 : kClientFanout;
  std::size_t backbone = 0;
  std::set<std::string> connected_addrs;
  for (const auto& [id, conn] : conn_by_peer_) {
    if (const auto remote = endpoint_.remote_address(conn)) {
      connected_addrs.insert(*remote);
    }
    if (const auto rec = membership_.find(id)) {
      if (tier::core::is_infrastructure(rec->roles)) {
        ++backbone;
      }
      connected_addrs.insert(rec->addresses.begin(), rec->addresses.end());
    }
  }
  if (backbone >= wanted) {
    return;
  }
  const auto self = membership_.find(self_id_);
  for (auto& [addr, state] : seed_retry_) {
    if (connected_addrs.count(addr) != 0) {
      // Connected to this seed: nothing to dial, and should the connection
      // drop, retry it promptly rather than after a backoff grown long ago.
      state.attempts = 0;
      continue;
    }
    if (now < state.next || !is_dialable(addr) || addr == self_address_) {
      continue;
    }
    if (self && std::find(self->addresses.begin(), self->addresses.end(),
                          addr) != self->addresses.end()) {
      continue;  // this seed is one of our own advertised addresses
    }
    const auto hp = split_host_port(addr);
    if (!hp) {
      continue;
    }
    try {
      endpoint_.connect(hp->first, hp->second);
    } catch (const std::exception&) {  // NOLINT(bugprone-empty-catch)
      // Unroutable right now; the backoff below still advances so we do not spin.
    }
    dialed_[addr] = now;
    // Capped exponential backoff with jitter: 1s, 2s, 4s, ... up to 30s, each
    // spread +/-25% so a fleet restarting together does not synchronize its
    // reconnect attempts.
    const unsigned shift = state.attempts < 5 ? state.attempts : 5;
    const auto base = std::chrono::seconds(1) * (1U << shift);
    const auto capped = std::min<std::chrono::steady_clock::duration>(
        base, std::chrono::seconds(30));
    std::uniform_int_distribution<int> jitter(-25, 25);
    const auto delay = capped + (capped * jitter(rng_)) / 100;
    state.next = now + delay;
    if (state.attempts < 1000) {
      ++state.attempts;
    }
  }
}

void Node::autodial(std::chrono::steady_clock::time_point now) {
  retry_seeds(now);

  // Bounded degree (docs/network.md, Phase 2): compute which backbone peers we
  // should connect to - our ring neighbors if we are backbone, or a small set of
  // entry points if we are an edge node - rather than dialing every backbone we
  // know. The id list drives both: build it once from the live backbone, sorted.
  const bool self_backbone = tier::core::is_infrastructure(roles_);
  std::vector<tier::core::PeerId> live_backbone;
  for (const tier::core::PeerInfo& p : membership_.snapshot()) {
    if (tier::core::is_infrastructure(p.roles) &&
        p.liveness != tier::core::Liveness::dead) {
      live_backbone.push_back(p.id);  // includes self iff self is backbone
    }
  }
  std::sort(live_backbone.begin(), live_backbone.end());
  const auto target_vec = ring_dial_targets(live_backbone, self_id_,
                                            self_backbone, kBackboneDegree,
                                            kClientFanout);
  const std::set<tier::core::PeerId> targets(target_vec.begin(),
                                             target_vec.end());

  for (const tier::core::PeerInfo& p : membership_.snapshot()) {
    if (p.id == self_id_ || p.liveness == tier::core::Liveness::dead ||
        conn_by_peer_.count(p.id) != 0) {
      continue;
    }
    // Topology by role (docs/network.md): an edge node (plain client) is never
    // a dial target. It reaches the network by dialing infrastructure and is
    // served over the connection it opened, so nobody dials it. Only
    // infrastructure peers are autodial candidates. Seeds are dialed separately
    // (retry_seeds), by address, before their role is known.
    if (!tier::core::is_infrastructure(p.roles)) {
      continue;
    }
    // Bounded degree: only dial backbone peers in our ring-neighbor / entry-point
    // target set, so the connection count does not grow with the backbone size.
    if (targets.count(p.id) == 0) {
      continue;
    }
    // Exactly one side initiates each connection. Between two infrastructure
    // nodes the lower id dials, so a pair ends up with one connection rather
    // than two crossing ones (the target relation is symmetric for backbone, so
    // both agree the edge should exist). An edge node is always the initiator
    // toward infrastructure (the tie-break does not apply), because
    // infrastructure never dials an edge node back.
    if (self_backbone && !(self_id_ < p.id)) {
      continue;
    }
    const auto chosen = select_dial_candidate(p.addresses, dialed_, now, kDialRetry);
    if (!chosen) {
      continue;
    }
    dialed_[*chosen] = now;
    const auto hp = split_host_port(*chosen);
    if (!hp) {
      continue;
    }
    try {
      endpoint_.connect(hp->first, hp->second);
    } catch (const std::exception&) {  // NOLINT(bugprone-empty-catch)
      // A malformed or unroutable gossiped address must not take us down; the
      // backoff above keeps us from retrying it in a tight loop.
    }
  }
}

}  // namespace tier::net
