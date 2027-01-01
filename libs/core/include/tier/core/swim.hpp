#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <span>
#include <vector>

#include "tier/core/membership.hpp"

namespace tier::core {

// Timing of the SWIM failure detector. Defaults are production-oriented; tests
// shrink them to run the state machine in milliseconds.
struct SwimConfig {
  // One peer is probed per period.
  std::chrono::milliseconds probe_period{1000};
  // Within a period, if no direct ack arrives by this point, fan out indirect
  // probes. Must be < probe_period.
  std::chrono::milliseconds ping_timeout{400};
  // A peer stays suspect this long before it is declared dead, unless it refutes
  // the suspicion first by raising its incarnation. Must be >> gossip latency so
  // a live peer's refutation always arrives first.
  std::chrono::milliseconds suspicion_timeout{5000};
  // A dead peer is kept (and gossiped) this long before being removed, so the
  // death disseminates before the entry disappears. Covers several rounds of
  // full_sync_interval, the backstop for a node that missed the rumor.
  std::chrono::milliseconds dead_cleanup{120000};
  // After a dead peer is removed, its id is tombstoned for this long so that
  // gossip still in flight naming it cannot resurrect it. Must comfortably
  // outlast the time a death takes to reach every node; generous by default.
  std::chrono::milliseconds tombstone_ttl{600000};
  // Number of relays asked to probe a target indirectly.
  std::size_t indirect_probes{3};
  // Membership anti-entropy (used by the network layer, not this detector):
  // every this long a node sends its whole propagated table to one random
  // backbone neighbor. Changes travel at once as rumors; this only heals a
  // record some node missed.
  std::chrono::milliseconds full_sync_interval{30000};
};

// SWIM/Lifeguard failure detector. Transport-agnostic: it reads and mutates a
// Membership table and emits point-to-point probe messages through a send
// callback; the caller wires those to a real transport and feeds back received
// messages. The clock is injected (every call takes `now`) so the whole state
// machine is deterministic under test.
//
// The detector writes the suspect/dead/alive transitions into the table and
// reports each record it changed through the update hook (set_on_update); the
// caller disseminates them (as rumors, at once). A node refutes a suspicion of
// itself by incrementing its own incarnation (which supersedes the suspicion
// everywhere once gossiped).
class FailureDetector {
 public:
  // Any peer may ask us to ping any target: at most this many such pings
  // outstanding per requester (an honest one has a few probes in flight), and
  // for requesters outside our membership at most kMaxRelays in all, each
  // outstanding for one probe period. A flood of ping_req then neither grows
  // relaying_ without bound nor takes the relaying members need.
  static constexpr std::size_t kMaxRelaysPerRequester = 16;
  static constexpr std::size_t kMaxRelays = 1024;
  using Clock = std::chrono::steady_clock;

  // Deliver a SWIM control message to a peer identified by its stable id. The
  // wiring layer routes it over whatever connection reaches that peer; if none
  // does it may drop the message, and the probe simply times out.
  using SendFn =
      std::function<void(const PeerId& to, const std::vector<std::uint8_t>& msg)>;

  FailureDetector(PeerId self, Membership& membership, SwimConfig cfg,
                  SendFn send);

  // Advance the protocol. `neighbors` are the peers currently reachable over a
  // direct connection; probe targets and indirect relays are drawn from them.
  // Call this regularly with the current time.
  void tick(Clock::time_point now, const std::vector<PeerId>& neighbors);

  // Feed one received control message. Returns true if it was a SWIM message
  // (ping/ack/ping_req) and has been handled; false otherwise (e.g. a
  // membership snapshot), so the caller can process it itself.
  bool handle(Clock::time_point now, const PeerId& from,
              std::span<const std::uint8_t> msg);

  // Install a hook that re-stamps our own record when refutation raises our
  // incarnation. Owner-signed membership binds incarnation into the signature,
  // so a bumped self record must be re-signed before it is stored and gossiped;
  // the detector lives in core and cannot sign, so the owner supplies this. With
  // no sealer installed the record is stored as built (used by unit tests that
  // do not exercise signatures).
  using SelfSealer = std::function<PeerInfo(const PeerInfo&)>;
  void set_self_sealer(SelfSealer sealer) { self_sealer_ = std::move(sealer); }

  // Install a hook called with every record the detector itself changed in the
  // table: a peer it marked suspect or dead, or our own record re-asserted alive
  // at a higher incarnation. The caller gossips them at once; without it a
  // suspicion would wait for the next anti-entropy round, which may come after
  // the suspicion timeout and so declare a live peer dead.
  using UpdateFn = std::function<void(const PeerInfo&)>;
  void set_on_update(UpdateFn fn) { on_update_ = std::move(fn); }

 private:
  void refute_if_accused();
  void scan_membership(Clock::time_point now);
  void advance_suspicions(Clock::time_point now);
  void sweep_tombstones(Clock::time_point now);
  void expire_relays(Clock::time_point now);
  void check_probe_timeouts(Clock::time_point now,
                            const std::vector<PeerId>& neighbors);
  // Targets are drawn from the whole membership, not just `neighbors`; relays
  // for indirect probes still come from the connected neighbors.
  void start_probe(Clock::time_point now);
  void suspect(const PeerId& id, Clock::time_point now);

  PeerId self_;
  Membership& m_;
  SwimConfig cfg_;
  SendFn send_;
  SelfSealer self_sealer_;  // re-signs our record on refutation; may be empty
  UpdateFn on_update_;      // reports records the detector changed; may be empty
  void applied(const PeerInfo& p);  // apply p to the table, report it if stored

  std::uint64_t next_seq_ = 1;

  // Our outstanding probes, keyed by the seq we put in the ping. An ack counts
  // only from the target or from a relay we asked (seqs are guessable; the
  // sender is the authenticated connection's key).
  struct Probe {
    PeerId target{};
    Clock::time_point sent{};
    bool indirect_sent = false;
    std::vector<PeerId> relays;  // asked with a ping_req (<= indirect_probes)
  };
  std::map<std::uint64_t, Probe> pending_;

  // Indirect probes we are relaying for someone else: the ping we sent to the
  // target (keyed by its seq) maps back to who asked and under what seq.
  struct Relay {
    PeerId requester{};
    std::uint64_t orig_seq = 0;
    Clock::time_point when{};
    PeerId target{};  // the peer we pinged for the requester: its ack only
    bool stranger = false;  // the requester was outside our membership
  };
  std::map<std::uint64_t, Relay> relaying_;
  std::map<PeerId, std::size_t> relays_by_requester_;  // counts in relaying_
  std::size_t stranger_relays_ = 0;  // those for requesters outside the membership
  bool stranger(const PeerId& id) const;
  // Drop one relaying_ entry, keeping the counts.
  std::map<std::uint64_t, Relay>::iterator drop_relay(std::map<std::uint64_t, Relay>::iterator it);

  // Peers we currently hold as suspect, with when suspicion began and at which
  // incarnation (a higher incarnation refutes it).
  struct Suspicion {
    Clock::time_point since{};
    std::uint64_t incarnation = 0;
  };
  std::map<PeerId, Suspicion> suspects_;

  // Peers held as dead, with when we first saw them dead (for cleanup).
  std::map<PeerId, Clock::time_point> dead_since_;

  // Peers we have buried, with when, so their tombstones are lifted after
  // tombstone_ttl rather than kept forever.
  std::map<PeerId, Clock::time_point> buried_at_;

  Clock::time_point last_probe_{};
  bool probing_started_ = false;
  std::size_t rr_ = 0;  // round-robin cursor over neighbors
};

}  // namespace tier::core
