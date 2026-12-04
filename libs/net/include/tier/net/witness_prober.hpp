#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "tier/core/membership.hpp"
#include "tier/net/endpoint.hpp"

namespace tier::net {

// The witness role's reachability prober. On a fixed interval it dials every
// address of every backbone node with a short-lived probe connection and keeps,
// per node and per address, the latest result plus success counters. That is
// an external measurement: it shows whether a node actually accepts QUIC on the
// address it advertises (an open UDP port, a working IPv6 route), which the
// SWIM view - the network's shared opinion of liveness - cannot.
//
// Transport-agnostic and clock-injected, like the SWIM detector: the owner
// supplies dial/abandon callbacks, feeds completed handshakes back through
// on_outcome and calls tick regularly. All state is in memory; counters start
// at zero when the process starts.
class WitnessProber {
 public:
  using Clock = std::chrono::steady_clock;

  struct Options {
    // How often each node is probed (all of its addresses at once).
    std::chrono::milliseconds interval{60000};
    // A probe with no completed handshake by then counts as a failure.
    std::chrono::milliseconds timeout{5000};
    // How often the target list is refreshed from the membership view.
    std::chrono::milliseconds sync_interval{5000};
    // A node that left the membership view (e.g. declared dead) is still
    // probed at its last known addresses - so the status shows it as down
    // rather than dropping it - until it has been absent this long.
    std::chrono::milliseconds retention{std::chrono::hours(24)};
    // Bounds: the backbone is open to self-declared nodes, so the tracked set,
    // the addresses per node and the probes in flight are all capped.
    std::size_t max_peers = 4096;
    std::size_t max_addresses = 4;
    std::size_t max_in_flight = 64;
  };

  struct Transport {
    // Start a probe of ip:port; std::nullopt if it could not even be started
    // (e.g. an address family this host cannot use).
    std::function<std::optional<ConnId>(const std::string& ip,
                                         std::uint16_t port)>
        dial;
    // Give up on a probe that timed out.
    std::function<void(ConnId)> abandon;
  };

  struct AddressStatus {
    std::string address;  // "ip:port" as advertised by the node
    bool probed = false;  // at least one probe finished
    bool reachable = false;
    std::uint64_t ok = 0;
    std::uint64_t total = 0;
    std::uint64_t last_probe_unix = 0;
    std::uint64_t last_ok_unix = 0;
    // From the last successful probe.
    std::chrono::microseconds handshake{0};
    std::chrono::microseconds rtt{0};
    // Why the last probe failed: "timeout", "dial_failed", "wrong_identity"
    // (something else answers on that address). Empty after a success.
    std::string error;
  };

  struct PeerStatus {
    tier::core::PeerId id{};
    // Last values seen in the membership view.
    tier::core::RoleSet roles = 0;
    std::string version;
    std::uint64_t incarnation = 0;
    tier::core::Liveness liveness = tier::core::Liveness::alive;
    bool in_membership = false;
    std::uint64_t first_seen_unix = 0;
    // One sample per probe round: reachable if any address answered.
    bool probed = false;
    bool reachable = false;
    std::uint64_t ok = 0;
    std::uint64_t total = 0;
    std::uint64_t last_ok_unix = 0;
    std::vector<AddressStatus> addresses;
  };

  WitnessProber(tier::core::PeerId self, Options options, Transport transport);

  // Refresh targets (at most every sync_interval; `records` is called only
  // then), expire timed-out probes and start the rounds that are due.
  void tick(Clock::time_point now, std::uint64_t unix_now,
            const std::function<std::vector<tier::core::PeerInfo>()>& records);

  // A probe's handshake completed; `proven` is the id the remote proved
  // (SHA-256 of its key). Unknown handles are ignored.
  void on_outcome(std::uint64_t unix_now, ConnId conn,
                  const tier::core::PeerId& proven,
                  std::chrono::microseconds handshake,
                  std::chrono::microseconds rtt);

  // Every tracked node, ordered by id.
  [[nodiscard]] std::vector<PeerStatus> status() const;

  [[nodiscard]] const Options& options() const noexcept { return options_; }
  [[nodiscard]] std::size_t in_flight() const noexcept {
    return in_flight_.size();
  }

 private:
  struct Peer {
    PeerStatus status;
    Clock::time_point next_due{};
    Clock::time_point last_present{};
    std::size_t pending = 0;  // probes of the current round still open
    bool round_ok = false;
  };
  struct InFlight {
    tier::core::PeerId peer{};
    std::string address;
    Clock::time_point deadline{};
  };

  void sync(Clock::time_point now, std::uint64_t unix_now,
            const std::vector<tier::core::PeerInfo>& records);
  void start_round(Peer& peer, Clock::time_point now, std::uint64_t unix_now);
  void finish(const InFlight& probe, std::uint64_t unix_now, bool ok,
              const char* error, std::chrono::microseconds handshake,
              std::chrono::microseconds rtt);
  static AddressStatus* find_address(Peer& peer, const std::string& address);

  tier::core::PeerId self_;
  Options options_;
  Transport transport_;
  std::map<tier::core::PeerId, Peer> peers_;
  std::map<ConnId, InFlight> in_flight_;
  Clock::time_point last_sync_{};
  bool synced_ = false;
};

}  // namespace tier::net
