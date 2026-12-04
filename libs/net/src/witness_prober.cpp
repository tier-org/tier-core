#include "tier/net/witness_prober.hpp"

#include <algorithm>
#include <exception>
#include <utility>

#include "host_port.hpp"

namespace tier::net {
namespace {

// The addresses of a record worth probing: well-formed, concrete (not a
// wildcard bind a peer has not corrected yet), at most `max` of them.
std::vector<std::string> probe_addresses(const std::vector<std::string>& in,
                                         std::size_t max) {
  std::vector<std::string> out;
  for (const std::string& a : in) {
    if (out.size() >= max) {
      break;
    }
    const auto hp = detail::split_host_port(a);
    if (!hp || hp->first.empty() || hp->first == "::" ||
        hp->first == "0.0.0.0") {
      continue;
    }
    if (std::find(out.begin(), out.end(), a) == out.end()) {
      out.push_back(a);
    }
  }
  return out;
}

// A fixed per-node offset into the interval, so a node's rounds do not all
// line up with every other node's after a restart (no thundering herd).
std::chrono::milliseconds spread(const tier::core::PeerId& id,
                                 std::chrono::milliseconds interval) {
  const auto span = static_cast<std::uint64_t>(std::max<std::int64_t>(
      interval.count(), 1));
  std::uint64_t h = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    h = (h << 8) | id[i];
  }
  return std::chrono::milliseconds(static_cast<std::int64_t>(h % span));
}

}  // namespace

WitnessProber::WitnessProber(tier::core::PeerId self, Options options,
                             Transport transport)
    : self_(self), options_(options), transport_(std::move(transport)) {}

void WitnessProber::tick(
    Clock::time_point now, std::uint64_t unix_now,
    const std::function<std::vector<tier::core::PeerInfo>()>& records) {
  if (!synced_ || now - last_sync_ >= options_.sync_interval) {
    sync(now, unix_now, records());
    last_sync_ = now;
    synced_ = true;
  }

  // Expire probes that never completed a handshake.
  std::vector<ConnId> expired;
  for (const auto& [conn, probe] : in_flight_) {
    if (probe.deadline <= now) {
      expired.push_back(conn);
    }
  }
  for (const ConnId conn : expired) {
    const InFlight probe = in_flight_.at(conn);
    in_flight_.erase(conn);
    if (transport_.abandon) {
      transport_.abandon(conn);
    }
    finish(probe, unix_now, false, "timeout", {}, {});
  }

  for (auto& [id, peer] : peers_) {
    if (peer.pending == 0 && !peer.status.addresses.empty() &&
        peer.next_due <= now) {
      // A round needs a slot per address; when the cap is reached the round
      // waits for the next tick instead of being split. With nothing in flight
      // it always starts, so a node with more addresses than the cap is never
      // starved.
      if (!in_flight_.empty() && in_flight_.size() +
                                         peer.status.addresses.size() >
                                     options_.max_in_flight) {
        break;
      }
      start_round(peer, now, unix_now);
    }
  }
}

void WitnessProber::sync(Clock::time_point now, std::uint64_t unix_now,
                         const std::vector<tier::core::PeerInfo>& records) {
  std::map<tier::core::PeerId, bool> present;
  for (const tier::core::PeerInfo& r : records) {
    if (r.id == self_ || !tier::core::is_infrastructure(r.roles)) {
      continue;  // only the backbone is probed; edge clients are never dialed
    }
    auto it = peers_.find(r.id);
    if (it == peers_.end()) {
      if (peers_.size() >= options_.max_peers) {
        continue;
      }
      Peer fresh;
      fresh.status.id = r.id;
      fresh.status.first_seen_unix = unix_now;
      fresh.next_due = now + spread(r.id, options_.interval);
      it = peers_.emplace(r.id, std::move(fresh)).first;
    }
    Peer& peer = it->second;
    present[r.id] = true;
    peer.last_present = now;
    peer.status.in_membership = true;
    peer.status.roles = r.roles;
    peer.status.incarnation = r.incarnation;
    peer.status.liveness = r.liveness;
    if (!r.version.empty()) {
      peer.status.version = r.version;
    }
    // Adopt the advertised address set, keeping the counters of addresses that
    // stay. An empty set (a liveness-only update) keeps the known addresses.
    const auto addrs = probe_addresses(r.addresses, options_.max_addresses);
    if (!addrs.empty()) {
      std::vector<AddressStatus> next;
      next.reserve(addrs.size());
      for (const std::string& a : addrs) {
        if (const AddressStatus* known = find_address(peer, a)) {
          next.push_back(*known);
        } else {
          AddressStatus fresh;
          fresh.address = a;
          next.push_back(std::move(fresh));
        }
      }
      peer.status.addresses = std::move(next);
    }
  }

  // Nodes no longer in the view stay tracked (and probed at their last known
  // addresses) until the retention window passes.
  for (auto it = peers_.begin(); it != peers_.end();) {
    if (present.count(it->first) != 0) {
      ++it;
      continue;
    }
    it->second.status.in_membership = false;
    if (now - it->second.last_present > options_.retention) {
      for (auto f = in_flight_.begin(); f != in_flight_.end();) {
        if (f->second.peer == it->first) {
          if (transport_.abandon) {
            transport_.abandon(f->first);
          }
          f = in_flight_.erase(f);
        } else {
          ++f;
        }
      }
      it = peers_.erase(it);
    } else {
      ++it;
    }
  }
}

void WitnessProber::start_round(Peer& peer, Clock::time_point now,
                                std::uint64_t unix_now) {
  peer.next_due = now + options_.interval;
  peer.pending = peer.status.addresses.size();
  peer.round_ok = false;
  // Copy the targets: a failure recorded below may complete the round, and the
  // address entries must not be iterated while being updated.
  std::vector<std::string> targets;
  targets.reserve(peer.status.addresses.size());
  for (const AddressStatus& a : peer.status.addresses) {
    targets.push_back(a.address);
  }
  for (const std::string& address : targets) {
    InFlight probe{peer.status.id, address, now + options_.timeout};
    const auto hp = detail::split_host_port(address);
    std::optional<ConnId> conn;
    if (hp && transport_.dial) {
      try {
        conn = transport_.dial(hp->first, hp->second);
      } catch (const std::exception&) {
        conn.reset();  // an unroutable address is a failed probe, not a crash
      }
    }
    if (conn) {
      in_flight_[*conn] = std::move(probe);
    } else {
      finish(probe, unix_now, false, "dial_failed", {}, {});
    }
  }
}

void WitnessProber::on_outcome(std::uint64_t unix_now, ConnId conn,
                               const tier::core::PeerId& proven,
                               std::chrono::microseconds handshake,
                               std::chrono::microseconds rtt) {
  const auto it = in_flight_.find(conn);
  if (it == in_flight_.end()) {
    return;
  }
  const InFlight probe = it->second;
  in_flight_.erase(it);
  const bool ok = proven == probe.peer;
  finish(probe, unix_now, ok, ok ? "" : "wrong_identity", handshake, rtt);
}

void WitnessProber::finish(const InFlight& probe, std::uint64_t unix_now,
                           bool ok, const char* error,
                           std::chrono::microseconds handshake,
                           std::chrono::microseconds rtt) {
  const auto it = peers_.find(probe.peer);
  if (it == peers_.end()) {
    return;
  }
  Peer& peer = it->second;
  if (AddressStatus* a = find_address(peer, probe.address)) {
    a->probed = true;
    a->reachable = ok;
    a->last_probe_unix = unix_now;
    ++a->total;
    if (ok) {
      ++a->ok;
      a->last_ok_unix = unix_now;
      a->handshake = handshake;
      a->rtt = rtt;
      a->error.clear();
    } else {
      a->error = error;
    }
  }
  peer.round_ok = peer.round_ok || ok;
  if (peer.pending == 0) {
    return;  // not part of an open round (defensive)
  }
  --peer.pending;
  if (peer.pending == 0) {
    PeerStatus& s = peer.status;
    s.probed = true;
    s.reachable = peer.round_ok;
    ++s.total;
    if (peer.round_ok) {
      ++s.ok;
      s.last_ok_unix = unix_now;
    }
  }
}

WitnessProber::AddressStatus* WitnessProber::find_address(
    Peer& peer, const std::string& address) {
  for (AddressStatus& a : peer.status.addresses) {
    if (a.address == address) {
      return &a;
    }
  }
  return nullptr;
}

std::vector<WitnessProber::PeerStatus> WitnessProber::status() const {
  std::vector<PeerStatus> out;
  out.reserve(peers_.size());
  for (const auto& [id, peer] : peers_) {
    out.push_back(peer.status);
  }
  return out;
}

}  // namespace tier::net
