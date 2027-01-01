#include "tier/core/swim.hpp"

#include <algorithm>
#include <utility>

#include "tier/core/control.hpp"

namespace tier::core {

FailureDetector::FailureDetector(PeerId self, Membership& membership,
                                 SwimConfig cfg, SendFn send)
    : self_(self), m_(membership), cfg_(cfg), send_(std::move(send)) {}

void FailureDetector::applied(const PeerInfo& p) {
  if (m_.apply(p) && on_update_) {
    on_update_(p);
  }
}

void FailureDetector::tick(Clock::time_point now,
                           const std::vector<PeerId>& neighbors) {
  refute_if_accused();
  scan_membership(now);
  expire_relays(now);
  check_probe_timeouts(now, neighbors);
  advance_suspicions(now);
  sweep_tombstones(now);

  if (!probing_started_ || now - last_probe_ >= cfg_.probe_period) {
    start_probe(now);
    last_probe_ = now;
    probing_started_ = true;
  }
}

// A node never lets itself be held suspect or dead: seeing such a report about
// itself, it raises its incarnation above the accusation and re-asserts alive.
// The higher incarnation supersedes the suspicion wherever it is gossiped.
void FailureDetector::refute_if_accused() {
  const auto self = m_.find(self_);
  if (!self || self->liveness == Liveness::alive) {
    return;
  }
  PeerInfo me = *self;
  // Saturate rather than wrap at the ceiling: a wrapped-to-zero incarnation
  // would lose to the stored accusation and leave us stuck dead. With
  // owner-signed membership no peer can push our incarnation here (only our own
  // signed records change it), so the ceiling is unreachable in practice; this
  // only makes the edge defined.
  if (me.incarnation != UINT64_MAX) {
    me.incarnation = self->incarnation + 1;
  }
  me.liveness = Liveness::alive;
  if (self_sealer_) {
    me = self_sealer_(me);  // re-sign: incarnation is a signed field
  }
  applied(me);
  suspects_.erase(self_);
  dead_since_.erase(self_);
}

// Reconcile detector state with the table, which gossip also mutates: pick up
// suspicions and deaths learned from peers, and drop our own when a higher
// incarnation (a refutation or recovery) has overwritten them.
void FailureDetector::scan_membership(Clock::time_point now) {
  for (const PeerInfo& p : m_.snapshot()) {
    if (p.id == self_) {
      continue;
    }
    switch (p.liveness) {
      case Liveness::suspect: {
        auto [it, inserted] = suspects_.try_emplace(p.id);
        if (inserted || p.incarnation > it->second.incarnation) {
          it->second = Suspicion{now, p.incarnation};  // (re)start the clock
        }
        dead_since_.erase(p.id);
        break;
      }
      case Liveness::dead:
        suspects_.erase(p.id);
        dead_since_.try_emplace(p.id, now);
        break;
      case Liveness::alive: {
        const auto it = suspects_.find(p.id);
        if (it != suspects_.end() && p.incarnation > it->second.incarnation) {
          suspects_.erase(it);  // refuted
        }
        dead_since_.erase(p.id);  // recovered at a higher incarnation
        break;
      }
    }
  }
}

void FailureDetector::expire_relays(Clock::time_point now) {
  for (auto it = relaying_.begin(); it != relaying_.end();) {
    if (now - it->second.when >= cfg_.probe_period) {
      it = drop_relay(it);  // the requester's period is over; useless now
    } else {
      ++it;
    }
  }
}

bool FailureDetector::stranger(const PeerId& id) const {
  const auto info = m_.find(id);
  return !info || info->liveness == Liveness::dead;
}

std::map<std::uint64_t, FailureDetector::Relay>::iterator FailureDetector::drop_relay(
    std::map<std::uint64_t, Relay>::iterator it) {
  const auto n = relays_by_requester_.find(it->second.requester);
  if (n != relays_by_requester_.end() && --n->second == 0) {
    relays_by_requester_.erase(n);
  }
  if (it->second.stranger && stranger_relays_ > 0) {
    --stranger_relays_;
  }
  return relaying_.erase(it);
}

void FailureDetector::check_probe_timeouts(
    Clock::time_point now, const std::vector<PeerId>& neighbors) {
  for (auto it = pending_.begin(); it != pending_.end();) {
    Probe& pr = it->second;
    const auto age = now - pr.sent;
    if (age >= cfg_.probe_period) {
      suspect(pr.target, now);  // no ack, direct or indirect, within the period
      it = pending_.erase(it);
      continue;
    }
    if (!pr.indirect_sent && age >= cfg_.ping_timeout) {
      pr.indirect_sent = true;
      std::size_t sent = 0;
      for (const PeerId& relay : neighbors) {
        if (sent >= cfg_.indirect_probes) {
          break;
        }
        if (relay == pr.target || relay == self_) {
          continue;
        }
        send_(relay, encode_ping_req(it->first, pr.target));
        pr.relays.push_back(relay);
        ++sent;
      }
    }
    ++it;
  }
}

void FailureDetector::suspect(const PeerId& id, Clock::time_point now) {
  const auto cur = m_.find(id);
  if (!cur || cur->liveness != Liveness::alive) {
    return;  // unknown, or already suspect/dead
  }
  PeerInfo s = *cur;
  s.liveness = Liveness::suspect;  // same incarnation: suspect supersedes alive
  applied(s);
  suspects_[id] = Suspicion{now, s.incarnation};
}

void FailureDetector::advance_suspicions(Clock::time_point now) {
  // suspect -> dead once the suspicion has stood long enough unrefuted.
  for (auto it = suspects_.begin(); it != suspects_.end();) {
    const PeerId id = it->first;
    const auto cur = m_.find(id);
    if (!cur || cur->liveness == Liveness::alive) {
      it = suspects_.erase(it);  // removed or refuted
      continue;
    }
    if (cur->liveness == Liveness::dead) {
      dead_since_.try_emplace(id, now);
      it = suspects_.erase(it);
      continue;
    }
    if (now - it->second.since >= cfg_.suspicion_timeout) {
      PeerInfo dead = *cur;
      dead.liveness = Liveness::dead;  // same incarnation: dead supersedes suspect
      applied(dead);
      dead_since_[id] = now;
      it = suspects_.erase(it);
      continue;
    }
    ++it;
  }

  // dead -> removed after the cleanup grace.
  for (auto it = dead_since_.begin(); it != dead_since_.end();) {
    const auto cur = m_.find(it->first);
    if (!cur || cur->liveness != Liveness::dead) {
      it = dead_since_.erase(it);  // gone or recovered
      continue;
    }
    if (now - it->second >= cfg_.dead_cleanup) {
      // Bury rather than plainly remove: a tombstone keeps a laggard's gossip
      // from re-inserting the peer the instant we drop it.
      m_.bury(it->first, cur->incarnation);
      buried_at_[it->first] = now;
      it = dead_since_.erase(it);
      continue;
    }
    ++it;
  }
}

void FailureDetector::sweep_tombstones(Clock::time_point now) {
  for (auto it = buried_at_.begin(); it != buried_at_.end();) {
    if (now - it->second >= cfg_.tombstone_ttl) {
      m_.forget(it->first);  // suppression window over; learnable again
      it = buried_at_.erase(it);
    } else {
      ++it;
    }
  }
}

void FailureDetector::start_probe(Clock::time_point now) {
  // Draw targets from the whole membership, not just directly connected
  // neighbors: a peer we know of but hold no connection to (never dialed, or
  // dead) must still be probed or it would never be suspected and would linger
  // forever. A reachable such peer is refuted by an indirect probe a neighbor
  // relays for us (check_probe_timeouts); a truly gone one ages out to dead.
  std::vector<PeerId> targets;
  for (const PeerInfo& p : m_.snapshot()) {
    if (p.id == self_ || p.liveness == Liveness::dead) {
      continue;  // never probe ourselves or a peer we have already buried
    }
    targets.push_back(p.id);
  }
  const std::size_t n = targets.size();
  if (n == 0) {
    return;
  }
  for (std::size_t off = 0; off < n; ++off) {
    const PeerId& cand = targets[(rr_ + off) % n];
    bool already = false;
    for (const auto& [seq, pr] : pending_) {
      if (pr.target == cand) {
        already = true;
        break;
      }
    }
    if (already) {
      continue;
    }
    const std::uint64_t seq = next_seq_++;
    pending_[seq] = Probe{cand, now, false, {}};
    send_(cand, encode_ping(seq));
    rr_ = (rr_ + off + 1) % n;
    return;
  }
}

bool FailureDetector::handle(Clock::time_point now, const PeerId& from,
                             std::span<const std::uint8_t> msg) {
  const auto type = peek_control_type(msg);
  if (!type) {
    return false;
  }
  switch (*type) {
    case ControlType::ping: {
      const auto p = decode_ping(msg);
      if (p) {
        send_(from, encode_ack(p->seq));
      }
      return true;
    }
    case ControlType::ack: {
      const auto a = decode_ack(msg);
      if (!a) {
        return true;
      }
      if (const auto itp = pending_.find(a->seq); itp != pending_.end()) {
        const Probe& pr = itp->second;
        if (from == pr.target ||
            std::find(pr.relays.begin(), pr.relays.end(), from) != pr.relays.end()) {
          pending_.erase(itp);  // our probe succeeded
        }
        return true;  // another peer's ack for this seq proves nothing
      }
      if (const auto itr = relaying_.find(a->seq);
          itr != relaying_.end() && itr->second.target == from) {
        send_(itr->second.requester, encode_ack(itr->second.orig_seq));
        (void)drop_relay(itr);  // relayed the target's ack back to the requester
      }
      return true;
    }
    case ControlType::ping_req: {
      const auto pr = decode_ping_req(msg);
      const bool outsider = stranger(from);
      if (pr && pr->target != self_ && pr->target != from &&
          (!outsider || stranger_relays_ < kMaxRelays) &&
          relays_by_requester_[from] < kMaxRelaysPerRequester) {
        const std::uint64_t relay_seq = next_seq_++;
        relaying_[relay_seq] = Relay{from, pr->seq, now, pr->target, outsider};
        ++relays_by_requester_[from];
        stranger_relays_ += outsider ? 1U : 0U;
        send_(pr->target, encode_ping(relay_seq));
      } else if (const auto it = relays_by_requester_.find(from);
                 it != relays_by_requester_.end() && it->second == 0) {
        relays_by_requester_.erase(it);
      }
      return true;
    }
    case ControlType::membership:
    case ControlType::observed_addr:
    case ControlType::enc_keys:
    case ControlType::app_sealed:
    case ControlType::presence_register:
    case ControlType::presence_lookup:
    case ControlType::presence_result:
    case ControlType::user_register:
    case ControlType::user_deregister:
    case ControlType::user_lookup:
    case ControlType::user_result:
    case ControlType::hole_punch_request:
    case ControlType::hole_punch_signal:
    case ControlType::relay_data:
    case ControlType::transfer_submit:
    case ControlType::transfer_vote:
    case ControlType::transfer_commit:
    case ControlType::shard_message:
    case ControlType::keeper_message:
      return false;  // not ours; the caller handles these
  }
  return false;
}

}  // namespace tier::core
