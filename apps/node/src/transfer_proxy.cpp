#include "transfer_proxy.hpp"

#include <algorithm>
#include <string>

#include "tier/core/control.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"

namespace tier::node {
namespace {

constexpr auto kRedialInterval = std::chrono::seconds(3);
// How long a shard request waits for members to become reachable. It needs no
// reply, so this is only a delivery window.
constexpr auto kShardWindow = std::chrono::seconds(3);
// shard_message control frame: [ControlType::shard_message][kind][request];
// kind 2 is a client submit (ShardService::Kind::kSubmit).
constexpr std::uint8_t kShardKindSubmit = 2;

std::vector<std::uint8_t> reason(const std::string& s) {
  return {s.begin(), s.end()};
}

}  // namespace

std::optional<std::pair<std::string, std::uint16_t>> split_host_port(
    const std::string& addr) {
  const std::size_t colon = addr.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= addr.size()) {
    return std::nullopt;
  }
  std::string host = addr.substr(0, colon);
  const std::string port_str = addr.substr(colon + 1);
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  if (host.empty() || port_str.size() > 5 ||
      !std::all_of(port_str.begin(), port_str.end(),
                   [](char c) { return c >= '0' && c <= '9'; })) {
    return std::nullopt;
  }
  const unsigned long port = std::stoul(port_str);
  if (port == 0 || port > 65535) {
    return std::nullopt;
  }
  return std::make_pair(host, static_cast<std::uint16_t>(port));
}

TransferProxy::TransferProxy(net::Node& node, codec::CommitteeVersion committee,
                             LocalVote local_vote, LocalCommit local_commit,
                             std::chrono::milliseconds timeout)
    : node_(node),
      committee_(std::move(committee)),
      local_vote_(std::move(local_vote)),
      local_commit_(std::move(local_commit)),
      committee_hash_(codec::committee_version_hash(committee_)),
      timeout_(timeout) {
  for (const auto& m : committee_.members) {
    const auto d =
        crypto::sha256(crypto::ByteSpan(m.node_key.data(), m.node_key.size()));
    core::PeerId id{};
    std::copy(d.begin(), d.end(), id.begin());
    members_.push_back(id);
  }
}

void TransferProxy::submit(std::span<const Byte> submit_msg, Done done) {
  auto transfer = ledger::decode_transfer_submit(submit_msg);
  if (!transfer) {
    done(false, reason("malformed transfer"));
    return;
  }
  if (transfer->body.network_id != committee_.network_id ||
      transfer->body.committee_hash != committee_hash_) {
    done(false, reason("transfer is for another network or committee"));
    return;
  }
  Job job;
  job.tx_hash = ledger::transfer_hash(*transfer);
  job.transfer = std::move(*transfer);
  job.submit.assign(submit_msg.begin(), submit_msg.end());
  job.deadline = Clock::now() + timeout_;
  job.done = std::move(done);
  jobs_.push_back(std::move(job));
  if (local_vote_) {
    if (const auto v = local_vote_(submit_msg)) {
      on_vote(*v);
    }
  }
  tick();  // reach the members we already hold connections to right away
}

void TransferProxy::on_vote(std::span<const Byte> payload) {
  const auto vote = ledger::decode_transfer_vote(payload);
  if (!vote) {
    return;
  }
  for (auto& job : jobs_) {
    if (!ledger::verify_vote(*vote, committee_, job.tx_hash)) {
      continue;
    }
    const bool dup = std::any_of(
        job.votes.begin(), job.votes.end(), [&](const codec::Vote& v) {
          return v.member_key == vote->member_key;
        });
    if (!dup) {
      job.votes.push_back(*vote);
    }
  }
}

void TransferProxy::dial_missing(Clock::time_point now,
                                 const std::vector<core::PeerId>& connected) {
  for (const auto& id : members_) {
    if (id == node_.peer_id() ||
        std::find(connected.begin(), connected.end(), id) != connected.end()) {
      continue;
    }
    auto& last = last_dial_[id];
    if (last != Clock::time_point{} && now - last < kRedialInterval) {
      continue;
    }
    const auto info = node_.membership().find(id);
    if (!info) {
      continue;
    }
    for (const auto& addr : info->addresses) {
      if (const auto hp = split_host_port(addr)) {
        last = now;
        node_.connect(hp->first, hp->second);
        break;
      }
    }
  }
}

void TransferProxy::submit_shard(std::span<const Byte> frame, Done done) {
  if (frame.size() < 3 ||
      frame[0] != static_cast<Byte>(core::ControlType::shard_message) ||
      frame[1] != kShardKindSubmit) {
    done(false, reason("not a shard submit frame"));
    return;
  }
  ShardJob job;
  job.frame.assign(frame.begin(), frame.end());
  job.deadline = Clock::now() + kShardWindow;
  job.done = std::move(done);
  if (local_shard_) {
    local_shard_(frame);
    job.local = true;
  }
  shard_jobs_.push_back(std::move(job));
  tick();
}

void TransferProxy::tick_shard(Clock::time_point now,
                               const std::vector<core::PeerId>& reachable) {
  const core::PeerId& self = node_.peer_id();
  const std::size_t others = static_cast<std::size_t>(
      std::count_if(members_.begin(), members_.end(),
                    [&self](const core::PeerId& id) { return id != self; }));
  for (auto it = shard_jobs_.begin(); it != shard_jobs_.end();) {
    ShardJob& job = *it;
    for (const auto& id : reachable) {
      if (id != self && job.sent.insert(id).second) {
        (void)node_.send_control(id, job.frame);
      }
    }
    if (job.sent.size() < others && now < job.deadline) {
      ++it;
      continue;
    }
    const std::size_t total = job.sent.size() + (job.local ? 1U : 0U);
    const bool ok = total > 0;
    const std::string why =
        ok ? "submitted to " + std::to_string(total) + " of " +
                 std::to_string(members_.size()) + " committee member(s)"
           : "no committee member reachable";
    Done done = std::move(job.done);
    it = shard_jobs_.erase(it);
    done(ok, reason(why));
  }
}

void TransferProxy::tick() {
  if (jobs_.empty() && shard_jobs_.empty()) {
    return;
  }
  const auto now = Clock::now();
  const auto connected = node_.connected_peers();
  std::vector<core::PeerId> reachable;
  for (const auto& id : members_) {
    if (std::find(connected.begin(), connected.end(), id) != connected.end()) {
      reachable.push_back(id);
    }
  }
  dial_missing(now, connected);
  tick_shard(now, reachable);

  for (auto it = jobs_.begin(); it != jobs_.end();) {
    Job& job = *it;
    for (const auto& id : reachable) {
      if (job.sent.insert(id).second) {
        (void)node_.send_control(id, job.submit);
      }
    }
    if (auto cert =
            ledger::assemble_certificate(job.votes, committee_, job.tx_hash)) {
      auto commit = ledger::encode_transfer_commit(job.transfer, *cert);
      for (const auto& id : reachable) {
        (void)node_.send_control(id, commit);
      }
      if (local_commit_) {
        local_commit_(commit);
      }
      Done done = std::move(job.done);
      it = jobs_.erase(it);
      done(true, std::move(commit));
      continue;
    }
    if (now >= job.deadline) {
      const std::string why = "no quorum: " + std::to_string(job.votes.size()) +
                              " vote(s) from " +
                              std::to_string(job.sent.size()) + " of " +
                              std::to_string(members_.size()) +
                              " committee member(s) reached";
      Done done = std::move(job.done);
      it = jobs_.erase(it);
      done(false, reason(why));
      continue;
    }
    ++it;
  }
}

}  // namespace tier::node
