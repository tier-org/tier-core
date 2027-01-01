#include "transfer_proxy.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <set>
#include <string>

#include "tier/consensus/pbft_messages.hpp"  // kMaxRequestBytes
#include "tier/core/control.hpp"
#include "tier/crypto/random.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/net/framing.hpp"

namespace tier::node {
namespace {

constexpr auto kRedialInterval = std::chrono::seconds(3);
// How long a shard request waits for members to become reachable. It needs no
// reply, so this is only a delivery window.
constexpr auto kShardWindow = std::chrono::seconds(3);
// shard_message control frame: [ControlType::shard_message][kind][request];
// kind 2 is a client submit (ShardService::Kind::kSubmit).
constexpr std::uint8_t kShardKindSubmit = 2;
constexpr std::uint8_t kShardKindQuery = 3;  // ShardService::Kind::kQuery
// How long a module state query waits for enough matching answers.
constexpr auto kQueryWindow = std::chrono::seconds(6);
// kState answer header: [nonce:8][mda:32][seq:8].
constexpr std::size_t kStateHeader = 8 + 32 + 8;

// The registry's request bound is derived from the transport frame it must fit.
static_assert(consensus::kTransportFrameBytes == net::framing::kMaxFrameLen,
              "consensus::kMaxRequestBytes assumes net's frame bound");

std::vector<std::uint8_t> reason(const std::string& s) {
  return {s.begin(), s.end()};
}

std::string hex_of(const crypto::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s;
  s.reserve(d.size() * 2);
  for (const auto b : d) {
    s.push_back(kHex[b >> 4]);
    s.push_back(kHex[b & 0x0F]);
  }
  return s;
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
    weight_of_[id] = m.weight;
    total_weight_ += m.weight;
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
      on_vote(*v, node_.peer_id());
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

void TransferProxy::on_vote(std::span<const Byte> payload,
                            const core::PeerId& from) {
  if (ledger::decode_transfer_vote(payload)) {
    on_vote(payload);
    return;
  }
  const auto refusal = ledger::decode_transfer_refusal(payload);
  if (!refusal) {
    return;
  }
  const auto idx = ledger::committee_member_index(committee_, refusal->member_key);
  if (!idx || *idx >= members_.size() || members_[*idx] != from) {
    return;  // unsigned: only the member itself may refuse in its name
  }
  for (auto& job : jobs_) {
    if (job.tx_hash == refusal->tx_hash) {
      job.refusals[*idx] = *refusal;
    }
  }
}

bool TransferProxy::refused_beyond_quorum(const Job& job) const {
  if (job.refusals.empty()) {
    return false;
  }
  std::uint64_t refused = 0;
  for (const auto& [idx, r] : job.refusals) {
    const bool voted = std::any_of(
        job.votes.begin(), job.votes.end(), [&](const codec::Vote& v) {
          return v.member_key == committee_.members[idx].node_key;
        });
    if (!voted) {
      refused += committee_.members[idx].weight;
    }
  }
  return !ledger::is_quorum(total_weight_ - refused, total_weight_);
}

std::string TransferProxy::refusal_summary(const Job& job) {
  if (job.refusals.empty()) {
    return {};
  }
  std::size_t invalid = 0;
  std::size_t wrong_committee = 0;
  std::set<crypto::Digest256> holders;
  std::size_t conflicts = 0;
  for (const auto& [idx, r] : job.refusals) {
    switch (r.reason) {
      case ledger::VoteRefusal::conflict:
        ++conflicts;
        if (r.conflict_tx != crypto::Digest256{}) {
          holders.insert(r.conflict_tx);
        }
        break;
      case ledger::VoteRefusal::wrong_committee:
        ++wrong_committee;
        break;
      default:
        ++invalid;
        break;
    }
  }
  std::string s = "; refused by " + std::to_string(job.refusals.size()) + ":";
  if (conflicts > 0) {
    s += " " + std::to_string(conflicts) + " conflict";
    for (const auto& h : holders) {
      s += " (coin held by tx " + hex_of(h) + ")";
    }
  }
  if (invalid > 0) {
    s += " " + std::to_string(invalid) + " invalid";
  }
  if (wrong_committee > 0) {
    s += " " + std::to_string(wrong_committee) + " wrong committee";
  }
  return s;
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
  if (frame.size() - 2 > consensus::kMaxRequestBytes) {
    // The replicas would not queue it: say so now, not after the window.
    done(false, reason("the request is " + std::to_string(frame.size() - 2) +
                       " bytes, more than the " + std::to_string(consensus::kMaxRequestBytes) +
                       " the registry takes"));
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

void TransferProxy::query_module(const crypto::Digest256& mda,
                                 std::vector<Byte> query, StateDone done) {
  QueryJob job;
  crypto::random_bytes(std::span<Byte>(reinterpret_cast<Byte*>(&job.nonce),
                                       sizeof job.nonce));
  job.mda = mda;
  job.query = std::move(query);
  job.deadline = Clock::now() + kQueryWindow;
  job.done = std::move(done);
  query_jobs_.push_back(std::move(job));
  auto it = std::prev(query_jobs_.end());
  if (local_state_) {
    std::array<Byte, 8> nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) {
      nonce[i] = static_cast<Byte>(it->nonce >> (56 - 8 * i));
    }
    const auto own = local_state_(nonce, it->query);
    if (own) {
      add_answer(it, node_.peer_id(), *own);
    }
    // add_answer may have finished (and erased) the job.
  }
  tick();
}

void TransferProxy::on_shard_state(const core::PeerId& from,
                                   std::span<const Byte> payload) {
  if (payload.size() < kStateHeader || weight_of_.count(from) == 0) {
    return;  // malformed, or not from a committee member
  }
  std::uint64_t nonce = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    nonce = (nonce << 8) | payload[i];
  }
  for (auto it = query_jobs_.begin(); it != query_jobs_.end(); ++it) {
    if (it->nonce == nonce) {
      add_answer(it, from, payload);
      return;
    }
  }
}

void TransferProxy::add_answer(std::list<QueryJob>::iterator job,
                               const core::PeerId& from,
                               std::span<const Byte> payload) {
  if (payload.size() < kStateHeader) {
    return;
  }
  const auto mda = payload.subspan(8, 32);
  if (!std::equal(mda.begin(), mda.end(), job->mda.begin())) {
    return;  // that replica runs another instance
  }
  std::uint64_t seq = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    seq = (seq << 8) | payload[40 + i];
  }
  const auto answer = payload.subspan(kStateHeader);
  job->answers[from] = {seq, std::vector<Byte>(answer.begin(), answer.end())};

  // More than a third of the weight on one identical answer: at least one
  // honest replica stands behind it.
  const std::uint64_t needed = total_weight_ / 3 + 1;
  std::uint64_t agree = 0;
  const auto& mine = job->answers[from];
  std::vector<std::pair<std::uint64_t, std::uint64_t>> seqs;  // (seq, weight)
  for (const auto& [member, ans] : job->answers) {
    if (ans.second == mine.second) {
      const auto w = weight_of_.find(member);
      const std::uint64_t wt = w != weight_of_.end() ? w->second : 0;
      agree += wt;
      seqs.emplace_back(ans.first, wt);
    }
  }
  if (agree >= needed) {
    // The seq is not part of the agreement (replicas at different seqs can
    // hold the same answer): report the highest one that more than a third
    // of the weight reaches, so at least one honest replica stands behind it
    // - never a lone member's claim.
    std::sort(seqs.begin(), seqs.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    std::uint64_t vouched = 0;
    std::uint64_t reached = 0;
    for (const auto& [sq, wt] : seqs) {
      reached += wt;
      if (reached >= needed) {
        vouched = sq;
        break;
      }
    }
    StateDone done = std::move(job->done);
    std::vector<Byte> result = mine.second;
    query_jobs_.erase(job);
    done(true, vouched, std::move(result));
  }
}

void TransferProxy::tick_queries(Clock::time_point now,
                                 const std::vector<core::PeerId>& reachable) {
  for (auto it = query_jobs_.begin(); it != query_jobs_.end();) {
    QueryJob& job = *it;
    std::vector<Byte> frame;
    frame.push_back(static_cast<Byte>(core::ControlType::shard_message));
    frame.push_back(kShardKindQuery);
    for (int s = 56; s >= 0; s -= 8) {
      frame.push_back(static_cast<Byte>(job.nonce >> s));
    }
    frame.insert(frame.end(), job.query.begin(), job.query.end());
    for (const auto& id : reachable) {
      if (id != node_.peer_id() && job.sent.insert(id).second) {
        (void)node_.send_control(id, frame);
      }
    }
    if (now < job.deadline) {
      ++it;
      continue;
    }
    const std::string why =
        job.answers.empty()
            ? "no committee replica answered for this address (not a module "
              "of this network, or no replica reachable)"
            : "committee members gave different states (" +
                  std::to_string(job.answers.size()) + " answer(s)); retry";
    StateDone done = std::move(job.done);
    it = query_jobs_.erase(it);
    done(false, 0, std::vector<Byte>(why.begin(), why.end()));
  }
}

void TransferProxy::tick() {
  if (jobs_.empty() && shard_jobs_.empty() && query_jobs_.empty()) {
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
  tick_queries(now, reachable);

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
    const bool hopeless = refused_beyond_quorum(job);
    if (now >= job.deadline || hopeless) {
      const std::string why = "no quorum: " + std::to_string(job.votes.size()) +
                              " vote(s) from " +
                              std::to_string(job.sent.size()) + " of " +
                              std::to_string(members_.size()) +
                              " committee member(s) reached" +
                              refusal_summary(job);
      Done done = std::move(job.done);
      it = jobs_.erase(it);
      done(false, reason(why));
      continue;
    }
    ++it;
  }
}

}  // namespace tier::node
