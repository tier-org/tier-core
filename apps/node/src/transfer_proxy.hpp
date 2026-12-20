#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/codec/vote.hpp"
#include "tier/core/membership.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/net/node.hpp"

namespace tier::node {

// Drives a client's signed transfer through the payment committee on the
// node's own connections - the daemon-side replacement for the CLI's ephemeral
// submit_and_commit. The client signed the transfer; the node only carries it:
//
//   submit -> send transfer_submit to every committee member it can reach
//          -> collect transfer_vote replies (on_vote)
//          -> assemble a quorum certificate
//          -> send transfer_commit to the members, report the commit bundle
//
// Non-blocking: submit() starts a job and tick() advances every job once per
// loop iteration; each job ends with exactly one done(ok, detail) call. On
// success `detail` is the encoded transfer_commit (transfer + certificate) -
// the proof a recipient needs to spend the new coins. On failure it is a short
// human-readable reason.
//
// Votes carry no transaction id, so a vote is attributed to every pending job
// whose tx_hash it verifies against (verify_vote); others drop it.
class TransferProxy {
 public:
  using Byte = std::uint8_t;
  using Clock = std::chrono::steady_clock;
  using Done = std::function<void(bool ok, std::vector<Byte> detail)>;
  // When this node is itself a committee member it cannot send the submit to
  // itself over the network; these run its own validator logic instead (the
  // same callbacks registered as Node::on_transfer_submit / _commit).
  using LocalVote = std::function<std::optional<std::vector<Byte>>(
      std::span<const Byte> submit)>;
  using LocalCommit = std::function<void(std::span<const Byte> commit)>;
  // When this node runs the multisig shard itself it hands a client's shard
  // request to its own ShardService (a frame cannot be sent to oneself).
  using LocalShard = std::function<void(std::span<const Byte> frame)>;

  TransferProxy(net::Node& node, codec::CommitteeVersion committee,
                LocalVote local_vote = {}, LocalCommit local_commit = {},
                std::chrono::milliseconds timeout = std::chrono::seconds(8));

  // Start one submission. `submit_msg` is a transfer_submit control message
  // (tier::ledger::encode_transfer_submit). A malformed one, or a transfer for
  // another committee, fails at once through `done`.
  void submit(std::span<const Byte> submit_msg, Done done);

  // Forward a client's shard request to the committee: `frame` must be a
  // shard_message control frame of kind kSubmit ([shard_message][2][request]);
  // any other kind is refused (clients do not speak PBFT or sync). Fire and
  // forget, like the shard protocol itself: done(true, "...") once the frame
  // went to every member (or the window closed with at least one), done(false)
  // if no member could be reached. Acceptance is decided later by the shard.
  void submit_shard(std::span<const Byte> frame, Done done);

  // Run shard requests locally too (this node is a shard replica).
  void set_local_shard(LocalShard local) { local_shard_ = std::move(local); }

  // A transfer_vote arrived (wire Node::on_transfer_vote to this).
  void on_vote(std::span<const Byte> payload);

  // Advance every job: reach more members, check for quorum, expire.
  void tick();

  [[nodiscard]] std::size_t pending() const noexcept {
    return jobs_.size() + shard_jobs_.size();
  }

 private:
  struct Job {
    ledger::Transfer transfer;
    std::vector<Byte> submit;
    crypto::Digest256 tx_hash{};
    std::set<core::PeerId> sent;
    std::vector<codec::Vote> votes;
    Clock::time_point deadline;
    Done done;
  };

  struct ShardJob {
    std::vector<Byte> frame;
    std::set<core::PeerId> sent;
    bool local = false;
    Clock::time_point deadline;
    Done done;
  };

  void tick_shard(Clock::time_point now,
                  const std::vector<core::PeerId>& reachable);

  // Dial committee members that gossip an address but are not connected,
  // at most once per redial interval each.
  void dial_missing(Clock::time_point now,
                    const std::vector<core::PeerId>& connected);

  net::Node& node_;
  codec::CommitteeVersion committee_;
  LocalVote local_vote_;
  LocalCommit local_commit_;
  LocalShard local_shard_;
  crypto::Digest256 committee_hash_{};
  std::chrono::milliseconds timeout_;
  std::vector<core::PeerId> members_;  // sha256(node_key) per member
  std::map<core::PeerId, Clock::time_point> last_dial_;
  std::list<Job> jobs_;
  std::list<ShardJob> shard_jobs_;
};

// Split "ip:port" / "[v6]:port" into host and port. nullopt if malformed.
[[nodiscard]] std::optional<std::pair<std::string, std::uint16_t>>
split_host_port(const std::string& addr);

}  // namespace tier::node
