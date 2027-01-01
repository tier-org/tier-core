#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/consensus/pbft_messages.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"

// Minimal PBFT shard-ordering engine (see
// docs-internal/stateful-modules-shards-design.md section 2). One replica of a
// small fixed committee totally-orders client requests and, per committed seq,
// produces a quorum certificate (codec::Certificate) over the request's result
// commitment - the shard certificate the ledger layer already knows how to
// verify.
//
// Transport-agnostic, in the same mould as core::FailureDetector: the clock is
// injected (every entry point takes `now`), outgoing messages leave through a
// SendFn, received messages are fed back through handle(). Module execution is
// injected through an ExecuteFn so the pure apply() stays out of the engine.
//
// Scope: single in-flight slot (seq advances strictly one at a time), normal
// case (pre-prepare / prepare / commit) plus leader-failure view-change. No
// pipelining, no watermark window - low-frequency money modules do not need it,
// and a single slot keeps speculative execution against a stable committed
// state trivially correct.
namespace tier::consensus {

struct PbftConfig {
  // Base view-change timeout; it doubles with each consecutive timed-out view
  // (exponential backoff) so it eventually outlasts asynchrony.
  std::chrono::milliseconds view_change_timeout{2000};
};

// Executes a request against the current committed state WITHOUT mutating it,
// returning the 32-byte commitment the shard certifies for that request (the
// substrate uses H(state' || outputs)). nullopt means the request cannot be
// applied to the current state; the replica then refuses to order it. Must be
// pure and deterministic across replicas.
using ExecuteFn = std::function<std::optional<tier::crypto::Digest256>(ByteSpan request)>;

// A committed, totally-ordered decision and its shard certificate.
struct Decision {
  std::uint64_t seq = 0;
  std::vector<Byte> request;
  tier::crypto::Digest256 result_digest{};
  tier::codec::Certificate certificate;  // >= quorum result votes over result_digest
  CommitProof commit_proof;  // the quorum of Commits it rests on (kept by the log)
};

class PbftReplica {
 public:
  using Clock = std::chrono::steady_clock;
  // Deliver a framed PBFT message to committee member `to` (its index in the
  // committee version's member order). Self is never sent to.
  using SendFn = std::function<void(std::uint16_t to, const std::vector<Byte>& msg)>;
  // Invoked exactly once per committed seq, in ascending seq order.
  using DecideFn = std::function<void(const Decision&)>;

  // `initial_committed_seq` seeds last_committed_seq() for recovery: a replica
  // restarted from a durable log (or caught up from a peer) starts ordering at
  // the next seq rather than re-proposing seq 1. The caller must have already
  // folded the instance up to that seq (so ExecuteFn runs against the right
  // committed state). 0 (the default) is a fresh replica.
  // `initial_commit_proof` is the commit proof of that seq, as the log kept
  // it: without a valid one the replica sits out view changes (its committed
  // seq is a claim it cannot prove) until its next commit.
  PbftReplica(tier::codec::CommitteeVersion committee, std::uint16_t self_index,
              const tier::crypto::Ed25519Signer& signer, PbftConfig cfg,
              ExecuteFn execute, SendFn send, DecideFn decide,
              std::uint64_t initial_committed_seq = 0,
              const std::optional<CommitProof>& initial_commit_proof = std::nullopt);

  // A client request enters this replica. It is queued; if this replica is the
  // current leader and the slot is free, it is proposed immediately. Clients are
  // expected to submit to every replica (so a post-view-change leader has it).
  // A request that does not apply to the current committed state is not
  // queued (it could never be ordered, and a queued request keeps the
  // view-change timer running), nor is one past the queue's memory bound
  // (kMaxQueue / kMaxQueueBytes: back-pressure, the client resubmits).
  // True when it was queued now.
  bool submit(Clock::time_point now, ByteSpan request);

  // Bound on the pending queue of one replica (memory, not throughput).
  static constexpr std::size_t kMaxQueue = 65536;
  static constexpr std::size_t kMaxQueueBytes = std::size_t{256} * 1024 * 1024;
  [[nodiscard]] std::size_t queued() const noexcept { return queue_.size(); }

  // Advance view-change timing. Call regularly with the current time.
  void tick(Clock::time_point now);

  // Feed one received framed PBFT message from committee member `from`. Returns
  // true if it was a well-formed PBFT message (handled or deliberately ignored),
  // false if it did not parse as one.
  bool handle(Clock::time_point now, std::uint16_t from, ByteSpan msg);

  // Record a commit learned out-of-band during catch-up (design section 6): the
  // owner (Shard) has independently verified a peer's committed entry - its
  // shard certificate and a re-fold against the local state - and applied it, so
  // this seq is now settled without the normal rounds. Advances last_committed
  // only when `seq == last_committed_seq() + 1` (strictly in order; any other
  // seq is ignored), drops the request from the local queue, and resets the
  // active slot. The caller folds the module state; this only moves ordering.
  // `proof`, when given and valid for this seq, is kept as the commit proof
  // (else the replica sits out view changes until its next commit).
  void note_external_commit(Clock::time_point now, std::uint64_t seq,
                            const tier::crypto::Digest256& req_digest,
                            const CommitProof* proof = nullptr);

  // A quorum of distinct members' valid Commit signatures and result votes.
  [[nodiscard]] bool verify_commit_proof(const CommitProof& p) const;
  // Keep what this replica says durably before it says it (PersistedVotes):
  // `persist` returns false when it cannot, and the message is then withheld.
  // `restored` is what a previous run kept: this replica resumes in that view,
  // casts no second slot vote at that (view, seq) or an earlier view of it, and
  // carries the value it prepared there in a view change. A view above 0 is
  // rejoined through its NewView (or the next view change), as the carried
  // value it set is not known after the restart.
  using PersistFn = std::function<bool(const PersistedVotes&)>;
  void set_persistence(PersistFn persist, const std::optional<PersistedVotes>& restored);

  // Entries this replica committed before commit proofs were kept (a log
  // written by an older release), up to `legacy_head`: `lookup(seq)` gives the
  // request and result digests it committed there. Such a seq is claimed in a
  // view change without a proof (empty commits, view 0), and a claim of one is
  // taken when it matches this replica's own entry at that seq: it committed
  // that entry itself, so the claim is true. Only ever seqs at or below this
  // replica's own legacy head, never a higher one.
  struct LegacyEntry {
    tier::crypto::Digest256 req_digest{};
    tier::crypto::Digest256 result_digest{};
  };
  using LegacyFn = std::function<std::optional<LegacyEntry>(std::uint64_t seq)>;
  void set_legacy(std::uint64_t legacy_head, LegacyFn lookup) {
    legacy_head_ = legacy_head;
    legacy_ = std::move(lookup);
  }
  // The claim of last_committed_ from the legacy log, if it is a legacy seq.
  [[nodiscard]] std::optional<CommitProof> own_legacy_claim() const;
  // A claim without commits that names this replica's own legacy entry.
  [[nodiscard]] bool legacy_claim_ok(const CommitProof& c) const;
  // A committed claim this replica takes: a valid proof, or a legacy one.
  [[nodiscard]] bool claim_ok(const CommitProof& c) const {
    return verify_commit_proof(c) || legacy_claim_ok(c);
  }
  // Whether the last committed seq has no proof here (it then sits out view
  // changes): catch-up asks a peer for it.
  [[nodiscard]] bool needs_commit_proof() const { return !can_prove_committed(); }
  // Keep `p` as the proof of the last committed seq, learned after the commit
  // (catch-up): only for that seq, with the request digest committed there, and
  // when it verifies. The caller checks the result digest against its log.
  bool adopt_commit_proof(const CommitProof& p, const tier::crypto::Digest256& req_digest);
  // The proof of the last committed seq, if this replica holds one.
  [[nodiscard]] const std::optional<CommitProof>& last_commit_proof() const noexcept {
    return last_commit_proof_;
  }

  [[nodiscard]] std::uint64_t view() const noexcept { return view_; }
  // Prepares, Commits and view-changes held from peers (bounded: tests).
  [[nodiscard]] std::size_t held_messages() const {
    std::size_t n = prepares_.size() + commits_.size();
    for (const auto& [v, by] : view_change_rcv_) {
      n += by.size();
    }
    return n;
  }
  [[nodiscard]] std::uint64_t last_committed_seq() const noexcept {
    return last_committed_;
  }
  [[nodiscard]] std::uint16_t leader_of(std::uint64_t view) const noexcept;
  [[nodiscard]] bool is_leader() const noexcept {
    return leader_of(view_) == self_index_;
  }
  [[nodiscard]] bool awaiting_new_view() const noexcept {
    return awaiting_new_view_;
  }

 private:
  enum class Phase : std::uint8_t {
    kIdle = 0,
    kPrePrepared = 1,
    kPrepared = 2,
    kCommitted = 3,
  };

  // --- helpers ---
  [[nodiscard]] std::size_t n() const noexcept { return committee_.members.size(); }
  [[nodiscard]] bool is_quorum_weight(std::uint64_t weight) const noexcept;
  [[nodiscard]] bool exceeds_one_third(std::uint64_t weight) const noexcept;
  [[nodiscard]] std::uint64_t weight_of(std::uint16_t index) const noexcept;
  [[nodiscard]] bool valid_member(std::uint16_t index) const noexcept {
    return index < n();
  }
  [[nodiscard]] std::uint64_t active_seq() const noexcept {
    return last_committed_ + 1;
  }

  void broadcast(const std::vector<Byte>& msg);
  void send_to(std::uint16_t to, const std::vector<Byte>& msg);

  void try_propose(Clock::time_point now);
  void accept_value(Clock::time_point now, std::vector<Byte> request,
                    const tier::crypto::Digest256& req_digest,
                    const tier::crypto::Digest256& result_digest);
  void evaluate_prepares(Clock::time_point now);
  void evaluate_commits(Clock::time_point now);
  void do_commit(Clock::time_point now);
  // Record a decided slot (the next seq): hand it to decide_, keep its proof,
  // free the slot and the queue entry. The caller restarts proposing / timing.
  void settle(const Decision& d, const tier::crypto::Digest256& req_digest);
  // Decide the active slot from a verified commit proof when this replica
  // holds the request's bytes and reproduces its result (it missed the
  // Commits). True if it did.
  bool commit_from_proof(const CommitProof& p);
  // Whether this replica can prove its last committed seq (or it is 0): only
  // then does it take part in a view change.
  [[nodiscard]] bool can_prove_committed() const {
    return last_committed_ == 0 ||
           (last_commit_proof_ && last_commit_proof_->seq == last_committed_) ||
           own_legacy_claim().has_value();
  }
  void reset_slot();
  void drop_committed_from_queue(const tier::crypto::Digest256& req_digest);
  // After a commit: drop queued requests at the front that no longer apply
  // (e.g. a replayed or superseded request), a bounded number per commit, so
  // only orderable requests keep the view-change timer running.
  void prune_queue_front();

  void trigger_view_change(Clock::time_point now, std::uint64_t target);
  void maybe_build_new_view(Clock::time_point now, std::uint64_t new_view);
  void process_new_view(Clock::time_point now, const NewView& nv);
  // Take part in the installed view once at its carried slot.
  void adopt_installed(Clock::time_point now);
  [[nodiscard]] bool verify_prepared_proof(const PreparedProof& p) const;
  // Recompute the value a new view must carry from a set of view-changes:
  // the carried seq and, if any of them claims a value prepared for it, the
  // claim with the highest prepared view (with its prepares, when the
  // view-changes carry them). `tie` is set when another claim at that view
  // names a different value.
  struct Carry {
    std::uint64_t carried_seq = 0;
    std::optional<PreparedProof> chosen;
    bool tie = false;
  };
  [[nodiscard]] Carry compute_carry(const std::vector<ViewChange>& vcs) const;
  // As the leader of the current view, propose the value the new view carries
  // once its bytes are here (held, or from a CarriedRequest).
  void propose_carried(Clock::time_point now);
  // The bytes of the request with `digest`, if this replica holds them.
  [[nodiscard]] const std::vector<Byte>* request_bytes(
      const tier::crypto::Digest256& digest) const;

  void update_timer(Clock::time_point now);

  // Message handlers.
  void on_preprepare(Clock::time_point now, const PrePrepare& m);
  void on_prepare(Clock::time_point now, const Prepare& m);
  void on_commit(Clock::time_point now, const Commit& m);
  void on_view_change(Clock::time_point now, const ViewChange& m);
  void on_new_view(Clock::time_point now, const NewView& m);
  void on_carried_request(Clock::time_point now, const CarriedRequest& m);

  // --- identity / committee ---
  tier::codec::CommitteeVersion committee_;
  tier::crypto::Digest256 committee_hash_{};
  std::uint64_t committee_number_ = 0;
  std::uint64_t total_weight_ = 0;
  std::uint16_t self_index_ = 0;
  const tier::crypto::Ed25519Signer& signer_;
  PbftConfig cfg_;
  ExecuteFn execute_;
  SendFn send_;
  DecideFn decide_;

  // --- protocol state ---
  std::uint64_t view_ = 0;
  std::uint64_t last_committed_ = 0;  // 0 = nothing committed; first seq is 1
  std::optional<CommitProof> last_commit_proof_;  // proof of last_committed_
  std::uint64_t legacy_head_ = 0;                 // set_legacy
  PersistFn persist_;                             // set_persistence
  std::uint64_t vote_view_ = 0;                   // the last slot vote said
  std::uint64_t vote_seq_ = 0;                    // (0: none)
  std::uint64_t forbidden_view_ = 0;              // restored: no slot vote at
  std::uint64_t forbidden_seq_ = 0;               // this seq up to this view
  // Record a slot vote at (view_, active_seq()) durably before it is sent:
  // false if it cannot be (restored restriction, or the write failed).
  bool record_vote();
  // Write the current PersistedVotes; true when there is no persistence.
  bool persist_votes();
  LegacyFn legacy_;
  bool awaiting_new_view_ = false;

  // Active slot (seq == active_seq()) for the current view.
  Phase phase_ = Phase::kIdle;
  bool have_active_value_ = false;
  std::vector<Byte> active_request_;
  tier::crypto::Digest256 active_req_digest_{};
  tier::crypto::Digest256 active_result_digest_{};

  // Prepares/commits received for the active slot, keyed by (view, sender). Kept
  // across view installs (entries for stale views are ignored when counting) and
  // cleared on commit.
  std::map<std::pair<std::uint64_t, std::uint16_t>, Prepare> prepares_;
  std::map<std::pair<std::uint64_t, std::uint16_t>, Commit> commits_;

  // Highest prepared value for the active slot across views (carried into a
  // view-change) and its request's bytes. Cleared on commit.
  std::optional<PreparedProof> prepared_proof_;
  std::vector<Byte> prepared_request_;

  // The value the installed view carries for the active slot (set from its
  // NewView): the only one a PrePrepare of that view may propose for it.
  struct Required {
    std::uint64_t view = 0;
    std::uint64_t seq = 0;
    tier::crypto::Digest256 req_digest{};
    tier::crypto::Digest256 result_digest{};
  };
  std::optional<Required> required_;
  // The NewView installed for view_: the slot it carries and the value it
  // carries there (if any). A replica takes part in the view (stops awaiting
  // it) only at that slot: one behind or ahead of it would otherwise accept
  // proposals for a slot the view does not order. One that is behind adopts
  // it once catch-up brings it to the slot.
  struct Installed {
    std::uint64_t view = 0;
    std::uint64_t carried_seq = 0;
    std::optional<Required> required;
  };
  std::optional<Installed> installed_;
  // Request bytes received for claimed digests (CarriedRequest), as a leader
  // that may have to propose them. Bounded by the committee size; cleared on
  // commit.
  std::map<tier::crypto::Digest256, std::vector<Byte>> carried_requests_;

  // View-change votes, keyed by new_view then sender.
  std::map<std::uint64_t, std::map<std::uint16_t, ViewChange>> view_change_rcv_;
  // Record a received (or our own) view-change: false if its sender already
  // voted for a later view. Keeps one per sender and none behind view_.
  bool store_view_change(const ViewChange& vc);
  // Prepares and Commits are kept for our view and the next only (one that
  // arrives before the NewView that starts it): bounded whatever views a
  // faulty member names.
  static constexpr std::uint64_t kViewLookahead = 1;
  std::uint64_t last_vc_sent_view_ = 0;
  std::uint64_t new_view_built_ = 0;  // highest view I built a NewView for (as leader)

  // Pending client requests (deduped by digest), proposed in order by the leader.
  struct Queued {
    tier::crypto::Digest256 digest{};
    std::vector<Byte> request;
  };
  std::deque<Queued> queue_;
  std::set<tier::crypto::Digest256> queued_digests_;
  std::size_t queue_bytes_ = 0;

  // View-change timer.
  bool timer_armed_ = false;
  Clock::time_point timer_deadline_{};
  unsigned backoff_shift_ = 0;
};

}  // namespace tier::consensus
