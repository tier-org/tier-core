#include "tier/consensus/pbft.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <utility>
#include <vector>

#include "tier/codec/committee.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/quorum.hpp"

namespace tier::consensus {

namespace {

constexpr unsigned kMaxBackoffShift = 16;

// Fit an Ed25519 signature (std::vector<Byte> from the signer) into the fixed
// Signature array; a well-formed signer always returns 64 bytes.
Signature to_signature(const std::vector<Byte>& sig) {
  Signature out{};
  if (sig.size() == out.size()) {
    std::copy(sig.begin(), sig.end(), out.begin());
  }
  return out;
}

}  // namespace

PbftReplica::PbftReplica(tier::codec::CommitteeVersion committee,
                         std::uint16_t self_index,
                         const tier::crypto::Ed25519Signer& signer,
                         PbftConfig cfg, ExecuteFn execute, SendFn send,
                         DecideFn decide, std::uint64_t initial_committed_seq,
                         const std::optional<CommitProof>& initial_commit_proof)
    : committee_(std::move(committee)),
      self_index_(self_index),
      signer_(signer),
      cfg_(cfg),
      execute_(std::move(execute)),
      send_(std::move(send)),
      decide_(std::move(decide)),
      last_committed_(initial_committed_seq) {
  committee_hash_ = tier::codec::committee_version_hash(committee_);
  committee_number_ = committee_.number;
  total_weight_ = tier::ledger::committee_total_weight(committee_);
  if (initial_commit_proof && initial_commit_proof->seq == last_committed_ &&
      last_committed_ != 0 && verify_commit_proof(*initial_commit_proof)) {
    last_commit_proof_ = initial_commit_proof;
  }
}

std::uint16_t PbftReplica::leader_of(std::uint64_t view) const noexcept {
  return static_cast<std::uint16_t>(view % n());
}

bool PbftReplica::is_quorum_weight(std::uint64_t weight) const noexcept {
  return tier::ledger::is_quorum(weight, total_weight_);
}

bool PbftReplica::exceeds_one_third(std::uint64_t weight) const noexcept {
  return 3 * weight > total_weight_;
}

std::uint64_t PbftReplica::weight_of(std::uint16_t index) const noexcept {
  if (!valid_member(index)) {
    return 0;
  }
  return committee_.members[index].weight;
}

void PbftReplica::send_to(std::uint16_t to, const std::vector<Byte>& msg) {
  if (to == self_index_) {
    return;
  }
  send_(to, msg);
}

void PbftReplica::broadcast(const std::vector<Byte>& msg) {
  for (std::size_t j = 0; j < n(); ++j) {
    send_to(static_cast<std::uint16_t>(j), msg);
  }
}

// --- client / proposal -----------------------------------------------------

bool PbftReplica::submit(Clock::time_point now, ByteSpan request) {
  const tier::crypto::Digest256 digest = tier::crypto::sha256(request);
  if (queued_digests_.count(digest) != 0) {
    return false;  // already queued
  }
  if (request.size() > kMaxRequestBytes) {
    return false;  // its PrePrepare would not fit one transport frame
  }
  if (queue_.size() >= kMaxQueue || request.size() > kMaxQueueBytes - queue_bytes_) {
    return false;  // back-pressure: the client resubmits
  }
  if (!execute_(request)) {
    return false;  // cannot apply to the committed state: never orderable now
  }
  queued_digests_.insert(digest);
  queue_bytes_ += request.size();
  queue_.push_back(Queued{digest, std::vector<Byte>(request.begin(), request.end())});
  if (is_leader() && !have_active_value_ && !awaiting_new_view_) {
    try_propose(now);
  }
  update_timer(now);
  return true;
}

void PbftReplica::try_propose(Clock::time_point now) {
  if (awaiting_new_view_ || !is_leader() || have_active_value_) {
    return;
  }
  while (!queue_.empty()) {
    const std::vector<Byte> req = queue_.front().request;
    const tier::crypto::Digest256 req_digest = queue_.front().digest;
    const std::optional<tier::crypto::Digest256> res = execute_(req);
    if (!res) {
      drop_committed_from_queue(req_digest);  // cannot apply to current state
      continue;
    }
    PrePrepare pp;
    pp.committee_number = committee_number_;
    pp.committee_hash = committee_hash_;
    pp.view = view_;
    pp.seq = active_seq();
    pp.sender_index = self_index_;
    pp.request = req;
    pp.req_digest = req_digest;
    pp.result_digest = *res;
    pp.sig = to_signature(signer_.sign(pbft_signing_input(
        committee_hash_, pp.view, pp.seq, MsgType::kPrePrepare, pp.req_digest,
        pp.result_digest)));
    if (!record_vote()) {
      return;
    }
    broadcast(encode_preprepare(pp));
    accept_value(now, req, req_digest, *res);
    return;
  }
}

void PbftReplica::accept_value(Clock::time_point now, std::vector<Byte> request,
                               const tier::crypto::Digest256& req_digest,
                               const tier::crypto::Digest256& result_digest) {
  if (!record_vote()) {
    return;  // no slot vote here (restored restriction, or not durable)
  }
  have_active_value_ = true;
  active_request_ = std::move(request);
  active_req_digest_ = req_digest;
  active_result_digest_ = result_digest;
  phase_ = Phase::kPrePrepared;

  Prepare p;
  p.committee_number = committee_number_;
  p.committee_hash = committee_hash_;
  p.view = view_;
  p.seq = active_seq();
  p.sender_index = self_index_;
  p.req_digest = req_digest;
  p.result_digest = result_digest;
  p.sig = to_signature(signer_.sign(pbft_signing_input(
      committee_hash_, p.view, p.seq, MsgType::kPrepare, req_digest,
      result_digest)));
  broadcast(encode_prepare(p));
  prepares_[{view_, self_index_}] = p;

  evaluate_prepares(now);
  update_timer(now);
}

void PbftReplica::evaluate_prepares(Clock::time_point now) {
  if (!have_active_value_ || phase_ != Phase::kPrePrepared) {
    return;
  }
  std::uint64_t weight = 0;
  std::vector<std::pair<std::uint16_t, Signature>> proof;
  for (const auto& [key, p] : prepares_) {
    if (key.first != view_) {
      continue;
    }
    const std::uint16_t s = key.second;
    if (!valid_member(s)) {
      continue;
    }
    if (p.req_digest != active_req_digest_ ||
        p.result_digest != active_result_digest_) {
      continue;
    }
    weight += weight_of(s);
    proof.emplace_back(s, p.sig);
  }
  if (!is_quorum_weight(weight)) {
    return;
  }
  phase_ = Phase::kPrepared;

  PreparedProof pp;
  pp.prepared_view = view_;
  pp.seq = active_seq();
  pp.req_digest = active_req_digest_;
  pp.result_digest = active_result_digest_;
  pp.prepares = std::move(proof);
  prepared_proof_ = std::move(pp);
  prepared_request_ = active_request_;
  // The prepared value is kept before the Commit goes out: a restart must
  // still carry it.
  if (!persist_votes()) {
    return;
  }

  Commit c;
  c.committee_number = committee_number_;
  c.committee_hash = committee_hash_;
  c.view = view_;
  c.seq = active_seq();
  c.sender_index = self_index_;
  c.req_digest = active_req_digest_;
  c.result_digest = active_result_digest_;
  c.sig = to_signature(signer_.sign(pbft_signing_input(
      committee_hash_, c.view, c.seq, MsgType::kCommit, c.req_digest,
      c.result_digest)));
  const tier::codec::Vote vote =
      tier::ledger::make_vote(signer_, committee_, active_result_digest_);
  c.result_vote_sig = vote.signature;
  broadcast(encode_commit(c));
  commits_[{view_, self_index_}] = c;

  evaluate_commits(now);
}

void PbftReplica::evaluate_commits(Clock::time_point now) {
  if (phase_ != Phase::kPrepared) {
    return;
  }
  std::uint64_t weight = 0;
  for (const auto& [key, c] : commits_) {
    if (key.first != view_) {
      continue;
    }
    const std::uint16_t s = key.second;
    if (!valid_member(s)) {
      continue;
    }
    if (c.req_digest != active_req_digest_ ||
        c.result_digest != active_result_digest_) {
      continue;
    }
    weight += weight_of(s);
  }
  if (!is_quorum_weight(weight)) {
    return;
  }
  do_commit(now);
}

void PbftReplica::do_commit(Clock::time_point now) {
  std::vector<tier::codec::Vote> votes;
  CommitProof proof;
  proof.view = view_;
  proof.seq = active_seq();
  proof.req_digest = active_req_digest_;
  proof.result_digest = active_result_digest_;
  std::uint64_t proof_weight = 0;
  for (const auto& [key, c] : commits_) {
    if (key.first != view_) {
      continue;
    }
    const std::uint16_t s = key.second;
    if (!valid_member(s)) {
      continue;
    }
    if (c.req_digest != active_req_digest_ ||
        c.result_digest != active_result_digest_) {
      continue;
    }
    tier::codec::Vote v;
    v.member_key = committee_.members[s].node_key;
    v.signature = c.result_vote_sig;
    votes.push_back(v);
    if (!is_quorum_weight(proof_weight)) {  // a quorum is proof enough
      proof.commits.push_back(CommitProofEntry{s, c.sig, c.result_vote_sig});
      proof_weight += weight_of(s);
    }
  }

  Decision d;
  d.seq = active_seq();
  d.request = active_request_;
  d.result_digest = active_result_digest_;
  if (const std::optional<tier::codec::Certificate> cert =
          tier::ledger::assemble_certificate(votes, committee_,
                                              active_result_digest_)) {
    d.certificate = *cert;
  }
  d.commit_proof = std::move(proof);
  const tier::crypto::Digest256 committed_digest = active_req_digest_;
  settle(d, committed_digest);
  if (is_leader()) {
    try_propose(now);
  }
  update_timer(now);
}

void PbftReplica::settle(const Decision& d, const tier::crypto::Digest256& req_digest) {
  decide_(d);
  last_committed_ = d.seq;
  last_commit_proof_ = d.commit_proof;
  reset_slot();
  drop_committed_from_queue(req_digest);
  prune_queue_front();
  backoff_shift_ = 0;
  timer_armed_ = false;  // progress: a fresh deadline for what is still pending
}

bool PbftReplica::commit_from_proof(const CommitProof& p) {
  if (p.seq != active_seq()) {
    return false;
  }
  const std::vector<Byte>* bytes = request_bytes(p.req_digest);
  if (bytes == nullptr) {
    return false;  // catch-up (sync) brings the slot instead
  }
  const std::vector<Byte> req = *bytes;  // settle clears the source
  const std::optional<tier::crypto::Digest256> res = execute_(req);
  if (!res || *res != p.result_digest) {
    return false;
  }
  std::vector<tier::codec::Vote> votes;
  votes.reserve(p.commits.size());
  for (const auto& c : p.commits) {
    tier::codec::Vote v;
    v.member_key = committee_.members[c.index].node_key;
    v.signature = c.vote_sig;
    votes.push_back(v);
  }
  Decision d;
  d.seq = p.seq;
  d.request = req;
  d.result_digest = p.result_digest;
  if (const std::optional<tier::codec::Certificate> cert =
          tier::ledger::assemble_certificate(votes, committee_, p.result_digest)) {
    d.certificate = *cert;
  }
  d.commit_proof = p;
  settle(d, p.req_digest);
  return true;
}

bool PbftReplica::verify_commit_proof(const CommitProof& p) const {
  const std::vector<Byte> input = pbft_signing_input(
      committee_hash_, p.view, p.seq, MsgType::kCommit, p.req_digest, p.result_digest);
  std::set<std::uint16_t> seen;
  std::uint64_t weight = 0;
  for (const auto& c : p.commits) {
    if (!valid_member(c.index) || seen.count(c.index) != 0) {
      return false;
    }
    seen.insert(c.index);
    if (!tier::crypto::ed25519_verify_strict(committee_.members[c.index].node_key,
                                             input, c.commit_sig)) {
      return false;
    }
    tier::codec::Vote v;
    v.member_key = committee_.members[c.index].node_key;
    v.signature = c.vote_sig;
    if (!tier::ledger::verify_vote(v, committee_, p.result_digest)) {
      return false;
    }
    weight += weight_of(c.index);
  }
  return is_quorum_weight(weight);
}

void PbftReplica::note_external_commit(Clock::time_point now, std::uint64_t seq,
                                       const tier::crypto::Digest256& req_digest,
                                       const CommitProof* proof) {
  // Strictly in order: catch-up folds the tail one seq at a time, exactly as
  // the normal path advances. A seq that is not the next one is stale or a gap
  // and is ignored (the caller never applied it).
  if (seq != active_seq()) {
    return;
  }
  last_committed_ = seq;
  if (proof != nullptr && proof->seq == seq && proof->req_digest == req_digest &&
      verify_commit_proof(*proof)) {
    last_commit_proof_ = *proof;
  } else {
    last_commit_proof_.reset();  // sits out view changes until it can prove a commit
  }
  reset_slot();
  drop_committed_from_queue(req_digest);
  prune_queue_front();
  backoff_shift_ = 0;
  timer_armed_ = false;  // progress: a fresh deadline for what is still pending
  // A view installed while we were behind is ours once we reach its slot;
  // short of that we keep waiting (the timer moves us to the next view).
  adopt_installed(now);
  if (is_leader()) {
    try_propose(now);
  }
  update_timer(now);
}

void PbftReplica::set_persistence(PersistFn persist,
                                  const std::optional<PersistedVotes>& restored) {
  persist_ = std::move(persist);
  if (!restored) {
    return;
  }
  vote_view_ = restored->vote_view;
  vote_seq_ = restored->vote_seq;
  if (restored->vote_seq != 0 && restored->vote_seq == active_seq()) {
    forbidden_view_ = restored->vote_view;
    forbidden_seq_ = restored->vote_seq;
  }
  if (restored->prepared && restored->prepared->seq == active_seq() &&
      tier::crypto::sha256(restored->prepared_request) == restored->prepared->req_digest &&
      verify_prepared_proof(*restored->prepared)) {
    prepared_proof_ = restored->prepared;
    prepared_request_ = restored->prepared_request;
  }
  if (restored->view > view_) {
    view_ = restored->view;
    awaiting_new_view_ = true;  // its carried value is not known here
  }
  last_vc_sent_view_ = std::max(last_vc_sent_view_, restored->view);
}

bool PbftReplica::persist_votes() {
  if (!persist_) {
    return true;
  }
  PersistedVotes v;
  v.view = std::max(view_, last_vc_sent_view_);
  v.vote_view = vote_view_;
  v.vote_seq = vote_seq_;
  if (prepared_proof_ && prepared_proof_->seq == active_seq()) {
    v.prepared = prepared_proof_;
    v.prepared_request = prepared_request_;
  }
  return persist_(v);
}

bool PbftReplica::record_vote() {
  const std::uint64_t seq = active_seq();
  if (forbidden_seq_ != 0 && seq == forbidden_seq_ && view_ <= forbidden_view_) {
    return false;  // said something here before the restart: not again
  }
  if (vote_seq_ == seq && vote_view_ == view_) {
    return true;  // this (view, seq) is already on record
  }
  const std::uint64_t prev_view = vote_view_;
  const std::uint64_t prev_seq = vote_seq_;
  vote_view_ = view_;
  vote_seq_ = seq;
  if (!persist_votes()) {
    vote_view_ = prev_view;
    vote_seq_ = prev_seq;
    return false;
  }
  return true;
}

std::optional<CommitProof> PbftReplica::own_legacy_claim() const {
  if (last_committed_ == 0 || last_committed_ > legacy_head_ || !legacy_) {
    return std::nullopt;
  }
  const auto e = legacy_(last_committed_);
  if (!e) {
    return std::nullopt;
  }
  CommitProof c;
  c.view = 0;
  c.seq = last_committed_;
  c.req_digest = e->req_digest;
  c.result_digest = e->result_digest;
  return c;
}

bool PbftReplica::legacy_claim_ok(const CommitProof& c) const {
  if (!c.commits.empty() || c.view != 0 || c.seq == 0 || c.seq > legacy_head_ || !legacy_) {
    return false;
  }
  const auto e = legacy_(c.seq);
  return e && e->req_digest == c.req_digest && e->result_digest == c.result_digest;
}

bool PbftReplica::store_view_change(const ViewChange& vc) {
  // One per sender, its latest (an honest replica only ever moves to later
  // views), and none for a view behind ours: at most n entries, whatever
  // views a faulty member names.
  for (auto it = view_change_rcv_.upper_bound(vc.new_view); it != view_change_rcv_.end(); ++it) {
    if (it->second.count(vc.sender_index) != 0) {
      return false;
    }
  }
  for (auto it = view_change_rcv_.begin(); it != view_change_rcv_.end();) {
    if (it->first < view_ || it->first < vc.new_view) {
      if (it->first < view_) {
        it = view_change_rcv_.erase(it);
        continue;
      }
      it->second.erase(vc.sender_index);
    }
    it = it->second.empty() ? view_change_rcv_.erase(it) : std::next(it);
  }
  view_change_rcv_[vc.new_view][vc.sender_index] = vc;
  return true;
}

bool PbftReplica::adopt_commit_proof(const CommitProof& p,
                                     const tier::crypto::Digest256& req_digest) {
  if (last_committed_ == 0 || p.seq != last_committed_ || p.req_digest != req_digest ||
      !verify_commit_proof(p)) {
    return false;
  }
  last_commit_proof_ = p;
  return true;
}

void PbftReplica::reset_slot() {
  phase_ = Phase::kIdle;
  have_active_value_ = false;
  active_request_.clear();
  active_req_digest_ = tier::crypto::Digest256{};
  active_result_digest_ = tier::crypto::Digest256{};
  prepares_.clear();
  commits_.clear();
  prepared_proof_.reset();
  prepared_request_.clear();
  required_.reset();
  carried_requests_.clear();
}

void PbftReplica::drop_committed_from_queue(
    const tier::crypto::Digest256& req_digest) {
  if (queued_digests_.erase(req_digest) == 0) {
    return;
  }
  // Almost always the front (requests commit in queue order).
  const auto it = std::find_if(queue_.begin(), queue_.end(),
                               [&](const Queued& q) { return q.digest == req_digest; });
  if (it != queue_.end()) {
    queue_bytes_ -= it->request.size();
    queue_.erase(it);
  }
}

void PbftReplica::prune_queue_front() {
  constexpr std::size_t kChecks = 16;
  for (std::size_t i = 0; i < kChecks && !queue_.empty(); ++i) {
    if (execute_(ByteSpan(queue_.front().request.data(),
                          queue_.front().request.size()))) {
      return;
    }
    const tier::crypto::Digest256 d = queue_.front().digest;
    drop_committed_from_queue(d);
  }
}

// --- view change -----------------------------------------------------------

void PbftReplica::trigger_view_change(Clock::time_point now,
                                      std::uint64_t target) {
  if (target <= last_vc_sent_view_) {
    return;  // already voted for this view or a later one
  }
  ViewChange vc;
  vc.committee_number = committee_number_;
  vc.committee_hash = committee_hash_;
  vc.new_view = target;
  vc.sender_index = self_index_;
  vc.last_committed_seq = last_committed_;
  if (last_committed_ != 0 && last_commit_proof_ && last_commit_proof_->seq == last_committed_) {
    vc.committed = *last_commit_proof_;
  } else if (const auto legacy = own_legacy_claim()) {
    vc.committed = *legacy;  // committed before proofs were kept
  }
  if (prepared_proof_ && prepared_proof_->seq == active_seq()) {
    vc.has_prepared = true;
    vc.prepared = *prepared_proof_;
  } else {
    vc.has_prepared = false;
  }
  vc.sig = to_signature(signer_.sign(viewchange_signing_input(vc)));

  view_ = target;
  awaiting_new_view_ = true;
  last_vc_sent_view_ = target;
  backoff_shift_ = std::min(backoff_shift_ + 1, kMaxBackoffShift);

  // Reset per-view slot progress; keep prepared_proof_ (carried) and queue_.
  required_.reset();
  phase_ = Phase::kIdle;
  have_active_value_ = false;
  active_request_.clear();
  active_req_digest_ = tier::crypto::Digest256{};
  active_result_digest_ = tier::crypto::Digest256{};

  // A replica that cannot prove its committed seq (caught up without the
  // proof, or restarted from a log that kept none) moves to the view but casts
  // no vote: an unproven claim must not decide the carried slot, and a vote
  // without it would hide what this replica prepared.
  const bool vote = can_prove_committed() && persist_votes();
  if (vote) {
    broadcast(encode_view_change(vc));
    (void)store_view_change(vc);
  }
  if (vote && vc.has_prepared && leader_of(target) != self_index_) {
    // The next leader must propose the prepared value: it gets the bytes.
    CarriedRequest cr;
    cr.committee_number = committee_number_;
    cr.committee_hash = committee_hash_;
    cr.new_view = target;
    cr.request = prepared_request_;
    send_to(leader_of(target), encode_carried_request(cr));
  }

  if (leader_of(target) == self_index_) {
    maybe_build_new_view(now, target);
  }

  timer_armed_ = false;
  update_timer(now);
}

bool PbftReplica::verify_prepared_proof(const PreparedProof& p) const {
  const std::vector<Byte> input = pbft_signing_input(
      committee_hash_, p.prepared_view, p.seq, MsgType::kPrepare, p.req_digest,
      p.result_digest);
  std::set<std::uint16_t> seen;
  std::uint64_t weight = 0;
  for (const auto& [idx, sig] : p.prepares) {
    if (!valid_member(idx) || seen.count(idx) != 0) {
      return false;
    }
    seen.insert(idx);
    if (!tier::crypto::ed25519_verify_strict(committee_.members[idx].node_key,
                                             input, sig)) {
      return false;
    }
    weight += weight_of(idx);
  }
  return is_quorum_weight(weight);
}

PbftReplica::Carry PbftReplica::compute_carry(
    const std::vector<ViewChange>& vcs) const {
  Carry carry;
  // The base is the highest committed seq claimed. Every claim rests on a
  // commit proof (checked on receipt; in a NewView the highest one's travels
  // beside the set), so it cannot run ahead of what really committed, and an
  // honest replica that prepared the next slot reports a committed seq no
  // lower than the slot before it. Same set -> same base on every replica.
  std::uint64_t base = 0;
  for (const auto& vc : vcs) {
    base = std::max(base, vc.last_committed_seq);
  }
  if (base == std::numeric_limits<std::uint64_t>::max()) {
    return carry;  // carried_seq 0 matches no replica: the view is not adopted
  }
  carry.carried_seq = base + 1;
  for (const auto& vc : vcs) {
    if (!vc.has_prepared || vc.prepared.seq != carry.carried_seq) {
      continue;
    }
    const PreparedProof& p = vc.prepared;
    if (!carry.chosen || p.prepared_view > carry.chosen->prepared_view) {
      carry.chosen = p;
      carry.tie = false;
    } else if (p.prepared_view == carry.chosen->prepared_view &&
               (p.req_digest != carry.chosen->req_digest ||
                p.result_digest != carry.chosen->result_digest)) {
      carry.tie = true;
    }
  }
  return carry;
}

void PbftReplica::maybe_build_new_view(Clock::time_point now,
                                       std::uint64_t new_view) {
  if (new_view <= new_view_built_ || new_view < view_ ||
      leader_of(new_view) != self_index_) {
    return;
  }
  const auto it = view_change_rcv_.find(new_view);
  if (it == view_change_rcv_.end()) {
    return;
  }
  std::uint64_t weight = 0;
  std::vector<ViewChange> set;
  for (const auto& [s, vc] : it->second) {
    weight += weight_of(s);
    set.push_back(vc);
  }
  if (!is_quorum_weight(weight)) {
    return;
  }

  // Every view-change here passed verify_prepared_proof on receipt, so no two
  // claims at one prepared view name different values (quorum intersection).
  const Carry carry = compute_carry(set);
  if (carry.tie) {
    return;
  }
  NewView nv;
  nv.committee_number = committee_number_;
  nv.committee_hash = committee_hash_;
  nv.new_view = new_view;
  nv.sender_index = self_index_;
  // The proof of the highest committed seq claimed (the base): every received
  // view-change passed verify_commit_proof.
  for (const auto& vc : set) {
    if (vc.last_committed_seq != 0 &&
        (!nv.has_base || vc.last_committed_seq > nv.base.seq)) {
      nv.has_base = true;
      nv.base = vc.committed;
    }
  }
  for (auto& vc : set) {
    vc.prepared.prepares.clear();  // the claims only: its signature covers them
    vc.committed.commits.clear();
  }
  nv.view_changes = std::move(set);
  nv.has_carry = carry.chosen.has_value();
  nv.carry = carry.chosen.value_or(PreparedProof{});
  nv.sig = to_signature(signer_.sign(newview_signing_input(nv)));
  new_view_built_ = new_view;
  broadcast(encode_new_view(nv));
  process_new_view(now, nv);
}

void PbftReplica::process_new_view(Clock::time_point now, const NewView& nv) {
  if (nv.new_view < view_) {
    return;
  }
  view_ = nv.new_view;
  awaiting_new_view_ = true;  // until adopted at the carried slot
  backoff_shift_ = 0;

  phase_ = Phase::kIdle;
  have_active_value_ = false;
  active_request_.clear();
  active_req_digest_ = tier::crypto::Digest256{};
  active_result_digest_ = tier::crypto::Digest256{};

  required_.reset();
  // One slot behind the base (we prepared it but missed the Commits): decide
  // it from the proof, then the carried slot is ours too.
  if (nv.has_base && nv.base.seq == active_seq()) {
    (void)commit_from_proof(nv.base);
  }
  const Carry carry = compute_carry(nv.view_changes);
  Installed inst;
  inst.view = view_;
  inst.carried_seq = carry.carried_seq;
  if (carry.chosen) {
    inst.required = Required{view_, carry.carried_seq, carry.chosen->req_digest,
                             carry.chosen->result_digest};
  }
  installed_ = inst;
  adopt_installed(now);
  update_timer(now);
}

void PbftReplica::adopt_installed(Clock::time_point now) {
  if (!awaiting_new_view_ || !installed_ || installed_->view != view_ ||
      installed_->carried_seq != active_seq()) {
    // Behind (or ahead of) the carried slot: stay out of the view. Catch-up
    // (reading the log tail) brings a replica that is behind to it.
    return;
  }
  awaiting_new_view_ = false;
  required_ = installed_->required;
  if (required_) {
    if (is_leader()) {
      propose_carried(now);
    }
  } else if (is_leader()) {
    try_propose(now);
  }
}

const std::vector<Byte>* PbftReplica::request_bytes(
    const tier::crypto::Digest256& digest) const {
  if (prepared_proof_ && prepared_proof_->req_digest == digest) {
    return &prepared_request_;
  }
  const auto it = carried_requests_.find(digest);
  if (it != carried_requests_.end()) {
    return &it->second;
  }
  for (const Queued& q : queue_) {
    if (q.digest == digest) {
      return &q.request;
    }
  }
  return nullptr;
}

void PbftReplica::propose_carried(Clock::time_point now) {
  if (!required_ || required_->view != view_ || required_->seq != active_seq() ||
      !is_leader() || awaiting_new_view_ || have_active_value_) {
    return;
  }
  const std::vector<Byte>* bytes = request_bytes(required_->req_digest);
  if (bytes == nullptr) {
    return;  // a CarriedRequest brings them; else the view times out
  }
  const std::vector<Byte> req = *bytes;  // accept_value may clear the source
  const std::optional<tier::crypto::Digest256> res = execute_(req);
  if (!res || *res != required_->result_digest) {
    return;
  }
  PrePrepare pp;
  pp.committee_number = committee_number_;
  pp.committee_hash = committee_hash_;
  pp.view = view_;
  pp.seq = active_seq();
  pp.sender_index = self_index_;
  pp.request = req;
  pp.req_digest = required_->req_digest;
  pp.result_digest = required_->result_digest;
  pp.sig = to_signature(signer_.sign(pbft_signing_input(
      committee_hash_, pp.view, pp.seq, MsgType::kPrePrepare, pp.req_digest,
      pp.result_digest)));
  broadcast(encode_preprepare(pp));
  accept_value(now, req, pp.req_digest, pp.result_digest);
}

// --- message handlers ------------------------------------------------------

void PbftReplica::on_preprepare(Clock::time_point now, const PrePrepare& m) {
  if (awaiting_new_view_) {
    return;
  }
  if (m.committee_number != committee_number_ ||
      m.committee_hash != committee_hash_) {
    return;
  }
  if (m.view != view_ || !valid_member(m.sender_index) ||
      m.sender_index != leader_of(view_) || m.seq != active_seq()) {
    return;
  }
  if (tier::crypto::sha256(m.request) != m.req_digest) {
    return;
  }
  if (required_ && required_->view == m.view && required_->seq == m.seq &&
      (m.req_digest != required_->req_digest ||
       m.result_digest != required_->result_digest)) {
    return;  // the new view carries another value for this slot
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          pbft_signing_input(committee_hash_, m.view, m.seq,
                             MsgType::kPrePrepare, m.req_digest,
                             m.result_digest),
          m.sig)) {
    return;
  }
  const std::optional<tier::crypto::Digest256> res = execute_(m.request);
  if (!res || *res != m.result_digest) {
    return;
  }
  if (have_active_value_) {
    return;  // first proposal wins; equivocation / duplicate ignored
  }
  accept_value(now, m.request, m.req_digest, m.result_digest);
}

void PbftReplica::on_prepare(Clock::time_point now, const Prepare& m) {
  if (m.committee_number != committee_number_ ||
      m.committee_hash != committee_hash_) {
    return;
  }
  if (!valid_member(m.sender_index) || m.view < view_ || m.view - view_ > kViewLookahead ||
      m.seq != active_seq()) {
    return;
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          pbft_signing_input(committee_hash_, m.view, m.seq, MsgType::kPrepare,
                             m.req_digest, m.result_digest),
          m.sig)) {
    return;
  }
  prepares_.erase(prepares_.begin(), prepares_.lower_bound({view_, 0}));  // behind us
  prepares_[{m.view, m.sender_index}] = m;
  evaluate_prepares(now);
}

void PbftReplica::on_commit(Clock::time_point now, const Commit& m) {
  if (m.committee_number != committee_number_ ||
      m.committee_hash != committee_hash_) {
    return;
  }
  if (!valid_member(m.sender_index) || m.view < view_ || m.view - view_ > kViewLookahead ||
      m.seq != active_seq()) {
    return;
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          pbft_signing_input(committee_hash_, m.view, m.seq, MsgType::kCommit,
                             m.req_digest, m.result_digest),
          m.sig)) {
    return;
  }
  tier::codec::Vote v;
  v.member_key = committee_.members[m.sender_index].node_key;
  v.signature = m.result_vote_sig;
  if (!tier::ledger::verify_vote(v, committee_, m.result_digest)) {
    return;
  }
  commits_.erase(commits_.begin(), commits_.lower_bound({view_, 0}));  // behind us
  commits_[{m.view, m.sender_index}] = m;
  evaluate_commits(now);
}

void PbftReplica::on_view_change(Clock::time_point now, const ViewChange& m) {
  if (m.committee_number != committee_number_ ||
      m.committee_hash != committee_hash_) {
    return;
  }
  if (!valid_member(m.sender_index) || m.new_view < view_) {
    return;
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          viewchange_signing_input(m), m.sig)) {
    return;
  }
  if (m.has_prepared && !verify_prepared_proof(m.prepared)) {
    return;
  }
  if (m.last_committed_seq != 0 &&
      (m.committed.seq != m.last_committed_seq || !claim_ok(m.committed))) {
    return;  // a committed seq nobody can prove (nor one of our legacy entries)
  }
  if (!store_view_change(m)) {
    return;  // the sender already voted for a later view
  }

  // Liveness amplification: once more than 1/3 of weight has voted to move to a
  // view beyond ours, join it even if our own timer has not fired.
  if (m.new_view > view_) {
    std::uint64_t weight = 0;
    for (const auto& [s, vc] : view_change_rcv_[m.new_view]) {
      weight += weight_of(s);
    }
    if (exceeds_one_third(weight) && last_vc_sent_view_ < m.new_view) {
      trigger_view_change(now, m.new_view);
      return;  // trigger re-enters; our VC for new_view is now recorded
    }
  }

  if (leader_of(m.new_view) == self_index_) {
    maybe_build_new_view(now, m.new_view);
  }
}

void PbftReplica::on_new_view(Clock::time_point now, const NewView& m) {
  if (m.committee_number != committee_number_ ||
      m.committee_hash != committee_hash_) {
    return;
  }
  // A view is entered once: a NewView for the view we are already in counts
  // only while we still wait for it. A replayed one would reset the slot and
  // let the leader collect a second Prepare in the same view.
  if (!valid_member(m.sender_index) ||
      m.sender_index != leader_of(m.new_view) || m.new_view < view_ ||
      (m.new_view == view_ && !awaiting_new_view_)) {
    return;
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          newview_signing_input(m), m.sig)) {
    return;
  }
  // Validate the carried view-change set: each a claim (no prepares), signed.
  std::set<std::uint16_t> seen;
  std::uint64_t weight = 0;
  for (const auto& vc : m.view_changes) {
    if (vc.committee_number != committee_number_ || vc.committee_hash != committee_hash_ ||
        vc.new_view != m.new_view || !valid_member(vc.sender_index) ||
        seen.count(vc.sender_index) != 0 || !vc.prepared.prepares.empty() ||
        !vc.committed.commits.empty()) {
      return;
    }
    seen.insert(vc.sender_index);
    if (!tier::crypto::ed25519_verify_strict(
            committee_.members[vc.sender_index].node_key,
            viewchange_signing_input(vc), vc.sig)) {
      return;
    }
    weight += weight_of(vc.sender_index);
  }
  if (!is_quorum_weight(weight)) {
    return;
  }
  // The base proof must prove the highest committed seq claimed, as one of
  // the claims at that seq names it: that seq decides the carried slot. Lower
  // claims do not move it, so they need no proof.
  std::uint64_t top = 0;
  for (const auto& vc : m.view_changes) {
    top = std::max(top, vc.last_committed_seq);
  }
  if (top == 0) {
    if (m.has_base) {
      return;
    }
  } else {
    const bool named = std::any_of(
        m.view_changes.begin(), m.view_changes.end(), [&](const ViewChange& vc) {
          return vc.last_committed_seq == top && vc.committed.view == m.base.view &&
                 vc.committed.req_digest == m.base.req_digest &&
                 vc.committed.result_digest == m.base.result_digest;
        });
    if (!m.has_base || m.base.seq != top || !named || !claim_ok(m.base)) {
      return;
    }
  }
  // The carry proof must prove exactly the highest claim: that claim decides
  // the carried value, and a claim without a valid proof could be anything. A
  // lower claim does not affect the choice, so it needs no proof. Two claims at
  // the highest view naming different values cannot both be proven: refused.
  const Carry carry = compute_carry(m.view_changes);
  if (carry.chosen) {
    const PreparedProof& c = *carry.chosen;
    if (carry.tie || !m.has_carry || m.carry.prepared_view != c.prepared_view ||
        m.carry.seq != c.seq || m.carry.req_digest != c.req_digest ||
        m.carry.result_digest != c.result_digest || !verify_prepared_proof(m.carry)) {
      return;
    }
  } else if (m.has_carry) {
    return;  // nothing claimed: no proof belongs here
  }
  process_new_view(now, m);
}

void PbftReplica::on_carried_request(Clock::time_point now, const CarriedRequest& m) {
  if (m.committee_number != committee_number_ || m.committee_hash != committee_hash_ ||
      leader_of(m.new_view) != self_index_ || m.new_view < view_) {
    return;
  }
  // Taken only for a digest a received view-change for that view claims.
  const tier::crypto::Digest256 digest = tier::crypto::sha256(m.request);
  const auto it = view_change_rcv_.find(m.new_view);
  if (it == view_change_rcv_.end() || carried_requests_.count(digest) != 0 ||
      carried_requests_.size() >= n()) {
    return;
  }
  bool claimed = false;
  for (const auto& [s, vc] : it->second) {
    claimed = claimed || (vc.has_prepared && vc.prepared.req_digest == digest);
  }
  if (!claimed) {
    return;
  }
  carried_requests_.emplace(digest, m.request);
  propose_carried(now);
}

// --- dispatch / timing -----------------------------------------------------

void PbftReplica::tick(Clock::time_point now) {
  update_timer(now);  // arms it for a view resumed after a restart (set_persistence)
  if (timer_armed_ && now >= timer_deadline_) {
    trigger_view_change(now, std::max(view_, last_vc_sent_view_) + 1);
  }
}

bool PbftReplica::handle(Clock::time_point now, std::uint16_t from,
                         ByteSpan msg) {
  (void)from;  // sender is authenticated by the in-message signature, not the link
  const std::optional<MsgType> type = peek_msg_type(msg);
  if (!type) {
    return false;
  }
  switch (*type) {
    case MsgType::kPrePrepare: {
      if (const std::optional<PrePrepare> m = decode_preprepare(msg)) {
        on_preprepare(now, *m);
        return true;
      }
      return false;
    }
    case MsgType::kPrepare: {
      if (const std::optional<Prepare> m = decode_prepare(msg)) {
        on_prepare(now, *m);
        return true;
      }
      return false;
    }
    case MsgType::kCommit: {
      if (const std::optional<Commit> m = decode_commit(msg)) {
        on_commit(now, *m);
        return true;
      }
      return false;
    }
    case MsgType::kViewChange: {
      if (const std::optional<ViewChange> m = decode_view_change(msg)) {
        on_view_change(now, *m);
        return true;
      }
      return false;
    }
    case MsgType::kNewView: {
      if (const std::optional<NewView> m = decode_new_view(msg)) {
        on_new_view(now, *m);
        return true;
      }
      return false;
    }
    case MsgType::kCarriedRequest: {
      if (const std::optional<CarriedRequest> m = decode_carried_request(msg)) {
        on_carried_request(now, *m);
        return true;
      }
      return false;
    }
  }
  return false;
}

void PbftReplica::update_timer(Clock::time_point now) {
  const bool outstanding =
      awaiting_new_view_ || have_active_value_ || !queue_.empty();
  if (!outstanding) {
    timer_armed_ = false;
    return;
  }
  if (!timer_armed_) {
    timer_armed_ = true;
    const unsigned shift = std::min(backoff_shift_, kMaxBackoffShift);
    timer_deadline_ = now + cfg_.view_change_timeout * (1ULL << shift);
  }
}

}  // namespace tier::consensus
