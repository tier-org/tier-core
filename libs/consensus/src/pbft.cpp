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
                         DecideFn decide, std::uint64_t initial_committed_seq)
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

void PbftReplica::submit(Clock::time_point now, ByteSpan request) {
  const tier::crypto::Digest256 digest = tier::crypto::sha256(request);
  if (queued_digests_.count(digest) != 0) {
    return;  // already queued
  }
  if (queue_.size() >= kMaxQueue || request.size() > kMaxQueueBytes - queue_bytes_) {
    return;  // back-pressure: the client resubmits
  }
  if (!execute_(request)) {
    return;  // cannot apply to the committed state: never orderable now
  }
  queued_digests_.insert(digest);
  queue_bytes_ += request.size();
  queue_.push_back(Queued{digest, std::vector<Byte>(request.begin(), request.end())});
  if (is_leader() && !have_active_value_ && !awaiting_new_view_) {
    try_propose(now);
  }
  update_timer(now);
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
    broadcast(encode_preprepare(pp));
    accept_value(now, req, req_digest, *res);
    return;
  }
}

void PbftReplica::accept_value(Clock::time_point now, std::vector<Byte> request,
                               const tier::crypto::Digest256& req_digest,
                               const tier::crypto::Digest256& result_digest) {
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
  pp.request = active_request_;
  pp.req_digest = active_req_digest_;
  pp.result_digest = active_result_digest_;
  pp.prepares = std::move(proof);
  prepared_proof_ = std::move(pp);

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

  const tier::crypto::Digest256 committed_digest = active_req_digest_;
  const std::uint64_t committed_seq = d.seq;
  decide_(d);

  last_committed_ = committed_seq;
  reset_slot();
  drop_committed_from_queue(committed_digest);
  prune_queue_front();
  backoff_shift_ = 0;
  timer_armed_ = false;  // progress: a fresh deadline for what is still pending
  if (is_leader()) {
    try_propose(now);
  }
  update_timer(now);
}

void PbftReplica::note_external_commit(Clock::time_point now, std::uint64_t seq,
                                       const tier::crypto::Digest256& req_digest) {
  // Strictly in order: catch-up folds the tail one seq at a time, exactly as
  // the normal path advances. A seq that is not the next one is stale or a gap
  // and is ignored (the caller never applied it).
  if (seq != active_seq()) {
    return;
  }
  last_committed_ = seq;
  reset_slot();
  drop_committed_from_queue(req_digest);
  prune_queue_front();
  backoff_shift_ = 0;
  timer_armed_ = false;  // progress: a fresh deadline for what is still pending
  // Any view-change we were driving for the old slot is moot now.
  awaiting_new_view_ = false;
  view_change_rcv_.clear();
  if (is_leader()) {
    try_propose(now);
  }
  update_timer(now);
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
  phase_ = Phase::kIdle;
  have_active_value_ = false;
  active_request_.clear();
  active_req_digest_ = tier::crypto::Digest256{};
  active_result_digest_ = tier::crypto::Digest256{};

  broadcast(encode_view_change(vc));
  view_change_rcv_[target][self_index_] = vc;

  if (leader_of(target) == self_index_) {
    maybe_build_new_view(now, target);
  }

  timer_armed_ = false;
  update_timer(now);
}

bool PbftReplica::verify_prepared_proof(const PreparedProof& p) const {
  if (tier::crypto::sha256(p.request) != p.req_digest) {
    return false;
  }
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
  // The base is the highest committed seq that more than a third of the weight
  // vouches for (so at least one honest replica reached it): one replica's
  // claim alone, e.g. 2^64-1, would move the carried slot past every honest
  // replica (or wrap it to 0) and stall the view. Same set -> same base on
  // every replica.
  std::vector<std::pair<std::uint64_t, std::uint16_t>> claims;
  claims.reserve(vcs.size());
  for (const auto& vc : vcs) {
    claims.emplace_back(vc.last_committed_seq, vc.sender_index);
  }
  std::sort(claims.begin(), claims.end(),
            [](const auto& a, const auto& b) { return a.first > b.first; });
  std::uint64_t base = 0;
  std::uint64_t weight = 0;
  for (const auto& [seq, sender] : claims) {
    weight += weight_of(sender);
    if (exceeds_one_third(weight)) {
      base = seq;
      break;
    }
  }
  if (base == std::numeric_limits<std::uint64_t>::max()) {
    return carry;  // carried_seq 0 matches no replica: the view is not adopted
  }
  carry.carried_seq = base + 1;
  std::uint64_t best_view = 0;
  bool found = false;
  for (const auto& vc : vcs) {
    if (vc.has_prepared && vc.prepared.seq == carry.carried_seq) {
      if (!found || vc.prepared.prepared_view > best_view) {
        carry.chosen = vc.prepared;
        best_view = vc.prepared.prepared_view;
        found = true;
      }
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

  const Carry carry = compute_carry(set);
  NewView nv;
  nv.committee_number = committee_number_;
  nv.committee_hash = committee_hash_;
  nv.new_view = new_view;
  nv.sender_index = self_index_;
  nv.view_changes = std::move(set);
  if (carry.chosen) {
    nv.has_proposal = true;
    PrePrepare pp;
    pp.committee_number = committee_number_;
    pp.committee_hash = committee_hash_;
    pp.view = new_view;
    pp.seq = carry.carried_seq;
    pp.sender_index = self_index_;
    pp.request = carry.chosen->request;
    pp.req_digest = carry.chosen->req_digest;
    pp.result_digest = carry.chosen->result_digest;
    pp.sig = to_signature(signer_.sign(pbft_signing_input(
        committee_hash_, new_view, pp.seq, MsgType::kPrePrepare, pp.req_digest,
        pp.result_digest)));
    nv.proposal = std::move(pp);
  } else {
    nv.has_proposal = false;
  }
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
  awaiting_new_view_ = false;
  backoff_shift_ = 0;

  phase_ = Phase::kIdle;
  have_active_value_ = false;
  active_request_.clear();
  active_req_digest_ = tier::crypto::Digest256{};
  active_result_digest_ = tier::crypto::Digest256{};

  const Carry carry = compute_carry(nv.view_changes);
  if (carry.carried_seq != active_seq()) {
    // Behind (or ahead of) the carried slot; cannot adopt. Catch-up (reading the
    // snapshot + log tail) is a separate mechanism (design section 6), deferred.
    update_timer(now);
    return;
  }

  if (nv.has_proposal) {
    const std::optional<tier::crypto::Digest256> res =
        execute_(nv.proposal.request);
    if (res && *res == nv.proposal.result_digest &&
        tier::crypto::sha256(nv.proposal.request) == nv.proposal.req_digest) {
      accept_value(now, nv.proposal.request, nv.proposal.req_digest,
                   nv.proposal.result_digest);
    }
  } else if (is_leader()) {
    try_propose(now);
  }
  update_timer(now);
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
  if (!valid_member(m.sender_index) || m.view < view_ || m.seq != active_seq()) {
    return;
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          pbft_signing_input(committee_hash_, m.view, m.seq, MsgType::kPrepare,
                             m.req_digest, m.result_digest),
          m.sig)) {
    return;
  }
  prepares_[{m.view, m.sender_index}] = m;
  evaluate_prepares(now);
}

void PbftReplica::on_commit(Clock::time_point now, const Commit& m) {
  if (m.committee_number != committee_number_ ||
      m.committee_hash != committee_hash_) {
    return;
  }
  if (!valid_member(m.sender_index) || m.view < view_ || m.seq != active_seq()) {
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
  view_change_rcv_[m.new_view][m.sender_index] = m;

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
  if (!valid_member(m.sender_index) ||
      m.sender_index != leader_of(m.new_view) || m.new_view < view_) {
    return;
  }
  if (!tier::crypto::ed25519_verify_strict(
          committee_.members[m.sender_index].node_key,
          newview_signing_input(m), m.sig)) {
    return;
  }
  // Validate the carried view-change set.
  std::set<std::uint16_t> seen;
  std::uint64_t weight = 0;
  for (const auto& vc : m.view_changes) {
    if (vc.new_view != m.new_view || !valid_member(vc.sender_index) ||
        seen.count(vc.sender_index) != 0) {
      return;
    }
    seen.insert(vc.sender_index);
    if (!tier::crypto::ed25519_verify_strict(
            committee_.members[vc.sender_index].node_key,
            viewchange_signing_input(vc), vc.sig)) {
      return;
    }
    if (vc.has_prepared && !verify_prepared_proof(vc.prepared)) {
      return;
    }
    weight += weight_of(vc.sender_index);
  }
  if (!is_quorum_weight(weight)) {
    return;
  }
  // The proposal must be exactly what the carried view-changes force.
  const Carry carry = compute_carry(m.view_changes);
  if (m.has_proposal) {
    if (!carry.chosen || m.proposal.view != m.new_view ||
        m.proposal.seq != carry.carried_seq ||
        m.proposal.req_digest != carry.chosen->req_digest ||
        m.proposal.result_digest != carry.chosen->result_digest ||
        tier::crypto::sha256(m.proposal.request) != m.proposal.req_digest) {
      return;
    }
    if (!tier::crypto::ed25519_verify_strict(
            committee_.members[m.sender_index].node_key,
            pbft_signing_input(committee_hash_, m.new_view, m.proposal.seq,
                               MsgType::kPrePrepare, m.proposal.req_digest,
                               m.proposal.result_digest),
            m.proposal.sig)) {
      return;
    }
  } else if (carry.chosen) {
    return;  // a value was prepared; the leader was obliged to carry it
  }
  process_new_view(now, m);
}

// --- dispatch / timing -----------------------------------------------------

void PbftReplica::tick(Clock::time_point now) {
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
