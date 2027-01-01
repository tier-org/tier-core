#include "tier/consensus/shard.hpp"

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <utility>

#include "tier/codec/committee.hpp"
#include "tier/consensus/shard_sync.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/quorum.hpp"

namespace tier::consensus {

Shard::Shard(const tier::state::Module& module, ByteSpan config,
             tier::codec::CommitteeVersion committee, std::uint16_t self_index,
             const tier::crypto::Ed25519Signer& signer, PbftConfig cfg,
             SendFn send, ShardLog* log)
    : module_(&module), committee_(committee), log_(log) {
  std::uint64_t committed_seq = 0;
  std::optional<CommitProof> committed_proof;
  if (log_ != nullptr) {
    view_ = log_;
    if (const auto h = log_->head()) {
      head_ = *h;
      committed_seq = log_->last_seq();
      const std::vector<Byte> raw = log_->commit_proof();
      committed_proof = decode_commit_proof(ByteSpan(raw.data(), raw.size()));
    } else {
      // A fresh database: write the initial state and c_0 together.
      const tier::state::WriteSet init = module.init(config);
      head_ = tier::state::genesis_commitment(init);
      if (log_->last_seq() != 0 || !log_->init_state(init, head_)) {
        throw std::runtime_error("shard: cannot initialize the state in the log");
      }
    }
  } else {
    const tier::state::WriteSet init = module.init(config);
    mem_.apply(init);
    head_ = tier::state::genesis_commitment(init);
    view_ = &mem_;
  }

  // Speculative execution against the committed state: the commitment this
  // replica would certify for `request` as the next seq.
  auto execute = [this](ByteSpan request) -> std::optional<tier::crypto::Digest256> {
    const tier::state::ApplyResult r = module_->apply(*view_, request);
    if (!r.ok) {
      return std::nullopt;
    }
    return tier::state::next_commitment(head_, request, r.writes, r.outputs);
  };
  auto decide = [this](const Decision& d) {
    ShardLog::Entry e;
    e.seq = d.seq;
    e.request = d.request;
    e.result_digest = d.result_digest;
    e.certificate = d.certificate;
    tier::state::ApplyResult r = fold(e, &d.commit_proof);
    if (!persist_ok_) {
      return;  // not kept: nothing is reported as committed here (the owner stops)
    }
    CommittedResult cr;
    cr.seq = d.seq;
    cr.request = d.request;
    cr.result_digest = d.result_digest;
    cr.certificate = d.certificate;
    cr.outputs = std::move(r.outputs);
    record(std::move(cr));
  };
  replica_ = std::make_unique<PbftReplica>(
      std::move(committee), self_index, signer, cfg, std::move(execute),
      std::move(send), std::move(decide), committed_seq, committed_proof);
  // What the replica says is kept in the log before it is sent (C2): a
  // restart resumes from it instead of contradicting an earlier vote.
  if (log_ != nullptr) {
    const std::optional<std::vector<Byte>> raw = log_->votes();
    std::optional<PersistedVotes> restored;
    if (raw) {
      restored = decode_persisted_votes(ByteSpan(raw->data(), raw->size()));
      if (!restored) {
        // What this replica said before cannot be read back: going on could
        // contradict it. Stop, like a failed write.
        persist_ok_ = false;
        halt_reason_ = "the durable vote record does not read back";
      }
    }
    replica_->set_persistence(
        [this](const PersistedVotes& v) {
          const std::vector<Byte> enc = encode_persisted_votes(v);
          if (!log_->set_votes(ByteSpan(enc.data(), enc.size()))) {
            persist_ok_ = false;
            halt_reason_ = "durable vote write failed";
            return false;
          }
          return true;
        },
        restored);
  }
  // Entries written before commit proofs were kept: claimed and checked
  // against this log (PbftReplica::set_legacy).
  if (log_ != nullptr && log_->legacy_head() != 0) {
    use_legacy_head();
  }
}

void Shard::use_legacy_head() {
  replica_->set_legacy(
      log_->legacy_head(), [this](std::uint64_t seq) -> std::optional<PbftReplica::LegacyEntry> {
        const auto e = log_->entries_after(seq - 1, 1);
        if (e.size() != 1 || e[0].seq != seq) {
          return std::nullopt;
        }
        return PbftReplica::LegacyEntry{
            tier::crypto::sha256(ByteSpan(e[0].request.data(), e[0].request.size())),
            e[0].result_digest};
      });
}

void Shard::record(CommittedResult cr) {
  if (on_commit_) {
    on_commit_(cr);
  }
  committed_.push_back(std::move(cr));
  while (committed_.size() > kCommittedRecord) {
    committed_.pop_front();
  }
}

tier::state::ApplyResult Shard::fold(const ShardLog::Entry& entry,
                                     const CommitProof* proof) {
  const ByteSpan request(entry.request.data(), entry.request.size());
  tier::state::ApplyResult r = module_->apply(*view_, request);
  const tier::crypto::Digest256 next =
      tier::state::next_commitment(head_, request, r.writes, r.outputs);
  if (!r.ok || next != entry.result_digest) {
    // The quorum certified a result this replica does not reproduce: its
    // state is wrong. Stop rather than keep ordering money on it.
    persist_ok_ = false;
    halt_reason_ = "the committed result does not re-fold against the local state";
    r.ok = false;
    r.writes.clear();
    r.outputs.clear();
    return r;
  }
  if (log_ != nullptr) {
    const std::vector<Byte> raw = proof != nullptr ? encode_commit_proof(*proof)
                                                   : std::vector<Byte>{};
    if (!log_->commit(entry, r.writes, next, ByteSpan(raw.data(), raw.size()))) {
      // Not durable: the head and state stay where the log is, and the node
      // stops (persist_ok) rather than order on a state it could not keep.
      persist_ok_ = false;
      halt_reason_ = "durable log write failed";
      r.ok = false;
      r.writes.clear();
      r.outputs.clear();
      return r;
    }
  } else {
    mem_.apply(r.writes);
  }
  head_ = next;
  return r;
}

std::vector<Byte> Shard::sync_request(std::size_t max) const {
  SyncRequest r;
  r.committee_number = committee_.number;
  r.committee_hash = tier::codec::committee_version_hash(committee_);
  r.after_seq = replica_->last_committed_seq();
  r.max = static_cast<std::uint16_t>(std::min<std::size_t>(max, kSyncMaxEntries));
  r.want_proof = replica_->needs_commit_proof();
  return encode_sync_request(r);
}

std::vector<Byte> Shard::serve_sync(ByteSpan request) const {
  if (log_ == nullptr) {
    return {};  // no durable history to serve
  }
  const auto req = decode_sync_request(request);
  if (!req) {
    return {};
  }
  if (req->committee_number != committee_.number ||
      req->committee_hash != tier::codec::committee_version_hash(committee_)) {
    return {};  // a request for a different shard
  }
  const std::size_t want =
      std::min<std::size_t>(req->max == 0 ? kSyncMaxEntries : req->max,
                            kSyncMaxEntries);
  SyncResponse resp;
  resp.committee_number = committee_.number;
  resp.committee_hash = req->committee_hash;
  resp.entries = log_->entries_after(req->after_seq, want);
  trim_sync_response(resp, kSyncMaxResponseBytes);
  const std::optional<CommitProof>& proof = replica_->last_commit_proof();
  if (resp.entries.empty()) {
    // At our head without its proof (a log from before proofs, or an entry
    // that came without one): the proof alone, so it can vote in view changes.
    if (req->want_proof && proof && req->after_seq == replica_->last_committed_seq() &&
        proof->seq == req->after_seq) {
      resp.head_proof = *proof;
      return encode_sync_response(resp);
    }
    // No proof of it to be had: we wrote it before proofs were kept. Said so,
    // the asker counts it as legacy too instead of waiting for a proof.
    if (req->want_proof && req->after_seq != 0 && req->after_seq <= log_->legacy_head() &&
        req->after_seq <= replica_->last_committed_seq()) {
      resp.head_legacy = req->after_seq;
      return encode_sync_response(resp);
    }
    return {};  // nothing past their point; no reply worth sending
  }
  // Ending at our head: send its commit proof too, within the budget (else
  // end one entry earlier, where no proof is due). One entry alone may exceed
  // the budget up to the frame; one too large for the frame with the proof
  // goes without it: the peer asks for it alone next (want_proof).
  if (proof && resp.entries.back().seq == replica_->last_committed_seq() &&
      proof->seq == resp.entries.back().seq) {
    resp.head_proof = *proof;
    const std::size_t size = encode_sync_response(resp).size();
    if (resp.entries.size() > 1 && size > kSyncMaxResponseBytes) {
      resp.head_proof.reset();
      resp.entries.pop_back();
    } else if (size > kTransportFrameBytes - kShardFraming) {
      resp.head_proof.reset();
    }
  }
  return encode_sync_response(resp);
}

std::size_t Shard::apply_sync(Clock::time_point now, ByteSpan response) {
  const auto resp = decode_sync_response(response);
  if (!resp) {
    return 0;
  }
  if (resp->committee_number != committee_.number ||
      resp->committee_hash != tier::codec::committee_version_hash(committee_)) {
    return 0;
  }
  std::size_t applied = 0;
  for (const ShardLog::Entry& e : resp->entries) {
    // In order only: the next seq we still need.
    if (e.seq != replica_->last_committed_seq() + 1) {
      break;
    }
    // (1) the certificate must verify against our committee and (2) certify
    // exactly this result commitment. verify_certificate checks the committee
    // number+hash, membership, signatures and quorum.
    if (e.certificate.tx_hash != e.result_digest ||
        !tier::ledger::verify_certificate(e.certificate, committee_)) {
      break;
    }
    // (3) re-fold against our own state: a committed request must still apply,
    // and the re-folded result must reproduce the certified commitment. The
    // commitment chains every earlier one, so this pins the entry to this exact
    // seq: a peer cannot feed a valid certificate at the wrong position.
    const ByteSpan request(e.request.data(), e.request.size());
    const tier::state::ApplyResult probe = module_->apply(*view_, request);
    if (!probe.ok || tier::state::next_commitment(head_, request, probe.writes,
                                                  probe.outputs) != e.result_digest) {
      break;
    }
    // Verified: fold for real, make durable, advance ordering. The last entry
    // may come with its commit proof.
    const CommitProof* proof = nullptr;
    if (resp->head_proof && resp->head_proof->seq == e.seq &&
        resp->head_proof->req_digest == tier::crypto::sha256(request) &&
        resp->head_proof->result_digest == e.result_digest &&
        replica_->verify_commit_proof(*resp->head_proof)) {
      proof = &*resp->head_proof;
    }
    tier::state::ApplyResult folded = fold(e, proof);
    if (!persist_ok_) {
      break;  // not kept: ordering must not move past the log
    }
    CommittedResult cr;
    cr.seq = e.seq;
    cr.request = e.request;
    cr.result_digest = e.result_digest;
    cr.certificate = e.certificate;
    cr.outputs = std::move(folded.outputs);
    record(std::move(cr));
    replica_->note_external_commit(now, e.seq, tier::crypto::sha256(request), proof);
    ++applied;
  }
  // The proof alone, of our head: it must name exactly the entry we committed
  // there (its request and result) and verify; then it is kept and stored.
  if (resp->entries.empty() && resp->head_proof && log_ != nullptr &&
      replica_->needs_commit_proof() &&
      resp->head_proof->seq == replica_->last_committed_seq()) {
    const auto head = log_->entries_after(resp->head_proof->seq - 1, 1);
    if (head.size() == 1 && head[0].seq == resp->head_proof->seq &&
        head[0].result_digest == resp->head_proof->result_digest &&
        replica_->adopt_commit_proof(
            *resp->head_proof,
            tier::crypto::sha256(ByteSpan(head[0].request.data(), head[0].request.size())))) {
      const std::vector<Byte> raw = encode_commit_proof(*resp->head_proof);
      if (!log_->set_commit_proof(ByteSpan(raw.data(), raw.size()))) {
        persist_ok_ = false;
      }
    }
  }
  // Our head has no proof anywhere (a replica new after the upgrade caught up
  // on entries an older release wrote): count it as legacy, as the server
  // does. This replica then claims its head, and checks the others' claims,
  // against its own certified entries, instead of sitting out every view
  // change until the next commit. Safe whoever says so: a legacy claim is
  // taken only where it matches the taker's own log. A proof learned later
  // still takes precedence.
  if (resp->entries.empty() && resp->head_legacy && log_ != nullptr && persist_ok_ &&
      replica_->needs_commit_proof() && *resp->head_legacy == replica_->last_committed_seq()) {
    if (!log_->raise_legacy_head(replica_->last_committed_seq())) {
      persist_ok_ = false;
      halt_reason_ = "durable log write failed";
    } else {
      use_legacy_head();
    }
  }
  return applied;
}

}  // namespace tier::consensus
