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
  if (log_ != nullptr) {
    view_ = log_;
    if (const auto h = log_->head()) {
      head_ = *h;
      committed_seq = log_->last_seq();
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
    tier::state::ApplyResult r = fold(e);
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
      std::move(send), std::move(decide), committed_seq);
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

tier::state::ApplyResult Shard::fold(const ShardLog::Entry& entry) {
  const ByteSpan request(entry.request.data(), entry.request.size());
  tier::state::ApplyResult r = module_->apply(*view_, request);
  const tier::crypto::Digest256 next =
      tier::state::next_commitment(head_, request, r.writes, r.outputs);
  if (!r.ok || next != entry.result_digest) {
    // The quorum certified a result this replica does not reproduce: its
    // state is wrong. Stop rather than keep ordering money on it.
    persist_ok_ = false;
    r.ok = false;
    r.writes.clear();
    r.outputs.clear();
    return r;
  }
  if (log_ != nullptr) {
    if (!log_->commit(entry, r.writes, next)) {
      persist_ok_ = false;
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
  if (resp.entries.empty()) {
    return {};  // nothing past their point; no reply worth sending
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
    // Verified: fold for real, make durable, advance ordering.
    tier::state::ApplyResult folded = fold(e);
    CommittedResult cr;
    cr.seq = e.seq;
    cr.request = e.request;
    cr.result_digest = e.result_digest;
    cr.certificate = e.certificate;
    cr.outputs = std::move(folded.outputs);
    record(std::move(cr));
    replica_->note_external_commit(now, e.seq, tier::crypto::sha256(request));
    ++applied;
  }
  return applied;
}

}  // namespace tier::consensus
