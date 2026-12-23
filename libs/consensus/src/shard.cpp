#include "tier/consensus/shard.hpp"

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <utility>

#include "tier/codec/committee.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/consensus/shard_sync.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/quorum.hpp"

namespace tier::consensus {

tier::crypto::Digest256 result_commitment(
    ByteSpan state, const std::vector<tier::state::Output>& outputs) {
  tier::codec::Encoder e;
  e.bytes_u32(state);
  e.count_u16(outputs.size());
  for (const auto& o : outputs) {
    e.u16(o.type);
    e.bytes_u32(o.payload);
  }
  return tier::crypto::sha256(e.bytes());
}

Shard::Recovery Shard::recover(const tier::state::Module& module,
                               ByteSpan config, ShardLog* log) {
  Recovery rec;
  const std::uint64_t last = (log != nullptr) ? log->last_seq() : 0;
  // Fresh shard: no log, or a log with nothing committed yet. Start from init.
  if (log == nullptr || last == 0) {
    rec.state = module.init(config);
    rec.committed_seq = 0;
    return rec;
  }
  // Restart: load the latest snapshot (or init if none) then re-apply the tail.
  if (auto snap = log->snapshot()) {
    rec.state = std::move(snap->state);
    rec.committed_seq = snap->seq;
  } else {
    rec.state = module.init(config);
    rec.committed_seq = 0;
  }
  constexpr std::size_t kBatch = 4096;
  while (rec.committed_seq < last) {
    const std::vector<ShardLog::Entry> batch =
        log->entries_after(rec.committed_seq, kBatch);
    if (batch.empty()) {
      throw std::runtime_error(
          "shard recovery: log tail is incomplete (missing entries)");
    }
    for (const ShardLog::Entry& e : batch) {
      tier::state::ApplyResult r = module.apply(
          ByteSpan(rec.state.data(), rec.state.size()),
          ByteSpan(e.request.data(), e.request.size()));
      if (!r.ok) {
        throw std::runtime_error(
            "shard recovery: a committed request no longer applies (corrupt log)");
      }
      // The log is not trusted blindly even on our own disk: the re-folded
      // result must match the commitment the shard certified for this seq.
      if (result_commitment(ByteSpan(r.state.data(), r.state.size()),
                            r.outputs) != e.result_digest) {
        throw std::runtime_error(
            "shard recovery: re-folded result diverges from the certified "
            "commitment (corrupt or tampered log)");
      }
      rec.state = std::move(r.state);
      rec.committed_seq = e.seq;
    }
  }
  return rec;
}

Shard::Shard(const tier::state::Module& module, ByteSpan config,
             tier::codec::CommitteeVersion committee, std::uint16_t self_index,
             const tier::crypto::Ed25519Signer& signer, PbftConfig cfg,
             SendFn send, ShardLog* log, std::uint32_t snapshot_interval)
    : Shard(module, recover(module, config, log), std::move(committee),
            self_index, signer, cfg, std::move(send), log, snapshot_interval) {}

Shard::Shard(const tier::state::Module& module, Recovery rec,
             tier::codec::CommitteeVersion committee, std::uint16_t self_index,
             const tier::crypto::Ed25519Signer& signer, PbftConfig cfg,
             SendFn send, ShardLog* log, std::uint32_t snapshot_interval)
    : module_(&module),
      instance_(module, std::move(rec.state)),
      committee_(committee),
      log_(log),
      snapshot_interval_(snapshot_interval == 0 ? kDefaultSnapshotInterval
                                                : snapshot_interval) {
  auto execute = [this](ByteSpan request) -> std::optional<tier::crypto::Digest256> {
    const tier::state::ApplyResult r = module_->apply(instance_.state(), request);
    if (!r.ok) {
      return std::nullopt;
    }
    return result_commitment(ByteSpan(r.state.data(), r.state.size()),
                             r.outputs);
  };
  auto decide = [this](const Decision& d) {
    tier::state::ApplyResult r =
        instance_.submit(ByteSpan(d.request.data(), d.request.size()));
    // Make the commit durable BEFORE recording it in memory: the log is the
    // source of truth. A failed append flips persist_ok() so the owner stops.
    if (log_ != nullptr) {
      ShardLog::Entry e;
      e.seq = d.seq;
      e.request = d.request;
      e.result_digest = d.result_digest;
      e.certificate = d.certificate;
      if (!log_->append(e)) {
        persist_ok_ = false;
      } else if (++since_snapshot_ >= snapshot_interval_) {
        since_snapshot_ = 0;
        if (!log_->write_snapshot(d.seq, instance_.state())) {
          persist_ok_ = false;
        }
      }
    }
    CommittedResult cr;
    cr.seq = d.seq;
    cr.request = d.request;
    cr.result_digest = d.result_digest;
    cr.certificate = d.certificate;
    cr.outputs = std::move(r.outputs);
    committed_.push_back(std::move(cr));
  };
  replica_ = std::make_unique<PbftReplica>(
      std::move(committee), self_index, signer, cfg, std::move(execute),
      std::move(send), std::move(decide), rec.committed_seq);
}

bool Shard::checkpoint() {
  if (log_ == nullptr) {
    return true;
  }
  const std::uint64_t seq = replica_->last_committed_seq();
  if (seq == 0) {
    return true;  // nothing committed yet
  }
  const bool ok = log_->write_snapshot(seq, instance_.state());
  if (!ok) {
    persist_ok_ = false;
  } else {
    since_snapshot_ = 0;
  }
  return ok;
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
    // and the re-folded result must reproduce the certified commitment. This
    // pins the entry to this exact seq (the commitment binds the full history),
    // so a peer cannot feed a valid certificate at the wrong position.
    const tier::state::ApplyResult r =
        module_->apply(instance_.state(), ByteSpan(e.request.data(), e.request.size()));
    if (!r.ok ||
        result_commitment(ByteSpan(r.state.data(), r.state.size()), r.outputs) !=
            e.result_digest) {
      break;
    }
    // Verified: fold for real, make durable, advance ordering.
    tier::state::ApplyResult folded =
        instance_.submit(ByteSpan(e.request.data(), e.request.size()));
    if (log_ != nullptr) {
      ShardLog::Entry le;
      le.seq = e.seq;
      le.request = e.request;
      le.result_digest = e.result_digest;
      le.certificate = e.certificate;
      if (!log_->append(le)) {
        persist_ok_ = false;
      }
    }
    CommittedResult cr;
    cr.seq = e.seq;
    cr.request = e.request;
    cr.result_digest = e.result_digest;
    cr.certificate = e.certificate;
    cr.outputs = std::move(folded.outputs);
    committed_.push_back(std::move(cr));
    replica_->note_external_commit(now, e.seq, tier::crypto::sha256(e.request));
    ++applied;
  }
  return applied;
}

}  // namespace tier::consensus
