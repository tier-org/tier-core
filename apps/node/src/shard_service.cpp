#include "shard_service.hpp"

#include <algorithm>
#include <utility>

#include "tier/codec/coin.hpp"       // compute_module_address
#include "tier/codec/committee.hpp"  // committee_version_hash
#include "tier/consensus/pbft.hpp"
#include "tier/consensus/shard_sync.hpp"
#include "tier/core/control.hpp"  // ControlType::shard_message
#include "tier/crypto/hash.hpp"
#include "tier/modules/assets/assets.hpp"

namespace tier::node {
namespace {

using tier::codec::Byte;
using tier::codec::ByteSpan;
namespace ms = tier::modules::multisig;

// How often a replica proactively asks a peer for any committed tail it is
// missing (catch-up). A healthy, in-sync replica just gets empty replies.
constexpr auto kSyncInterval = std::chrono::seconds(3);
constexpr std::size_t kSyncBatch = tier::consensus::kSyncMaxEntries;

PeerId peer_of(const tier::crypto::Ed25519PublicKey& key) {
  const Digest256 h = tier::crypto::sha256(ByteSpan(key.data(), key.size()));
  PeerId p{};
  std::copy(h.begin(), h.end(), p.begin());
  return p;
}

}  // namespace

ShardService::ShardService(const tier::codec::CommitteeVersion& committee,
                           const tier::crypto::NodeIdentity& identity,
                           std::uint16_t self_index, std::vector<Byte> config,
                           std::optional<tier::consensus::ShardLog> log, SendFn send)
    : module_(committee.network_id),
      identity_(identity),
      committee_(committee),
      self_index_(self_index),
      config_(std::move(config)),
      mda_(ms::registry_id()),
      log_(std::move(log)),
      send_(std::move(send)) {
  peer_of_index_.reserve(committee_.members.size());
  for (std::size_t i = 0; i < committee_.members.size(); ++i) {
    const PeerId p = peer_of(committee_.members[i].node_key);
    peer_of_index_.push_back(p);
    index_of_peer_.emplace(p, static_cast<std::uint16_t>(i));
  }
}

std::unique_ptr<ShardService> ShardService::create(
    const tier::codec::CommitteeVersion& committee,
    const tier::crypto::NodeIdentity& identity,
    const std::vector<ms::GenesisInstance>& genesis, ms::LockLookup locks,
    const std::string& log_path, SendFn send, std::string* error) {
  const auto fail = [&](const std::string& m) -> std::unique_ptr<ShardService> {
    if (error != nullptr) {
      *error = m;
    }
    return nullptr;
  };

  // We can only run a replica if our node key is a committee member.
  std::optional<std::uint16_t> self_index;
  for (std::size_t i = 0; i < committee.members.size(); ++i) {
    if (committee.members[i].node_key == identity.public_key()) {
      self_index = static_cast<std::uint16_t>(i);
      break;
    }
  }
  if (!self_index) {
    return fail("node key is not a member of the shard committee");
  }
  std::vector<Byte> config = ms::encode_registry_config(genesis);

  std::string log_err;
  auto log = tier::consensus::ShardLog::open(
      log_path, committee.network_id, tier::codec::committee_version_hash(committee),
      ms::kRegistryType, &log_err);
  if (!log) {
    return fail("shard log: " + log_err);
  }

  std::unique_ptr<ShardService> svc(new ShardService(
      committee, identity, *self_index, std::move(config), std::move(log), std::move(send)));

  // The shard's outbound PBFT messages go to committee peers by index.
  ShardService* raw = svc.get();
  auto shard_send = [raw](std::uint16_t to, const std::vector<Byte>& msg) {
    if (to < raw->peer_of_index_.size()) {
      raw->send_framed(raw->peer_of_index_[to], Kind::kPbft,
                       ByteSpan(msg.data(), msg.size()));
    }
  };
  tier::consensus::PbftConfig pcfg;
  try {
    svc->shard_ = std::make_unique<tier::consensus::Shard>(
        raw->module_, ByteSpan(raw->config_.data(), raw->config_.size()),
        raw->committee_, *self_index, raw->identity_.signer(), pcfg,
        std::move(shard_send), raw->log_ ? &*raw->log_ : nullptr);
  } catch (const std::exception& e) {
    return fail(std::string("shard: ") + e.what());
  }
  svc->authority_ = std::make_unique<tier::modules::system::SystemAuthority>(
      committee.network_id, [raw]() -> const tier::state::StateView& { return raw->shard_->state(); },
      std::move(locks));
  return svc;
}

std::vector<Byte> ShardService::frame(Kind kind, ByteSpan payload) const {
  std::vector<Byte> out;
  out.reserve(payload.size() + 2);
  out.push_back(static_cast<Byte>(tier::core::ControlType::shard_message));
  out.push_back(static_cast<Byte>(kind));
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

void ShardService::send_framed(const PeerId& to, Kind kind, ByteSpan payload) {
  send_(to, frame(kind, payload));
}

std::optional<std::uint16_t> ShardService::index_of(const PeerId& from) const {
  const auto it = index_of_peer_.find(from);
  if (it == index_of_peer_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void ShardService::handle(Clock::time_point now, const PeerId& from,
                          ByteSpan control_bytes) {
  // [ControlType::shard_message][kind][payload]. The dispatch guarantees byte 0;
  // re-check defensively and require the envelope byte.
  if (control_bytes.size() < 2 ||
      control_bytes[0] !=
          static_cast<Byte>(tier::core::ControlType::shard_message)) {
    return;
  }
  const auto kind = static_cast<Kind>(control_bytes[1]);
  const ByteSpan payload = control_bytes.subspan(2);
  switch (kind) {
    case Kind::kPbft: {
      // PBFT rounds come only from committee members (indexed); ignore others.
      if (const auto idx = index_of(from)) {
        shard_->handle(now, *idx, payload);
      }
      return;
    }
    case Kind::kSync: {
      const auto st = tier::consensus::peek_sync_type(payload);
      if (st == tier::consensus::SyncMsgType::kRequest) {
        const std::vector<Byte> resp = shard_->serve_sync(payload);
        if (!resp.empty()) {
          send_framed(from, Kind::kSync, ByteSpan(resp.data(), resp.size()));
        }
      } else if (st == tier::consensus::SyncMsgType::kResponse) {
        (void)shard_->apply_sync(now, payload);
      }
      return;
    }
    case Kind::kSubmit:
      // A client-submitted registry request (multisig or asset). The
      // module validates it inside apply(); an invalid one is a clean reject.
      admit(now, from, payload);
      return;
    case Kind::kQuery: {
      // Anyone may read the state: it is public (signer sets, executors).
      if (payload.size() <= 8) {
        return;
      }
      const auto resp = answer_payload(payload.subspan(0, 8), payload.subspan(8));
      if (resp) {
        send_framed(from, Kind::kState, ByteSpan(resp->data(), resp->size()));
      }
      return;
    }
    case Kind::kState:
      return;  // answers to our own queries are read by the transfer proxy
  }
}

std::optional<std::vector<Byte>> ShardService::answer_payload(
    ByteSpan nonce, ByteSpan query) const {
  const auto result = tier::modules::system::answer_query(shard_->state(), query);
  if (!result) {
    return std::nullopt;
  }
  std::vector<Byte> out(nonce.begin(), nonce.end());
  out.insert(out.end(), mda_.begin(), mda_.end());
  const std::uint64_t seq = shard_->last_committed_seq();
  for (int s = 56; s >= 0; s -= 8) {
    out.push_back(static_cast<Byte>(seq >> s));
  }
  out.insert(out.end(), result->begin(), result->end());
  return out;
}

void ShardService::submit(Clock::time_point now, ByteSpan request) {
  admit(now, PeerId{}, request);  // this node's own
}

namespace {

// Refill `b` (a minute's worth at most) and say whether it holds one token.
template <typename Bucket, typename TimePoint>
bool refill(Bucket& b, TimePoint now, double per_minute) {
  if (b.at == TimePoint{}) {
    b.tokens = per_minute;  // a new origin starts full
  } else if (now > b.at) {
    const double minutes = std::chrono::duration<double>(now - b.at).count() / 60.0;
    b.tokens = std::min(per_minute, b.tokens + (minutes * per_minute));
  }
  b.at = now;
  return b.tokens >= 1.0;
}

}  // namespace

void ShardService::admit(Clock::time_point now, const PeerId& origin, ByteSpan request) {
  // A bucket idle for a minute is full again, as good as none: dropped, so
  // the maps hold only origins heard from lately.
  if (now - buckets_pruned_ >= std::chrono::minutes(1)) {
    for (auto* m : {&free_by_origin_, &signed_by_origin_}) {
      std::erase_if(*m, [&](const auto& kv) { return now - kv.second.at >= std::chrono::minutes(1); });
    }
    buckets_pruned_ = now;
  }
  const bool free_op =
      !request.empty() && (request[0] == tier::modules::multisig::kOpRegister ||
                           request[0] == tier::modules::assets::kOpCreate);
  if (!free_op) {
    Bucket& mine = signed_by_origin_[origin];
    if (refill(mine, now, kSignedOpsPerMinute) && shard_->submit(now, request)) {
      mine.tokens -= 1.0;
    }
    return;
  }
  Bucket& mine = free_by_origin_[origin];
  const bool origin_ok = refill(mine, now, kFreeOpsPerMinute);
  const bool global_ok = refill(free_global_, now, kFreeOpsGlobalPerMinute);
  if (origin_ok && global_ok && shard_->submit(now, request)) {
    mine.tokens -= 1.0;
    free_global_.tokens -= 1.0;
  }
}

void ShardService::tick(Clock::time_point now) {
  shard_->tick(now);
  // Catch-up: periodically ask the next committee peer for any tail past our
  // committed seq. Over-asking is harmless (an in-sync peer replies with
  // nothing); a lagging or restarted replica converges from it.
  const std::size_t n = committee_.members.size();
  if (n <= 1) {
    return;
  }
  if (now - last_sync_ < kSyncInterval) {
    return;
  }
  last_sync_ = now;
  // Rotate to a peer that is not ourselves.
  next_sync_peer_ = static_cast<std::uint16_t>((next_sync_peer_ + 1) % n);
  if (next_sync_peer_ == self_index_) {
    next_sync_peer_ = static_cast<std::uint16_t>((next_sync_peer_ + 1) % n);
  }
  const std::vector<Byte> req = shard_->sync_request(kSyncBatch);
  send_framed(peer_of_index_[next_sync_peer_], Kind::kSync,
              ByteSpan(req.data(), req.size()));
}

}  // namespace tier::node
