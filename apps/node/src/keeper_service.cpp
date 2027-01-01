#include "keeper_service.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <limits>
#include <set>
#include <utility>

#include "tier/codec/coin.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/decoder.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "transfer_proxy.hpp"  // split_host_port

static_assert(tier::modules::multisig::kSignerShareBytes == tier::keeper::Store::kMaxSignerBytes,
              "multisig kMaxPayments is sized to a member's keeper share");

namespace tier::node {
namespace {

namespace kp = tier::keeper;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;

constexpr auto kRedialInterval = std::chrono::seconds(5);
constexpr auto kSyncInterval = std::chrono::seconds(5);
constexpr auto kSyncStale = std::chrono::seconds(20);
constexpr auto kExpireInterval = std::chrono::seconds(60);
constexpr auto kGenesisInterval = std::chrono::seconds(60);
// A keeper takes records for recipients it ranks in the top kAcceptSpread
// (wider than kReplicas: two nodes' views of the keeper set may differ for a
// moment while a keeper joins or leaves).
// Why accept() refuses a record for want of room (kept for the sync retry).
constexpr const char* kStoreFull = "storage for this recipient is full";

constexpr std::size_t kAcceptSpread = kp::kReplicas * 2;

std::uint64_t unix_now() { return static_cast<std::uint64_t>(std::time(nullptr)); }

core::PeerId peer_of(const Ed25519PublicKey& key) {
  const Digest256 h = tier::crypto::sha256(tier::crypto::ByteSpan(key.data(), key.size()));
  core::PeerId p{};
  std::copy(h.begin(), h.end(), p.begin());
  return p;
}

std::vector<std::uint8_t> text_bytes(const std::string& s) { return {s.begin(), s.end()}; }

std::vector<std::uint8_t> page_body(bool ok, std::span<const std::uint8_t> data) {
  std::vector<std::uint8_t> out;
  out.reserve(data.size() + 1);
  out.push_back(ok ? 1 : 0);
  out.insert(out.end(), data.begin(), data.end());
  return out;
}

bool contains(const std::vector<Ed25519PublicKey>& v, const Ed25519PublicKey& k) {
  return std::find(v.begin(), v.end(), k) != v.end();
}

}  // namespace

KeeperService::KeeperService(net::Node& node, tier::codec::CommitteeVersion committee,
                             std::optional<KeeperRole> role,
                             std::chrono::milliseconds timeout)
    : node_(node),
      committee_(std::move(committee)),
      role_(role ? std::make_unique<KeeperRole>(std::move(*role)) : nullptr),
      timeout_(timeout) {
  for (const auto& m : committee_.members) {
    key_of_[peer_of(m.node_key)] = m.node_key;
  }
}

std::vector<Ed25519PublicKey> KeeperService::keepers() const {
  std::vector<Ed25519PublicKey> out;
  for (const auto& [id, key] : key_of_) {
    if (id == node_.peer_id()) {
      if (role_) {
        out.push_back(key);
      }
      continue;
    }
    const auto info = node_.membership().find(id);
    if (info && tier::core::has_role(info->roles, tier::core::Role::validator) &&
        tier::core::has_role(info->roles, tier::core::Role::keeper)) {
      out.push_back(key);
    }
  }
  return out;
}

bool KeeperService::is_keeper() const { return role_ != nullptr; }

// ---- Client side ----

void KeeperService::keep_message(const core::PeerId& user, std::span<const Byte> blob) {
  if (blob.empty() || blob.size() > kp::kMaxRecordData) {
    return;
  }
  kp::Record r;
  r.type = kp::RecordType::message;
  std::copy(user.begin(), user.end(), r.recipient.begin());
  r.expires = unix_now() + kp::kMaxTtl;
  r.data.assign(blob.begin(), blob.end());
  gateway::KeeperRequest req;
  req.op = gateway::kKeeperPut;
  req.body = kp::encode_record(r);
  std::fprintf(stderr, "keeper: keeping an undelivered message (%zu bytes) for %02x%02x%02x%02x\n",
               blob.size(), user[0], user[1], user[2], user[3]);
  request(req, [](const gateway::KeeperReply& reply) {
    if (reply.ok) {
      std::fputs("keeper: the undelivered message is kept\n", stderr);
    } else {
      std::fprintf(stderr, "keeper: an undelivered message was not kept: %s\n",
                   std::string(reply.data.begin(), reply.data.end()).c_str());
    }
  });
}

void KeeperService::request(const gateway::KeeperRequest& req, Done done) {
  gateway::KeeperReply fail;
  fail.op = req.op;
  fail.replica = req.replica;
  const auto refuse = [&](const std::string& why) {
    fail.data = text_bytes(why);
    done(fail);
  };
  Digest256 recipient{};
  kp::Kind kind = kp::Kind::kPut;
  if (req.op == gateway::kKeeperPut) {
    const auto r = kp::decode_record(req.body);
    if (!r) {
      refuse("malformed keeper record");
      return;
    }
    recipient = r->recipient;
  } else {
    const auto a = kp::decode_access(node_.network(), req.body);
    const std::uint8_t want = req.op == gateway::kKeeperGet ? kp::kAccessGet : kp::kAccessAck;
    if (!a || a->op != want) {
      refuse("malformed or unsigned keeper access");
      return;
    }
    recipient = a->recipient;
    kind = req.op == gateway::kKeeperGet ? kp::Kind::kGet : kp::Kind::kAck;
  }
  const auto responsible = kp::responsible(keepers(), recipient);
  fail.replicas = static_cast<std::uint8_t>(responsible.size());
  if (responsible.empty()) {
    refuse("no keepers on the network");
    return;
  }
  Job job;
  job.nonce = next_nonce_++;
  job.op = req.op;
  job.replica = req.replica;
  job.replicas = static_cast<std::uint8_t>(responsible.size());
  if (req.op == gateway::kKeeperGet) {
    if (req.replica >= responsible.size()) {
      refuse("no such keeper replica");
      return;
    }
    job.targets.push_back(peer_of(responsible[req.replica]));
  } else {
    for (const auto& k : responsible) {
      job.targets.push_back(peer_of(k));
    }
  }
  job.frame = kp::frame(kind, job.nonce, req.body);
  job.deadline = Clock::now() + timeout_;
  job.done = std::move(done);
  jobs_.push_back(std::move(job));
  auto it = std::prev(jobs_.end());
  // We may be one of the keepers ourselves: answer that part here.
  if (role_ && std::find(it->targets.begin(), it->targets.end(), node_.peer_id()) !=
                   it->targets.end()) {
    const auto body = serve(kind, req.body, node_.peer_id());
    it->sent.insert(node_.peer_id());
    const auto reply_kind = kind == kp::Kind::kGet ? kp::Kind::kPage : kp::Kind::kResult;
    if (absorb(it, node_.peer_id(), reply_kind, body)) {
      return;
    }
  }
  if (it->answered >= it->targets.size()) {
    finish(it);
  }
}

std::optional<Ed25519PublicKey> KeeperService::self_key() const {
  const auto it = key_of_.find(node_.peer_id());
  if (it == key_of_.end()) {
    return std::nullopt;
  }
  return it->second;
}

bool KeeperService::absorb(std::list<Job>::iterator it, const core::PeerId& from,
                           kp::Kind kind, std::span<const Byte> body) {
  if (it->sent.count(from) == 0 || it->answered_by.count(from) != 0) {
    return false;
  }
  it->answered_by.insert(from);
  ++it->answered;
  if (kind == kp::Kind::kPage) {
    if (it->op != gateway::kKeeperGet || body.empty()) {
      return false;
    }
    gateway::KeeperReply r;
    r.op = it->op;
    r.replica = it->replica;
    r.replicas = it->replicas;
    r.ok = body[0] == 1;
    r.data.assign(body.begin() + 1, body.end());
    Done done = std::move(it->done);
    jobs_.erase(it);
    done(std::move(r));
    return true;
  }
  const auto res = kp::decode_result(body);
  if (res && res->ok) {
    ++it->stored;
  } else {
    if (!it->errors.empty()) {
      it->errors += "; ";
    }
    it->errors += res ? res->text : "bad answer";
  }
  if (it->answered >= it->targets.size()) {
    finish(it);
    return true;
  }
  return false;
}

void KeeperService::finish(std::list<Job>::iterator it) {
  Job job = std::move(*it);
  jobs_.erase(it);
  gateway::KeeperReply r;
  r.op = job.op;
  r.replica = job.replica;
  r.replicas = job.replicas;
  if (job.op == gateway::kKeeperGet) {
    // A page answer finished the job already; reaching here means none came.
    r.ok = false;
    r.data = text_bytes(job.errors.empty() ? "keeper did not answer" : job.errors);
  } else {
    r.ok = job.stored > 0;
    std::string text = (job.op == gateway::kKeeperPut ? "stored by " : "deleted on ") +
                       std::to_string(job.stored) + " of " +
                       std::to_string(job.targets.size()) + " keepers";
    if (!job.errors.empty()) {
      text += " (" + job.errors + ")";
    }
    r.data = text_bytes(text);
  }
  job.done(std::move(r));
}

void KeeperService::dial(const core::PeerId& id, Clock::time_point now) {
  auto& last = last_dial_[id];
  if (last != Clock::time_point{} && now - last < kRedialInterval) {
    return;
  }
  const auto info = node_.membership().find(id);
  if (!info) {
    return;
  }
  for (const auto& addr : info->addresses) {
    if (const auto hp = split_host_port(addr)) {
      last = now;
      node_.connect(hp->first, hp->second);
      return;
    }
  }
}

void KeeperService::tick() {
  const auto now = Clock::now();
  const auto connected = node_.connected_peers();
  for (auto it = jobs_.begin(); it != jobs_.end();) {
    auto cur = it++;
    for (const auto& t : cur->targets) {
      if (cur->sent.count(t) != 0) {
        continue;
      }
      if (std::find(connected.begin(), connected.end(), t) != connected.end() &&
          node_.send_control(t, cur->frame)) {
        cur->sent.insert(t);
      } else {
        dial(t, now);
      }
    }
    if (cur->answered >= cur->targets.size() || now >= cur->deadline) {
      finish(cur);
    }
  }
  if (!role_) {
    return;
  }
  const auto set = keepers();
  tick_sync(now, set);
  if (last_expire_ == Clock::time_point{} || now - last_expire_ >= kExpireInterval) {
    last_expire_ = now;
    role_->store->expire(unix_now());
  }
  if (last_genesis_ == Clock::time_point{} || now - last_genesis_ >= kGenesisInterval) {
    last_genesis_ = now;
    keep_genesis(set);
  }
}

// ---- Messages ----

void KeeperService::on_message(const core::PeerId& from, std::span<const Byte> payload) {
  const auto f = kp::parse_frame(payload);
  if (!f) {
    return;
  }
  switch (f->kind) {
    case kp::Kind::kPut:
    case kp::Kind::kGet:
    case kp::Kind::kAck:
    case kp::Kind::kSync: {
      const auto reply_kind = f->kind == kp::Kind::kGet    ? kp::Kind::kPage
                              : f->kind == kp::Kind::kSync ? kp::Kind::kChanges
                                                           : kp::Kind::kResult;
      std::vector<Byte> body;
      if (role_) {
        body = serve(f->kind, f->body, from);
      } else if (f->kind == kp::Kind::kGet) {
        body = page_body(false, text_bytes("not a keeper"));
      } else if (f->kind == kp::Kind::kSync) {
        return;
      } else {
        body = kp::encode_result(false, "not a keeper");
      }
      if (f->kind == kp::Kind::kSync && body.empty()) {
        return;
      }
      (void)node_.send_control(from, kp::frame(reply_kind, f->nonce, body));
      return;
    }
    case kp::Kind::kResult:
    case kp::Kind::kPage: {
      const auto it = std::find_if(jobs_.begin(), jobs_.end(),
                                   [&](const Job& j) { return j.nonce == f->nonce; });
      if (it != jobs_.end()) {
        (void)absorb(it, from, f->kind, f->body);
      }
      return;
    }
    case kp::Kind::kChanges: {
      if (!role_ || sync_pending_.count(from) == 0) {
        return;
      }
      sync_pending_.erase(from);
      const auto asked = retrying_.find(from);
      const bool retry = asked != retrying_.end();
      const std::uint64_t retry_from = retry ? asked->second : 0;
      if (retry) {
        retrying_.erase(asked);
      }
      const auto key = key_of_.find(from);
      const auto c = kp::decode_changes(f->body);
      if (key == key_of_.end() || !c) {
        return;
      }
      const std::uint64_t now = unix_now();
      std::set<std::uint64_t> seen;
      for (const auto& ch : c->changes) {
        seen.insert(ch.seq);
        const bool again = sync_retries_.pending(key->second, ch.seq);
        if (retry && !again) {
          continue;  // a retry takes only the records it asked for again
        }
        if (!ch.deleted) {
          if (accept(ch.record, true) == kStoreFull) {
            sync_retries_.refused(key->second, ch.seq, now);
          } else if (again) {
            sync_retries_.done(key->second, ch.seq);
          }
        } else if (ch.proof != kp::kNoProof) {
          apply_synced_delete(ch, c->proofs[ch.proof], now);
        }
      }
      if (retry) {
        // Asked for again but not in a reply that covers its seq: the record is
        // gone at the peer (acked, expired, or not ours to keep any more).
        sync_retries_.settle(key->second, retry_from,
                             c->more ? c->next : std::numeric_limits<std::uint64_t>::max(),
                             seen);
        return;  // the cursor stays; the rest comes in the regular sync
      }
      role_->store->set_cursor(key->second, c->next);
      if (c->more) {
        tier::codec::Encoder e;
        e.u64(c->next);
        if (node_.send_control(from, kp::frame(kp::Kind::kSync, 0, e.bytes()))) {
          sync_pending_[from] = Clock::now();
        }
      }
      return;
    }
  }
}

// ---- Keeper side ----

std::vector<std::uint8_t> KeeperService::serve(kp::Kind kind, std::span<const Byte> body,
                                               const core::PeerId& from) {
  const std::uint64_t now = unix_now();
  switch (kind) {
    case kp::Kind::kPut: {
      const auto r = kp::decode_record(body);
      if (!r) {
        return kp::encode_result(false, "malformed record");
      }
      const std::string why = accept(*r, false);
      return kp::encode_result(why.empty(), why.empty() ? "stored" : why);
    }
    case kp::Kind::kGet: {
      const auto a = kp::decode_access(node_.network(), body);
      if (!a || a->op != kp::kAccessGet || !may_access(*a)) {
        return page_body(false, text_bytes("access denied"));
      }
      const auto page = kp::encode_page(role_->store->get(a->recipient, a->from, now));
      return page_body(true, page);
    }
    case kp::Kind::kAck: {
      const auto a = kp::decode_access(node_.network(), body);
      if (!a || a->op != kp::kAccessAck || !may_access(*a) || !owns_recipient(*a)) {
        return kp::encode_result(false, "access denied");
      }
      const std::size_t n = role_->store->ack(a->recipient, a->ids, now, body);
      return kp::encode_result(true, std::to_string(n) + " deleted");
    }
    case kp::Kind::kSync: {
      const auto key = key_of_.find(from);
      if (key == key_of_.end()) {
        return {};
      }
      const auto set = keepers();
      if (!contains(set, key->second)) {
        return {};
      }
      std::uint64_t after = 0;
      try {
        tier::codec::Decoder d(body);
        after = d.u64();
        d.expect_end();
      } catch (const tier::codec::CodecError&) {
        return {};
      }
      const Ed25519PublicKey peer = key->second;
      const auto changes = role_->store->changes_after(
          after, now, [&](const Digest256& recipient) {
            return contains(kp::responsible(set, recipient, kAcceptSpread), peer);
          });
      return kp::encode_changes(changes);
    }
    default:
      return {};
  }
}

std::vector<Digest256> KeeperService::recipient_coins(const kp::Record& r) const {
  std::vector<Digest256> coins;
  const auto c = kp::decode_bare_commit(r.data);
  if (!c || !certified(c->cert)) {
    return coins;
  }
  const Digest256 tx = c->cert.tx_hash;
  for (std::size_t i = 0; i < c->body.outputs.size(); ++i) {
    if (c->body.outputs[i].owner.id == r.recipient) {
      coins.push_back(tier::codec::compute_coin_id(tx, static_cast<std::uint16_t>(i)));
    }
  }
  return coins;
}

std::string KeeperService::accept(const kp::Record& r, bool from_keeper) {
  const std::uint64_t now = unix_now();
  const auto self = self_key();
  if (!self || !contains(kp::responsible(keepers(), r.recipient, kAcceptSpread), *self)) {
    return "not a keeper of this recipient";
  }
  std::vector<Digest256> coins;
  bool charged = true;
  std::optional<Ed25519PublicKey> signer;
  if (const char* why = kp::expiry_error(r, now); *why != '\0') {
    return why;
  }
  switch (r.type) {
    case kp::RecordType::genesis:
      return "genesis records are made by keepers";
    case kp::RecordType::message:
    case kp::RecordType::proposal:
      if (r.type == kp::RecordType::proposal) {
        // A certified transfer kept for a multisig (a payout marker, which
        // every keeper also makes itself) costs a real transfer, not spam: it
        // is not charged, so a full quota cannot keep it out. Any other
        // transfer (one this keeper cannot certify, or one that is no part of
        // this multisig's payout) is charged to the recipient.
        if (const auto c = kp::decode_bare_commit(r.data)) {
          // Free only as what keep_commit makes itself: a certified part of
          // this multisig's payout (it spends one of its markers). Any other
          // certified transfer under any recipient would be free storage.
          const bool marks = std::any_of(
              c->body.inputs.begin(), c->body.inputs.end(), [&](const auto& in) {
                return in.source == tier::codec::InputSource::marker &&
                       in.module_id == r.recipient;
              });
          charged = !(marks && certified(c->cert));
          break;
        }
        // Anything else must be a coordination parcel signed by a current
        // member, and is charged to that member.
        std::string why;
        signer = proposal_signer(r, why);
        if (!signer) {
          return why;
        }
      }
      break;
    case kp::RecordType::utxo: {
      // Kept until its coins are spent, never on a clock (expiry_error).
      coins = recipient_coins(r);
      if (coins.empty()) {
        return "not a certified transfer paying the recipient";
      }
      const auto* cs = role_->coins;
      if (cs != nullptr &&
          std::all_of(coins.begin(), coins.end(), [&](const Digest256& c) {
            return cs->lock_state(c).kind == tier::ledger::CoinLock::spent;
          })) {
        return from_keeper ? "" : "its coins are spent already";
      }
      break;
    }
  }
  const tier::crypto::ByteSpan quota_key =
      signer ? tier::crypto::ByteSpan(signer->data(), signer->size()) : tier::crypto::ByteSpan();
  switch (role_->store->put(r, coins, now, charged, quota_key)) {
    case kp::Store::PutResult::stored:
    case kp::Store::PutResult::duplicate:
      return "";
    case kp::Store::PutResult::deleted:
      return "deleted or expired";
    case kp::Store::PutResult::full:
      return kStoreFull;
    case kp::Store::PutResult::error:
      break;
  }
  return "keeper store error";
}

std::optional<Ed25519PublicKey> KeeperService::proposal_signer(const kp::Record& r,
                                                               std::string& why) const {
  namespace ms = tier::modules::multisig;
  const auto* state = role_ && role_->registry ? role_->registry() : nullptr;
  const auto cfg = state != nullptr ? ms::read_config(*state, r.recipient) : std::nullopt;
  if (!cfg) {
    why = "not a known multisig";
    return std::nullopt;
  }
  const auto& members = cfg->signers.members;
  const auto member = [&](const Ed25519PublicKey& k) -> std::optional<Ed25519PublicKey> {
    if (contains(members, k)) {
      return k;
    }
    why = "not signed by a current member";
    return std::nullopt;
  };
  const Digest256& net = committee_.network_id;
  const tier::crypto::ByteSpan data(r.data.data(), r.data.size());
  why = "not a signed proposal, chunk, vote or withdrawal";
  if (r.data.empty()) {
    return std::nullopt;
  }
  switch (r.data[0]) {
    case ms::kTagProposal:
      if (const auto p = ms::decode_proposal(net, data)) {
        if (p->mda != r.recipient) {
          why = "a proposal for another multisig";
          return std::nullopt;
        }
        return member(p->creator);
      }
      break;
    case ms::kTagChunk:
      if (const auto c = ms::decode_chunk(net, data)) {
        return member(c->creator);
      }
      break;
    case ms::kTagVote:
      if (const auto v = ms::decode_vote(data)) {
        if (ms::vote_valid(net, *v, cfg->signers)) {
          return members[v->member];
        }
        why = "not signed by a current member";
        return std::nullopt;
      }
      break;
    case ms::kTagWithdraw:
      if (const auto w = ms::decode_withdraw(net, data)) {
        return member(w->creator);
      }
      break;
    default:
      break;
  }
  return std::nullopt;
}

bool KeeperService::certified(const tier::codec::Certificate& cert) const {
  return cert.committee_number == committee_.number &&
         cert.committee_hash == tier::codec::committee_version_hash(committee_) &&
         tier::ledger::verify_certificate(cert, committee_);
}

void KeeperService::apply_synced_delete(const kp::Change& ch, std::span<const Byte> proof,
                                        std::uint64_t now) {
  // The recipient's signed ack naming the record: a tombstone, held or not.
  if (const auto a = kp::ack_proof(node_.network(), proof, ch.id, ch.recipient)) {
    if (owns_recipient(*a)) {
      role_->store->apply_delete(ch.id, ch.recipient, now, proof);
    }
    return;
  }
  // A certified transfer: what it spends is spent here too, so a held record
  // whose coins are all spent goes. Store::spent leaves tombstones only for
  // records and coins held here, so it names nothing this keeper lacks.
  const auto c = kp::decode_bare_commit(proof);
  if (!c || !certified(c->cert)) {
    return;
  }
  std::vector<Digest256> spent;
  spent.reserve(c->body.inputs.size());
  for (const auto& in : c->body.inputs) {
    spent.push_back(in.coin_id);
  }
  role_->store->spent(spent, now, proof);
}

bool KeeperService::may_access(const kp::Access& a) const {
  const std::uint64_t now = unix_now();
  const std::uint64_t skew = a.ts > now ? a.ts - now : now - a.ts;
  return skew <= kp::kAccessWindow && acts_for_recipient(a);
}

bool KeeperService::owns_recipient(const kp::Access& a) const {
  return tier::crypto::sha256(tier::crypto::ByteSpan(a.key.data(), a.key.size())) == a.recipient;
}

bool KeeperService::acts_for_recipient(const kp::Access& a) const {
  if (owns_recipient(a)) {
    return true;
  }
  // A multisig's records: any current member.
  if (!role_ || !role_->registry) {
    return false;
  }
  const auto* state = role_->registry();
  if (state == nullptr) {
    return false;
  }
  const auto cfg = tier::modules::multisig::read_config(*state, a.recipient);
  return cfg && contains(cfg->signers.members, a.key);
}

void KeeperService::on_committed(const tier::codec::TransferBody& body,
                                 const tier::codec::Certificate& cert) {
  if (!role_) {
    return;
  }
  const std::uint64_t now = unix_now();
  std::vector<Digest256> spent;
  spent.reserve(body.inputs.size());
  for (const auto& in : body.inputs) {
    spent.push_back(in.coin_id);
  }
  const auto proof = kp::encode_bare_commit(body, cert);
  role_->store->spent(spent, now, proof);

  // Multisigs paid (their coins: a utxo record, gone once spent) and
  // multisigs whose markers this spends (a part of a payout: a proposal record
  // kept for kMaxTtl whatever happens to the coins, so a later executor sees
  // every executed part - also one without change - and the anchor).
  std::set<Digest256> paid;
  for (const auto& o : body.outputs) {
    if (o.owner.kind == tier::codec::kOwnerKindModule) {
      paid.insert(o.owner.id);
    }
  }
  std::set<Digest256> parts;
  for (const auto& in : body.inputs) {
    if (in.source == tier::codec::InputSource::marker) {
      parts.insert(in.module_id);
    }
  }
  if (paid.empty() && parts.empty()) {
    return;
  }
  const auto set = keepers();
  const auto self = self_key();
  if (!self) {
    return;
  }
  const auto bare = kp::encode_bare_commit(body, cert);
  if (bare.size() > kp::kMaxRecordData) {
    return;
  }
  const Digest256 tx = cert.tx_hash;
  for (const auto& mda : paid) {
    if (!contains(kp::responsible(set, mda), *self)) {
      continue;
    }
    kp::Record r;
    r.type = kp::RecordType::utxo;
    r.recipient = mda;
    r.data = bare;
    std::vector<Digest256> coins;
    for (std::size_t i = 0; i < body.outputs.size(); ++i) {
      if (body.outputs[i].owner.id == mda) {
        coins.push_back(tier::codec::compute_coin_id(tx, static_cast<std::uint16_t>(i)));
      }
    }
    (void)role_->store->put(r, coins, now);
  }
  for (const auto& mda : parts) {
    if (!contains(kp::responsible(set, mda), *self)) {
      continue;
    }
    kp::Record r;
    r.type = kp::RecordType::proposal;
    r.recipient = mda;
    r.expires = now + kp::kMaxTtl;
    r.data = bare;
    (void)role_->store->put(r, {}, now, false);  // a payout marker: not charged
  }
}

void KeeperService::keep_genesis(const std::vector<Ed25519PublicKey>& set) {
  const auto self = self_key();
  if (!self) {
    return;
  }
  const std::uint64_t now = unix_now();
  for (const auto& [index, mda] : role_->genesis_coins) {
    if (!contains(kp::responsible(set, mda), *self)) {
      continue;
    }
    const Digest256 coin = tier::codec::compute_coin_id(committee_.network_id, index);
    if (role_->coins != nullptr &&
        role_->coins->lock_state(coin).kind == tier::ledger::CoinLock::spent) {
      continue;
    }
    kp::Record r;
    r.type = kp::RecordType::genesis;
    r.recipient = mda;
    r.data = kp::encode_genesis_data(index);
    if (!role_->store->has(kp::record_id(r))) {
      (void)role_->store->put(r, {coin}, now);
    }
  }
}

void KeeperService::tick_sync(Clock::time_point now, const std::vector<Ed25519PublicKey>& set) {
  for (auto it = sync_pending_.begin(); it != sync_pending_.end();) {
    if (now - it->second > kSyncStale) {
      (void)retrying_.erase(it->first);
      it = sync_pending_.erase(it);
    } else {
      ++it;
    }
  }
  if (last_sync_ != Clock::time_point{} && now - last_sync_ < kSyncInterval) {
    return;
  }
  last_sync_ = now;
  std::vector<core::PeerId> others;
  for (const auto& k : set) {
    const auto id = peer_of(k);
    if (id != node_.peer_id()) {
      others.push_back(id);
    }
  }
  if (others.empty()) {
    return;
  }
  const core::PeerId peer = others[sync_turn_++ % others.size()];
  if (sync_pending_.count(peer) != 0) {
    return;
  }
  const auto connected = node_.connected_peers();
  if (std::find(connected.begin(), connected.end(), peer) == connected.end()) {
    dial(peer, now);
    return;
  }
  // Records refused as full that are due again come first, one page; the
  // regular sync from the cursor on this peer's next turn.
  const auto& key = key_of_[peer];
  const bool regular_due = retried_last_.erase(peer) != 0;
  const auto again =
      regular_due ? std::nullopt : sync_retries_.due(key, unix_now());
  tier::codec::Encoder e;
  e.u64(again ? *again : role_->store->cursor(key));
  if (node_.send_control(peer, kp::frame(kp::Kind::kSync, 0, e.bytes()))) {
    sync_pending_[peer] = now;
    if (again) {
      retrying_[peer] = *again;
      retried_last_.insert(peer);
    }
  }
}

}  // namespace tier::node
