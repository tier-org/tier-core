#include "session.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <stdexcept>
#include <utility>
#include <variant>

#include "tier/crypto/hash.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/crypto/random.hpp"
#include "tier/core/address.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/msg/user.hpp"

namespace tier::client {
namespace {

tier::core::PeerId id_of(const Ed25519PublicKey& pub) {
  const auto d = tier::crypto::sha256(tier::crypto::ByteSpan(pub.data(), pub.size()));
  tier::core::PeerId id{};
  std::copy(d.begin(), d.end(), id.begin());
  return id;
}

gateway::Pubkey as_gateway_key(const Ed25519PublicKey& pub) {
  gateway::Pubkey k{};
  std::copy(pub.begin(), pub.end(), k.begin());
  return k;
}

// How long the delegation to our home node stays valid. Renewed on every
// connect, so it only has to outlive the time a client stays away.
constexpr std::uint64_t kDelegationTtlSeconds = 365ULL * 24 * 3600;
// How long tierd may take to answer NodeInfo after AuthOk (it sends it at once;
// an older tierd never does, and then we skip delegating).
constexpr int kNodeInfoWaitMs = 1000;
// A Lookup for a client of another node goes through the network directory to
// that node and back; tierd gives up after ~8s, so wait a little longer.
constexpr int kLookupWaitMs = 10000;

int remaining_ms(std::chrono::steady_clock::time_point deadline) {
  const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                        deadline - std::chrono::steady_clock::now())
                        .count();
  return left > 0 ? static_cast<int>(left) : 0;
}

}  // namespace

std::vector<std::uint8_t> wrap_envelope(const Ed25519PublicKey& sender,
                                        tier::crypto::ByteSpan sealed) {
  std::vector<std::uint8_t> out;
  out.reserve(1 + sender.size() + sealed.size());
  out.push_back(kEnvelopeVersion);
  out.insert(out.end(), sender.begin(), sender.end());
  out.insert(out.end(), sealed.begin(), sealed.end());
  return out;
}

std::optional<Envelope> unwrap_envelope(tier::crypto::ByteSpan blob) {
  Envelope e;
  if (blob.size() <= 1 + e.sender.size() || blob[0] != kEnvelopeVersion) {
    return std::nullopt;
  }
  std::copy(blob.begin() + 1, blob.begin() + 1 + static_cast<long>(e.sender.size()),
            e.sender.begin());
  e.sealed.assign(blob.begin() + 1 + static_cast<long>(e.sender.size()),
                  blob.end());
  return e;
}

Session::Session(const std::string& socket_path,
                 const tier::crypto::NodeIdentity& self, std::string network,
                 int timeout_ms)
    : self_(self), network_(std::move(network)), timeout_ms_(timeout_ms) {
  std::string err;
  if (!client_.connect(socket_path, err) ||
      !client_.authenticate(self_, timeout_ms_, err)) {
    throw std::runtime_error(err);
  }
  // Delegate to this node: our key signs an expiring authorization of the
  // node's device id, which lets the node enroll us in the network user
  // directory so senders on any node find our home node. The node still never
  // holds our key.
  if (auto info = await<gateway::NodeInfo>(kNodeInfoWaitMs)) {
    tier::core::PeerId node_id{};
    std::copy(info->node_id.begin(), info->node_id.end(), node_id.begin());
    gateway::Delegate del;
    del.credential = tier::msg::make_device_credential(
        self_, network_, node_id,
        static_cast<std::uint64_t>(std::time(nullptr)) + kDelegationTtlSeconds);
    if (!client_.send(del)) {
      throw std::runtime_error("gateway connection closed");
    }
  }
  gateway::Register reg;
  reg.record = tier::msg::make_enc_keys_announce(self_, network_);
  if (!client_.send(reg) || !sync()) {
    throw std::runtime_error("tierd did not accept our registration");
  }
}

template <class T>
std::optional<T> Session::await(int timeout_ms) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  for (;;) {
    auto m = client_.recv(remaining_ms(deadline));
    if (!m) {
      if (client_.closed() || remaining_ms(deadline) == 0) {
        return std::nullopt;
      }
      continue;  // a frame that did not decode; keep waiting
    }
    if (auto* t = std::get_if<T>(&*m)) {
      return std::move(*t);
    }
    if (auto* d = std::get_if<gateway::Deliver>(&*m)) {
      backlog_.push_back(std::move(*d));
    } else if (auto* e = std::get_if<gateway::Error>(&*m)) {
      last_error_ = std::move(*e);
    }
  }
}

bool Session::sync() {
  // Lookup of our own key: tierd handles a connection's frames in order, so
  // its answer means everything sent before it was processed (and any Error it
  // produced has arrived first).
  const auto me = as_gateway_key(self_.public_key());
  if (!client_.send(gateway::Lookup{me})) {
    return false;
  }
  while (auto r = await<gateway::LookupResult>(timeout_ms_)) {
    if (r->pubkey == me) {
      return true;
    }
  }
  return false;
}

std::optional<tier::msg::PeerEncKeys> Session::lookup(
    const Ed25519PublicKey& peer) {
  const auto want = as_gateway_key(peer);
  if (!client_.send(gateway::Lookup{want})) {
    return std::nullopt;
  }
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(std::max(timeout_ms_, kLookupWaitMs));
  while (auto r = await<gateway::LookupResult>(remaining_ms(deadline))) {
    if (r->pubkey != want) {
      continue;  // a late answer to an earlier lookup
    }
    if (!r->found) {
      return std::nullopt;
    }
    return tier::msg::open_enc_keys_announce(
        network_, peer,
        tier::crypto::ByteSpan(r->record.data(), r->record.size()));
  }
  return std::nullopt;
}

Session::SendStatus Session::send(const Ed25519PublicKey& peer,
                                  tier::msg::Suite suite,
                                  const tier::app::AppFrame& frame) {
  const auto keys = lookup(peer);
  if (!keys) {
    return client_.closed() ? SendStatus::failed
                            : SendStatus::unknown_recipient;
  }
  const auto plaintext = tier::app::encode_app_frame(frame);
  if (plaintext.size() > tier::msg::kMaxSealedPlaintext) {
    return SendStatus::failed;
  }
  std::vector<std::uint8_t> sealed;
  try {
    sealed = tier::msg::seal(
        self_, network_, suite, tier::msg::Recipient{id_of(peer), *keys},
        tier::crypto::ByteSpan(plaintext.data(), plaintext.size()));
  } catch (const std::exception&) {
    return SendStatus::failed;
  }
  gateway::SendSealed ss;
  ss.recipient = as_gateway_key(peer);
  ss.sealed = wrap_envelope(self_.public_key(),
                            tier::crypto::ByteSpan(sealed.data(), sealed.size()));
  last_error_.reset();
  if (!client_.send(ss) || !sync()) {
    return SendStatus::failed;
  }
  if (!last_error_) {
    return SendStatus::sent;
  }
  // No route now (the recipient is offline): leave it with its keepers.
  if (ss.sealed.size() > tier::keeper::kMaxRecordData) {
    return SendStatus::no_route;
  }
  tier::keeper::Record r;
  r.type = tier::keeper::RecordType::message;
  const auto to = tier::crypto::sha256(tier::crypto::ByteSpan(peer.data(), peer.size()));
  r.recipient = to;
  r.expires = static_cast<std::uint64_t>(std::time(nullptr)) + tier::keeper::kMaxTtl;
  r.payer = owner_id();
  r.data = std::move(ss.sealed);
  const auto kept = keeper_put(tier::keeper::encode_record(r));
  return kept && kept->ok ? SendStatus::kept : SendStatus::no_route;
}

tier::crypto::Digest256 Session::owner_id() const {
  const auto& k = self_.public_key();
  return tier::crypto::sha256(tier::crypto::ByteSpan(k.data(), k.size()));
}

std::vector<Session::Incoming> Session::open_kept(
    const std::vector<std::vector<std::uint8_t>>& records,
    std::vector<tier::crypto::Digest256>* unopened) const {
  std::vector<Incoming> out;
  const auto self = owner_id();
  for (const auto& bytes : records) {
    auto r = tier::keeper::decode_record(tier::crypto::ByteSpan(bytes.data(), bytes.size()));
    if (!r || r->type != tier::keeper::RecordType::message || r->recipient != self) {
      continue;
    }
    const auto id = tier::keeper::record_id(*r);
    gateway::Deliver d;
    d.sealed = std::move(r->data);
    auto in = open_delivery(d);
    if (!in) {
      if (unopened != nullptr) {
        unopened->push_back(id);
      }
      continue;
    }
    in->kept_id = id;
    out.push_back(std::move(*in));
  }
  return out;
}

std::optional<std::vector<Session::Incoming>> Session::fetch_kept(
    std::string& err, std::vector<tier::crypto::Digest256>* unopened) {
  const auto records = keeper_fetch(owner_id(), err);
  if (!records) {
    return std::nullopt;
  }
  return open_kept(*records, unopened);
}

bool Session::ack_kept(const std::vector<tier::crypto::Digest256>& ids) {
  if (ids.empty()) {
    return true;
  }
  const auto r = keeper_ack(owner_id(), ids);
  return r && r->ok;
}

bool Session::subscribe() { return client_.send(gateway::Subscribe{}); }

std::optional<Session::SubmitOutcome> Session::submit_transfer(
    const std::vector<std::uint8_t>& transfer_submit, int timeout_ms) {
  gateway::SubmitTransfer st;
  st.transfer = transfer_submit;
  if (!client_.send(st)) {
    return std::nullopt;
  }
  auto r = await<gateway::SubmitResult>(timeout_ms);
  if (!r) {
    return std::nullopt;
  }
  return SubmitOutcome{r->ok, std::move(r->detail)};
}

std::optional<Session::SubmitOutcome> Session::submit_shard(
    const std::vector<std::uint8_t>& frame, int timeout_ms) {
  gateway::SubmitShardEnvelope env;
  env.frame = frame;
  if (!client_.send(env)) {
    return std::nullopt;
  }
  auto r = await<gateway::SubmitResult>(timeout_ms);
  if (!r) {
    return std::nullopt;
  }
  return SubmitOutcome{r->ok, std::move(r->detail)};
}

std::optional<Session::ModuleStateOutcome> Session::query_module(
    const tier::crypto::Digest256& mda, const std::vector<std::uint8_t>& query,
    int timeout_ms) {
  gateway::Pubkey key{};
  std::copy(mda.begin(), mda.end(), key.begin());
  if (!client_.send(gateway::ModuleQuery{key, query})) {
    return std::nullopt;
  }
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (auto r = await<gateway::ModuleState>(remaining_ms(deadline))) {
    if (r->mda == key && r->query == query) {
      return ModuleStateOutcome{r->ok, r->seq, std::move(r->state)};
    }
    // a late answer to an earlier query
  }
  return std::nullopt;
}

std::optional<gateway::KeeperReply> Session::keeper_call(std::uint8_t op,
                                                         std::uint8_t replica,
                                                         std::vector<std::uint8_t> body,
                                                         int timeout_ms) {
  gateway::KeeperRequest req;
  req.tag = ++keeper_tag_;
  req.op = op;
  req.replica = replica;
  req.body = std::move(body);
  if (!client_.send(req)) {
    return std::nullopt;
  }
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (auto r = await<gateway::KeeperReply>(remaining_ms(deadline))) {
    if (r->tag == req.tag) {
      return r;
    }
  }
  return std::nullopt;
}

std::optional<Session::KeeperOutcome> Session::keeper_put(
    const std::vector<std::uint8_t>& record, int timeout_ms) {
  const auto r = keeper_call(gateway::kKeeperPut, 0, record, timeout_ms);
  if (!r) {
    return std::nullopt;
  }
  return KeeperOutcome{r->ok, std::string(r->data.begin(), r->data.end())};
}

std::optional<std::vector<std::vector<std::uint8_t>>> Session::keeper_fetch(
    const tier::crypto::Digest256& recipient, std::string& err, int timeout_ms) {
  std::map<tier::crypto::Digest256, std::vector<std::uint8_t>> seen;
  std::size_t replicas = 1;
  std::size_t answered = 0;
  for (std::size_t i = 0; i < replicas && i < 255; ++i) {
    std::uint64_t from = 0;
    for (;;) {
      tier::keeper::Access a;
      a.op = tier::keeper::kAccessGet;
      a.recipient = recipient;
      a.from = from;
      a.ts = static_cast<std::uint64_t>(std::time(nullptr));
      a = tier::keeper::sign_access(network_, a, self_);
      const auto r = keeper_call(gateway::kKeeperGet, static_cast<std::uint8_t>(i),
                                 tier::keeper::encode_access(a), timeout_ms);
      if (!r) {
        err = "tierd did not answer";
        return std::nullopt;
      }
      replicas = std::max<std::size_t>(r->replicas, 1);
      if (!r->ok) {
        err = std::string(r->data.begin(), r->data.end());
        break;  // this keeper is out; the others may have the records
      }
      const auto page = tier::keeper::decode_page(r->data);
      if (!page) {
        err = "malformed keeper page";
        break;
      }
      for (const auto& rec : page->records) {
        if (rec.recipient == recipient) {
          seen.emplace(tier::keeper::record_id(rec), tier::keeper::encode_record(rec));
        }
      }
      if (!page->more || page->next <= from) {
        ++answered;
        break;
      }
      from = page->next;
    }
  }
  if (answered == 0) {
    if (err.empty()) {
      err = "no keeper answered";
    }
    return std::nullopt;
  }
  std::vector<std::vector<std::uint8_t>> out;
  out.reserve(seen.size());
  for (auto& [id, rec] : seen) {
    out.push_back(std::move(rec));
  }
  return out;
}

std::optional<Session::KeeperOutcome> Session::keeper_ack(
    const tier::crypto::Digest256& recipient, const std::vector<tier::crypto::Digest256>& ids,
    int timeout_ms) {
  tier::keeper::Access a;
  a.op = tier::keeper::kAccessAck;
  a.recipient = recipient;
  a.ids = ids;
  a.ts = static_cast<std::uint64_t>(std::time(nullptr));
  a = tier::keeper::sign_access(network_, a, self_);
  const auto r =
      keeper_call(gateway::kKeeperAck, 0, tier::keeper::encode_access(a), timeout_ms);
  if (!r) {
    return std::nullopt;
  }
  return KeeperOutcome{r->ok, std::string(r->data.begin(), r->data.end())};
}

bool Session::ack(const gateway::MsgId& mail_id) {
  return client_.send(gateway::Ack{mail_id});
}

std::optional<Session::Incoming> Session::next(int timeout_ms) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  for (;;) {
    gateway::Deliver d;
    if (!backlog_.empty()) {
      d = std::move(backlog_.front());
      backlog_.pop_front();
    } else {
      auto m = client_.recv(remaining_ms(deadline));
      if (!m) {
        if (client_.closed() || remaining_ms(deadline) == 0) {
          return std::nullopt;
        }
        continue;
      }
      if (auto* e = std::get_if<gateway::Error>(&*m)) {
        last_error_ = std::move(*e);
        continue;
      }
      auto* dp = std::get_if<gateway::Deliver>(&*m);
      if (dp == nullptr) {
        continue;
      }
      d = std::move(*dp);
    }

    if (auto in = open_delivery(d)) {
      return in;
    }
    // Nobody can ever read it: drop it from the queue instead of having it
    // redelivered forever.
    (void)ack(d.id);
    ++dropped_;
  }
}

std::optional<Session::Incoming> Session::open_delivery(
    const gateway::Deliver& d) const {
  const auto env =
      unwrap_envelope(tier::crypto::ByteSpan(d.sealed.data(), d.sealed.size()));
  if (!env) {
    return std::nullopt;
  }
  auto opened = tier::msg::open(
      self_, network_, env->sender,
      tier::crypto::ByteSpan(env->sealed.data(), env->sealed.size()));
  if (!opened) {
    return std::nullopt;
  }
  auto frame = tier::app::decode_app_frame(opened->plaintext);
  if (!frame) {
    return std::nullopt;
  }
  Incoming in;
  in.mail_id = d.id;
  in.sender = env->sender;
  in.suite = opened->suite;
  in.frame = std::move(*frame);
  return in;
}

bool Session::send_receipt(const Incoming& in) {
  if (!in.frame.wants_receipt()) {
    return true;
  }
  tier::app::AppFrame r;
  r.type = tier::app::AppType::delivery_receipt;
  r.flags = 0;
  r.msg_id = new_msg_id();
  r.payload.assign(in.frame.msg_id.begin(), in.frame.msg_id.end());
  const auto st = send(in.sender, in.suite, r);
  return st == SendStatus::sent || st == SendStatus::kept;
}

std::string to_hex(tier::crypto::ByteSpan bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const auto b : bytes) {
    out.push_back(kDigits[(b >> 4) & 0x0F]);
    out.push_back(kDigits[b & 0x0F]);
  }
  return out;
}

std::string address_of(const Ed25519PublicKey& pub) {
  tier::core::PeerId id{};
  std::copy(pub.begin(), pub.end(), id.begin());
  return tier::core::address_from_id(id);
}

std::optional<Ed25519PublicKey> parse_pubkey(const std::string& s) {
  if (auto pk = parse_pubkey_hex(s)) {
    return pk;
  }
  const auto id = tier::core::id_from_address(s);
  if (!id) {
    return std::nullopt;
  }
  Ed25519PublicKey out{};
  std::copy(id->begin(), id->end(), out.begin());
  return out;
}

std::optional<Session::ModuleStateOutcome> query_module_anonymous(
    const std::string& socket_path, const tier::crypto::Digest256& mda,
    const std::vector<std::uint8_t>& query, std::string& err, int timeout_ms) {
  GatewayClient client;
  const auto throwaway = tier::crypto::NodeIdentity::generate();
  if (!client.connect(socket_path, err) ||
      !client.authenticate(throwaway, timeout_ms, err)) {
    return std::nullopt;
  }
  gateway::Pubkey key{};
  std::copy(mda.begin(), mda.end(), key.begin());
  if (!client.send(gateway::ModuleQuery{key, query})) {
    err = "gateway connection closed";
    return std::nullopt;
  }
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  for (;;) {
    auto m = client.recv(remaining_ms(deadline));
    if (!m) {
      err = "tierd did not answer";
      return std::nullopt;
    }
    if (auto* r = std::get_if<gateway::ModuleState>(&*m)) {
      if (r->mda == key && r->query == query) {
        return Session::ModuleStateOutcome{r->ok, r->seq, std::move(r->state)};
      }
    }
    if (auto* e = std::get_if<gateway::Error>(&*m)) {
      err = "tierd: " + e->message;
      return std::nullopt;
    }
  }
}

std::string module_address_of(const tier::crypto::Digest256& mda) {
  tier::core::PeerId id{};
  std::copy(mda.begin(), mda.end(), id.begin());
  return tier::core::module_address_from_id(id);
}

std::optional<tier::crypto::Digest256> parse_module_address(const std::string& s) {
  const auto id = tier::core::module_id_from_address(s);
  if (!id) {
    return std::nullopt;
  }
  tier::crypto::Digest256 out{};
  std::copy(id->begin(), id->end(), out.begin());
  return out;
}

std::optional<Recipient> parse_recipient(const std::string& s) {
  Recipient r;
  if (const auto mda = parse_module_address(s)) {
    r.module = true;
    r.mda = *mda;
    return r;
  }
  if (const auto pk = parse_pubkey(s)) {
    r.key = *pk;
    return r;
  }
  return std::nullopt;
}

std::optional<Ed25519PublicKey> parse_pubkey_hex(const std::string& hex) {
  Ed25519PublicKey out{};
  if (hex.size() != out.size() * 2) {
    return std::nullopt;
  }
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nib(hex[2 * i]);
    const int lo = nib(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return out;
}

std::array<std::uint8_t, tier::app::kMsgIdLen> new_msg_id() {
  std::array<std::uint8_t, tier::app::kMsgIdLen> id{};
  tier::crypto::random_bytes(id);
  return id;
}

}  // namespace tier::client
