#include "gateway_server.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <stdexcept>
#include <string>
#include <variant>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/random.hpp"

namespace tier::node {
namespace {

// Gateway error codes (client-facing, for diagnostics).
constexpr std::uint16_t kErrBadFrame = 1;
constexpr std::uint16_t kErrUnauthenticated = 2;
constexpr std::uint16_t kErrAuthFailed = 3;
constexpr std::uint16_t kErrProtocol = 4;
constexpr std::uint16_t kErrForward = 5;
constexpr std::uint16_t kErrDelegate = 6;
constexpr std::uint16_t kErrMailboxFull = 7;
constexpr std::uint16_t kErrNodeFull = 8;

// How often poll() drops expired mail.
constexpr auto kHousekeepEvery = std::chrono::hours(1);

// Queued mail is pushed to a subscribed client while less than this is waiting
// on its connection, a few messages per mailbox read; the rest follows as the
// client reads. Stays under GatewayListener::kMaxQueued with a full read on top.
constexpr std::size_t kBacklogBatch = std::size_t{8} << 20;
constexpr int kBacklogFetch = 4;

tier::crypto::Ed25519PublicKey as_pub(const gateway::Pubkey& p) {
  tier::crypto::Ed25519PublicKey k{};
  std::copy(p.begin(), p.end(), k.begin());
  return k;
}

std::span<const std::uint8_t> span_of(const gateway::Pubkey& p) {
  return std::span<const std::uint8_t>(p.data(), p.size());
}

}  // namespace

MailboxStore GatewayServer::open_mailbox_or_throw(
    const std::string& mailbox_path) {
  auto mb = MailboxStore::open(mailbox_path);
  if (!mb) {
    throw std::runtime_error("gateway: cannot open mailbox " + mailbox_path);
  }
  return std::move(*mb);
}

GatewayServer::GatewayServer(const std::string& socket_path,
                             const std::string& mailbox_path, SubmitFn submit,
                             RegisterFn on_register, ForwardFn forward,
                             LookupFn lookup)
    : GatewayServer(socket_path, open_mailbox_or_throw(mailbox_path),
                    std::move(submit), std::move(on_register),
                    std::move(forward), std::move(lookup)) {}

GatewayServer::GatewayServer(const std::string& socket_path,
                             MailboxStore&& mailbox, SubmitFn submit,
                             RegisterFn on_register, ForwardFn forward,
                             LookupFn lookup)
    : listener_(socket_path),
      mailbox_(std::move(mailbox)),
      submit_(std::move(submit)),
      on_register_(std::move(on_register)),
      forward_(std::move(forward)),
      lookup_(std::move(lookup)) {
  // Clients that registered before a restart are still ours: their records and
  // queues live in the mailbox.
  for (const auto& pk : mailbox_.record_pubkeys()) {
    local_registered_.insert(pk);
  }
  for (const auto& d : mailbox_.delegations()) {
    delegated_.insert(d.pubkey);
  }
  // A queue for a client that never registered lives only while it is
  // attached (release_session): nobody is attached yet.
  (void)mailbox_.drop_unregistered();
}

void GatewayServer::release_session(ConnId id, const gateway::Pubkey& pubkey) {
  const auto oit = online_.find(pubkey);
  if (oit == online_.end()) {
    return;
  }
  oit->second.erase(id);
  if (!oit->second.empty()) {
    return;
  }
  online_.erase(oit);
  // A client that keeps neither a record (Register) nor a delegation here is
  // local only while attached, so its queue goes with its last connection:
  // otherwise fresh keys, each attached once, would each keep a full queue
  // (any key can attach). A client of this node keeps its queue to collect
  // later.
  if (local_registered_.count(pubkey) == 0 && delegated_.count(pubkey) == 0) {
    (void)mailbox_.drop(span_of(pubkey));
  }
}

void GatewayServer::reply(ConnId id, const gateway::Message& m) {
  const auto bytes = gateway::encode(m);
  listener_.send(id, bytes);
}

void GatewayServer::pump(ConnId id, Session& s) {
  while (s.subscribed && s.more && listener_.queued(id) < kBacklogBatch) {
    const auto items = mailbox_.pending(span_of(s.pubkey), kBacklogFetch, s.cursor);
    for (const auto& item : items) {
      if (listener_.queued(id) >= kBacklogBatch) {
        return;  // the rest after the client reads (s.more stays set)
      }
      gateway::Deliver d;
      d.id = item.id;
      d.sealed = item.sealed;
      reply(id, d);
      s.cursor = item.seq;
    }
    if (items.size() < static_cast<std::size_t>(kBacklogFetch)) {
      s.more = false;  // caught up; a new message sets it again
    }
  }
}

bool GatewayServer::queue_and_maybe_deliver(const gateway::Pubkey& recipient,
                                            std::span<const Byte> sealed) {
  if (!mailbox_.enqueue(span_of(recipient), sealed)) {
    ++refused_mail_;
    return false;
  }
  const auto oit = online_.find(recipient);
  if (oit != online_.end()) {
    for (const ConnId conn : oit->second) {
      const auto sit = sessions_.find(conn);
      if (sit != sessions_.end() && sit->second.subscribed) {
        sit->second.more = true;
        pump(conn, sit->second);
      }
    }
  }
  return true;
}

void GatewayServer::accept_incoming(const gateway::Pubkey& recipient,
                                    std::span<const Byte> sealed) {
  // A full mailbox drops it: the sender's copy with the keepers (or its own
  // resend) is what reaches the client then.
  (void)queue_and_maybe_deliver(recipient, sealed);
}

void GatewayServer::on_close(ConnId id) {
  const auto it = sessions_.find(id);
  if (it != sessions_.end()) {
    if (it->second.authed) {
      release_session(id, it->second.pubkey);
    }
    sessions_.erase(it);
  }
}

void GatewayServer::handle(ConnId id, std::span<const Byte> frame) {
  const auto decoded = gateway::decode(frame);
  if (!decoded) {
    reply(id, gateway::Error{kErrBadFrame, "malformed frame"});
    listener_.close(id);
    return;
  }
  Session& s = sessions_[id];  // created on first frame

  std::visit(
      [&](const auto& msg) {
        using T = std::decay_t<decltype(msg)>;
        if constexpr (std::is_same_v<T, gateway::Hello>) {
          if (s.authed) {  // re-handshake: drop the old identity's entry
            release_session(id, s.pubkey);
          }
          s.pubkey = msg.pubkey;
          s.authed = false;
          listener_.untrust(id);  // authenticates again within kAuthTimeout, or goes
          s.subscribed = false;
          s.more = false;
          s.cursor = 0;
          tier::crypto::random_bytes(s.challenge);
          reply(id, gateway::Challenge{s.challenge});
        } else if constexpr (std::is_same_v<T, gateway::Auth>) {
          const auto digest = gateway::auth_digest(s.challenge);
          const bool ok = tier::crypto::ed25519_verify_strict(
              as_pub(s.pubkey), std::span<const Byte>(digest.data(), digest.size()),
              std::span<const Byte>(msg.sig.data(), msg.sig.size()));
          if (!ok) {
            reply(id, gateway::Error{kErrAuthFailed, "bad challenge signature"});
            listener_.close(id);
            return;
          }
          s.authed = true;
          listener_.trust(id);
          online_[s.pubkey].insert(id);
          reply(id, gateway::AuthOk{});
          if (node_id_) {
            reply(id, gateway::NodeInfo{*node_id_});
          }
        } else if constexpr (std::is_same_v<T, gateway::Register>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          // Counted for the local user that connected (its share of
          // max_clients), so one user's keys cannot fill the node.
          const std::uint32_t uid = listener_.uid(id).value_or(0);
          if (!mailbox_.has_record_room(span_of(s.pubkey), uid)) {
            reply(id, gateway::Error{kErrNodeFull,
                                     "this node keeps no more client records for "
                                     "this local user"});
            return;
          }
          local_registered_.insert(s.pubkey);
          // Keep the record so other clients can Lookup this one, also while
          // it is offline and after a restart. Opaque: the node does not parse
          // it; whoever looks it up verifies it against the pubkey.
          (void)mailbox_.put_record(span_of(s.pubkey), msg.record, uid);
          if (on_register_) {
            on_register_(s.pubkey, msg.record);
          }
        } else if constexpr (std::is_same_v<T, gateway::SendSealed>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          // The node never reads `sealed`. If the recipient is a client of this
          // node (attached or registered here), queue+deliver locally. Otherwise
          // forward across the network; with no forwarder wired, fall back to a
          // local queue so nothing is silently dropped in a single-node setup.
          const bool local = local_registered_.find(msg.recipient) !=
                                 local_registered_.end() ||
                             online_.find(msg.recipient) != online_.end();
          if (local || !forward_) {
            if (!queue_and_maybe_deliver(msg.recipient, msg.sealed)) {
              reply(id, gateway::Error{kErrMailboxFull,
                                       "the recipient's mailbox is full"});
            }
          } else if (!forward_(msg.recipient, s.pubkey, msg.sealed)) {
            reply(id, gateway::Error{kErrForward, "no route to recipient"});
          }
        } else if constexpr (std::is_same_v<T, gateway::Lookup>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          gateway::LookupResult r;
          r.pubkey = msg.pubkey;
          auto rec = mailbox_.get_record(span_of(msg.pubkey));
          if (!rec && lookup_) {
            // Not ours: ask the network. The answer comes later; the client
            // matches it by pubkey, so other traffic may interleave.
            const gateway::Pubkey want = msg.pubkey;
            const gateway::Pubkey asker = s.pubkey;
            lookup_(want, [this, id, want, asker](
                              std::optional<std::vector<Byte>> found) {
              const auto sit = sessions_.find(id);
              if (sit == sessions_.end() || sit->second.pubkey != asker) {
                return;  // the asker disconnected meanwhile
              }
              gateway::LookupResult res;
              res.pubkey = want;
              if (found) {
                res.found = true;
                res.record = std::move(*found);
              }
              reply(id, res);
            });
            return;
          }
          if (rec) {
            r.found = true;
            r.record = std::move(*rec);
          }
          reply(id, r);
        } else if constexpr (std::is_same_v<T, gateway::Delegate>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          const std::uint32_t uid = listener_.uid(id).value_or(0);
          if (!mailbox_.has_delegation_room(span_of(s.pubkey), uid)) {
            reply(id, gateway::Error{kErrNodeFull,
                                     "this node keeps no more delegations for "
                                     "this local user"});
            return;
          }
          // Only a verified credential is kept; a bad one is reported but does
          // not end the session (the client still works on this node).
          if (!delegate_ || !delegate_(s.pubkey, msg.credential)) {
            reply(id, gateway::Error{kErrDelegate, "delegation refused"});
            return;
          }
          if (mailbox_.put_delegation(span_of(s.pubkey), msg.credential, uid)) {
            delegated_.insert(s.pubkey);
          }
        } else if constexpr (std::is_same_v<T, gateway::Subscribe>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          // Once per session: a repeated Subscribe does not queue the backlog
          // again (what was sent and not acked comes on the next session).
          if (!s.subscribed) {
            s.subscribed = true;
            s.more = true;
            pump(id, s);
          }
        } else if constexpr (std::is_same_v<T, gateway::Ack>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          (void)mailbox_.ack(span_of(s.pubkey), msg.id);
        } else if constexpr (std::is_same_v<T, gateway::SubmitTransfer> ||
                             std::is_same_v<T, gateway::SubmitShardEnvelope>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          constexpr bool is_transfer =
              std::is_same_v<T, gateway::SubmitTransfer>;
          const auto& blob = [&]() -> const std::vector<Byte>& {
            if constexpr (is_transfer) {
              return msg.transfer;
            } else {
              return msg.frame;
            }
          }();
          if (!submit_) {
            const std::string why = "submit proxy not available";
            reply(id, gateway::SubmitResult{
                          false, std::vector<Byte>(why.begin(), why.end())});
            return;
          }
          if (!is_transfer && !admit_registry(listener_.uid(id).value_or(0), blob)) {
            const std::string why =
                "too many registry requests from this user of the node; try again in a minute";
            reply(id, gateway::SubmitResult{
                          false, std::vector<Byte>(why.begin(), why.end())});
            return;
          }
          submit_(is_transfer, blob,
                  [this, id](bool ok, std::vector<Byte> detail) {
                    // The client may have gone while the committee answered.
                    if (sessions_.find(id) != sessions_.end()) {
                      reply(id, gateway::SubmitResult{ok, std::move(detail)});
                    }
                  });
        } else if constexpr (std::is_same_v<T, gateway::ModuleQuery>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          const gateway::Pubkey mda = msg.mda;
          if (!module_query_) {
            const std::string why = "module queries not available on this node";
            reply(id, gateway::ModuleState{mda, msg.query, false, 0,
                                           std::vector<Byte>(why.begin(), why.end())});
            return;
          }
          module_query_(mda, msg.query,
                        [this, id, mda, query = msg.query](bool ok, std::uint64_t seq,
                                                           std::vector<Byte> data) {
                          if (sessions_.find(id) != sessions_.end()) {
                            reply(id, gateway::ModuleState{mda, query, ok, seq,
                                                           std::move(data)});
                          }
                        });
        } else if constexpr (std::is_same_v<T, gateway::KeeperRequest>) {
          if (!s.authed) {
            reply(id, gateway::Error{kErrUnauthenticated, "auth first"});
            return;
          }
          const std::uint32_t tag = msg.tag;
          if (!keeper_) {
            const std::string why = "keeper storage not available on this node";
            gateway::KeeperReply r;
            r.tag = tag;
            r.op = msg.op;
            r.replica = msg.replica;
            r.data.assign(why.begin(), why.end());
            reply(id, r);
            return;
          }
          keeper_(msg, [this, id, tag](gateway::KeeperReply r) {
            if (sessions_.find(id) != sessions_.end()) {
              r.tag = tag;
              reply(id, r);
            }
          });
        } else {
          // Challenge/AuthOk/Deliver/SubmitResult/Error/LookupResult/NodeInfo/
          // ModuleState/KeeperReply are server->client only.
          reply(id, gateway::Error{kErrProtocol, "unexpected message"});
          listener_.close(id);
        }
      },
      *decoded);
}

void GatewayServer::housekeep() {
  const auto now = std::chrono::steady_clock::now();
  if (housekept_ && now - last_housekeep_ < kHousekeepEvery) {
    return;
  }
  housekept_ = true;
  last_housekeep_ = now;
  const auto wall = static_cast<std::int64_t>(std::time(nullptr));
  const std::size_t expired = mailbox_.purge_expired(wall);
  if (expired > 0) {
    std::printf("client gateway: dropped %zu expired message(s) from the mailbox\n",
                expired);
  }
  // A client that has not attached for the message TTL, with nothing left
  // queued for it, gives up its slot (max_clients), else idle keys would fill
  // the node for good. One attached now keeps it: it puts its record again on
  // its next session. The daemon stops routing it here (forget_), so mail for
  // it is no longer taken in: the sender leaves it with the keepers.
  std::size_t forgotten = 0;
  for (const auto& pk : mailbox_.idle_clients(wall)) {
    if (online_.count(pk) != 0) {
      continue;
    }
    mailbox_.forget_client(span_of(pk));
    local_registered_.erase(pk);
    delegated_.erase(pk);
    if (forget_) {
      forget_(pk);
    }
    ++forgotten;
  }
  if (forgotten > 0) {
    std::printf("client gateway: forgot %zu client(s) idle for %llu s\n", forgotten,
                static_cast<unsigned long long>(mailbox_.limits().ttl_seconds));
  }
  const std::uint64_t refused = refused_mail_;
  refused_mail_ = 0;
  if (refused > 0) {
    std::printf("client gateway: refused %llu message(s) for a full mailbox\n",
                static_cast<unsigned long long>(refused));
  }
  if (expired > 0 || refused > 0 || forgotten > 0) {
    std::fflush(stdout);
  }
}

void GatewayServer::poll() {
  housekeep();
  listener_.poll([this](ConnId id, std::span<const Byte> f) { handle(id, f); },
                 [this](ConnId id) { on_close(id); });
  for (auto& [id, s] : sessions_) {
    pump(id, s);  // top up a backlog the client has been reading
  }
}

bool GatewayServer::admit_registry(std::uint32_t uid, std::span<const Byte> frame) {
  namespace rr = registry_rate;
  const auto now = std::chrono::steady_clock::now();
  if (now - uid_buckets_pruned_ >= std::chrono::minutes(1)) {
    for (auto* m : {&free_by_uid_, &signed_by_uid_}) {
      std::erase_if(*m, [&](const auto& kv) { return now - kv.second.at >= std::chrono::minutes(1); });
    }
    uid_buckets_pruned_ = now;
  }
  // [shard_message][kind][request]: the request's op says which budget.
  const bool free_op = frame.size() > 2 && rr::is_free_op(frame.subspan(2));
  RateBucket& b = free_op ? free_by_uid_[uid] : signed_by_uid_[uid];
  const double per_minute =
      (free_op ? rr::kFreeOpsPerMinute : rr::kSignedOpsPerMinute) * rr::kLocalShare;
  if (!rr::refill(b, now, per_minute)) {
    return false;
  }
  b.tokens -= 1.0;
  return true;
}

}  // namespace tier::node
