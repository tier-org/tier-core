#include "messenger_transport.hpp"

#include <algorithm>
#include <chrono>
#include <future>
#include <memory>
#include <stdexcept>
#include <utility>

#include "tier/app/registry.hpp"

namespace tier::client {
namespace {

constexpr int kRecvSliceMs = 200;  // max latency for a queued request
// How often to ask the keepers for messages kept while we were offline.
constexpr auto kKeptPoll = std::chrono::seconds(60);
constexpr auto kSendWait = std::chrono::seconds(15);

std::optional<tier::msg::Suite> to_suite(std::uint8_t s) {
  switch (s) {
    case 1:
      return tier::msg::Suite::classical;
    case 2:
      return tier::msg::Suite::hybrid;
    case 3:
      return tier::msg::Suite::pq;
    default:
      return std::nullopt;
  }
}

}  // namespace

SessionTransport::SessionTransport(std::string socket_path,
                                   tier::crypto::NodeIdentity self,
                                   std::string network)
    : socket_path_(std::move(socket_path)),
      self_(std::move(self)),
      network_(std::move(network)) {}

void SessionTransport::start(const tier::core::PeerId& /*account*/, Wake wake) {
  stop();
  wake_ = std::move(wake);
  stop_ = false;
  thread_ = std::thread([this] { run(); });
}

void SessionTransport::stop() {
  stop_ = true;
  cv_.notify_all();
  if (thread_.joinable()) {
    thread_.join();
  }
  // Fail anything still queued so no caller waits on a dead worker.
  std::deque<Task> left;
  {
    std::lock_guard<std::mutex> lk(mu_);
    left.swap(tasks_);
  }
  for (auto& t : left) {
    t(nullptr);
  }
}

void SessionTransport::post(Task t) {
  if (stop_) {
    t(nullptr);
    return;
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    tasks_.push_back(std::move(t));
  }
  cv_.notify_all();
}

std::vector<tier::messenger::InboundEvent> SessionTransport::drain() {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<tier::messenger::InboundEvent> out(
      std::make_move_iterator(events_.begin()),
      std::make_move_iterator(events_.end()));
  events_.clear();
  return out;
}

void SessionTransport::ack(const tier::messenger::InboundEvent& ev) {
  const std::uint64_t token = ev.token;
  if (token == 0) {
    return;
  }
  post([this, token](Session* s) {
    if (const auto k = kept_unacked_.find(token); k != kept_unacked_.end()) {
      if (s == nullptr || !s->ack_kept({k->second})) {
        kept_to_ack_.push_back(k->second);  // deleted at the next keeper poll
      }
      kept_unacked_.erase(k);
      return;
    }
    const auto it = unacked_.find(token);
    if (it == unacked_.end()) {
      return;
    }
    if (s != nullptr) {
      (void)s->ack(it->second);
    }
    // Without a session the mailbox keeps it and redelivers on reconnect; the
    // UI then stores a duplicate, which beats losing a message.
    unacked_.erase(it);
  });
}

tier::messenger::Transport::SendResult SessionTransport::send_text(
    const tier::core::PeerId& to, std::uint8_t suite, const std::string& body) {
  SendResult res;
  const auto su = to_suite(suite);
  if (!su) {
    res.detail = "unknown suite";
    return res;
  }
  tier::app::AppFrame frame;
  frame.type = tier::app::AppType::text;
  frame.flags = tier::app::kFlagWantsReceipt;
  frame.msg_id = new_msg_id();
  frame.payload.assign(body.begin(), body.end());
  res.id = frame.msg_id;

  auto done = std::make_shared<std::promise<SendResult>>();
  auto fut = done->get_future();
  post([to, su, frame = std::move(frame), res, done](Session* s) mutable {
    if (s == nullptr) {
      res.detail = "not connected to tierd";
      done->set_value(res);
      return;
    }
    switch (s->send(to, *su, frame)) {
      case Session::SendStatus::sent:
        res.outcome = SendOutcome::accepted;
        break;
      case Session::SendStatus::unknown_recipient:
        res.detail = "recipient unknown to tierd - it must connect once first";
        break;
      case Session::SendStatus::kept:
        res.outcome = SendOutcome::accepted;
        res.detail = "recipient offline: left with keepers";
        break;
      case Session::SendStatus::no_route:
        res.detail = "tierd has no route to the recipient";
        break;
      case Session::SendStatus::failed:
        res.detail = "connection to tierd failed";
        break;
    }
    done->set_value(res);
  });
  if (fut.wait_for(kSendWait) != std::future_status::ready) {
    res.detail = "timed out";
    return res;
  }
  return fut.get();
}

void SessionTransport::send_receipt(const tier::core::PeerId& to,
                                    std::uint8_t suite,
                                    const tier::messenger::MsgId& msg_id) {
  const auto su = to_suite(suite);
  if (!su) {
    return;
  }
  post([to, su, msg_id](Session* s) {
    if (s == nullptr) {
      return;  // best effort: no checkmark for the sender
    }
    tier::app::AppFrame r;
    r.type = tier::app::AppType::delivery_receipt;
    r.flags = 0;
    r.msg_id = new_msg_id();
    r.payload.assign(msg_id.begin(), msg_id.end());
    (void)s->send(to, *su, r);
  });
}

void SessionTransport::take_kept(Session& session) {
  std::string err;
  std::vector<tier::crypto::Digest256> drop;
  drop.swap(kept_to_ack_);
  const auto kept = session.fetch_kept(err, &drop);
  if (!kept) {
    kept_to_ack_ = std::move(drop);
    return;
  }
  for (const auto& in : *kept) {
    if (!in.kept_id || !kept_seen_.insert(*in.kept_id).second) {
      continue;
    }
    tier::messenger::InboundEvent ev;
    if (in.frame.type == tier::app::AppType::text) {
      ev.kind = tier::messenger::InboundEvent::Kind::message;
      ev.sender = in.sender;
      ev.type = static_cast<std::uint16_t>(in.frame.type);
      ev.suite = static_cast<std::uint8_t>(in.suite);
      ev.msg_id = in.frame.msg_id;
      ev.payload = in.frame.payload;
      ev.token = next_token_++;
      kept_unacked_[ev.token] = *in.kept_id;
    } else if (in.frame.type == tier::app::AppType::delivery_receipt &&
               in.frame.payload.size() == ev.msg_id.size()) {
      ev.kind = tier::messenger::InboundEvent::Kind::receipt;
      std::copy(in.frame.payload.begin(), in.frame.payload.end(), ev.msg_id.begin());
      drop.push_back(*in.kept_id);
    } else {
      kept_seen_.erase(*in.kept_id);  // not ours (a payment parcel): left there
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      events_.push_back(std::move(ev));
    }
    wake();
  }
  if (!session.ack_kept(drop)) {
    kept_to_ack_ = std::move(drop);
  }
}

void SessionTransport::run() {
  using namespace std::chrono_literals;
  constexpr auto kMinBackoff = 250ms;
  constexpr auto kMaxBackoff = 4000ms;
  auto backoff = std::chrono::milliseconds(kMinBackoff);
  // unique_ptr, not optional: the reconnect loop is too long for clang-tidy's
  // optional-access analysis to follow.
  std::unique_ptr<Session> session;
  auto next_kept = std::chrono::steady_clock::time_point{};

  const auto run_tasks = [&] {
    std::deque<Task> batch;
    {
      std::lock_guard<std::mutex> lk(mu_);
      batch.swap(tasks_);
    }
    for (auto& t : batch) {
      t(session.get());
    }
  };

  while (!stop_) {
    if (!session) {
      try {
        session = std::make_unique<Session>(socket_path_, self_, network_);
        if (!session->subscribe()) {
          throw std::runtime_error("subscribe failed");
        }
        connected_ = true;
        backoff = kMinBackoff;
        next_kept = std::chrono::steady_clock::time_point{};  // ask the keepers now
        wake();
      } catch (const std::exception&) {
        session.reset();
        connected_ = false;
        wake();
        run_tasks();  // fail queued sends now rather than after the backoff
        std::unique_lock<std::mutex> lk(mu_);
        // A request queued meanwhile retries the connection at once.
        cv_.wait_for(lk, backoff,
                     [this] { return stop_.load() || !tasks_.empty(); });
        backoff = std::min(backoff * 2, std::chrono::milliseconds(kMaxBackoff));
        continue;
      }
    }

    run_tasks();
    if (std::chrono::steady_clock::now() >= next_kept) {
      take_kept(*session);
      next_kept = std::chrono::steady_clock::now() + kKeptPoll;
    }
    auto next = session->next(kRecvSliceMs);
    if (!next) {
      if (!session->connected()) {
        session.reset();
        unacked_.clear();  // tierd redelivers these after the reconnect
        connected_ = false;
        wake();
      }
      continue;
    }
    Session::Incoming* const in = &*next;
    tier::messenger::InboundEvent ev;
    if (in->frame.type == tier::app::AppType::text) {
      ev.kind = tier::messenger::InboundEvent::Kind::message;
      ev.sender = in->sender;
      ev.type = static_cast<std::uint16_t>(in->frame.type);
      ev.suite = static_cast<std::uint8_t>(in->suite);
      ev.msg_id = in->frame.msg_id;
      ev.payload = std::move(in->frame.payload);
      ev.token = next_token_++;
      unacked_[ev.token] = in->mail_id;
    } else if (in->frame.type == tier::app::AppType::delivery_receipt &&
               in->frame.payload.size() == ev.msg_id.size()) {
      ev.kind = tier::messenger::InboundEvent::Kind::receipt;
      std::copy(in->frame.payload.begin(), in->frame.payload.end(),
                ev.msg_id.begin());
      (void)session->ack(in->mail_id);
    } else {
      continue;  // not ours to consume; leave it in the mailbox
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      events_.push_back(std::move(ev));
    }
    wake();
  }
  // Run what the UI queued before it stopped (notably the last acks, so a
  // stored message is not redelivered next time), then close.
  run_tasks();
  session.reset();
  connected_ = false;
}

}  // namespace tier::client
