#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "session.hpp"
#include "tier/crypto/identity.hpp"
#include "transport.hpp"

namespace tier::client {

// `tier messenger` over the tierd gateway. One worker thread owns the Session
// (the gateway connection is a single ordered stream, so sends and deliveries
// must not interleave from two threads): it receives, and runs requests the UI
// thread queues (send, receipt, ack) between receives. The connection heals:
// on a drop the worker reconnects on a backoff and re-subscribes, and tierd
// redelivers whatever was not acked.
//
// Messages sent while we were offline wait with our keepers: the worker takes
// them on every connect and once a minute, and deletes each from the keepers
// once the UI has stored it (ack).
//
// Ids are identity public keys. Only text frames and delivery receipts are
// taken; other frame types (a payment parcel sent to this key by mistake) are
// left un-acked in the node's mailbox for the program that understands them.
class SessionTransport final : public tier::messenger::Transport {
 public:
  SessionTransport(std::string socket_path, tier::crypto::NodeIdentity self,
                   std::string network);
  ~SessionTransport() override { stop(); }
  SessionTransport(const SessionTransport&) = delete;
  SessionTransport& operator=(const SessionTransport&) = delete;

  void start(const tier::core::PeerId& account, Wake wake) override;
  void stop() override;
  [[nodiscard]] bool connected() const override { return connected_.load(); }
  std::vector<tier::messenger::InboundEvent> drain() override;
  void ack(const tier::messenger::InboundEvent& ev) override;
  SendResult send_text(const tier::core::PeerId& to, std::uint8_t suite,
                       const std::string& body) override;
  void send_receipt(const tier::core::PeerId& to, std::uint8_t suite,
                    const tier::messenger::MsgId& msg_id) override;
  [[nodiscard]] bool has_presence() const override { return false; }
  tier::core::UserPresence presence(const tier::core::PeerId& /*user*/) override {
    return tier::core::UserPresence::unknown;
  }

 private:
  // A request for the worker. Called with the live session, or with nullptr
  // when there is none (it must then fail cleanly).
  using Task = std::function<void(Session*)>;
  void post(Task t);
  void run();
  // Queue the messages kept for us with keepers (worker only).
  void take_kept(Session& session);
  void wake() {
    if (wake_) {
      wake_();
    }
  }

  const std::string socket_path_;
  const tier::crypto::NodeIdentity self_;  // outlives the session it backs
  const std::string network_;
  Wake wake_;
  std::thread thread_;
  std::atomic<bool> stop_{true};
  std::atomic<bool> connected_{false};

  std::mutex mu_;  // guards tasks_, events_
  std::condition_variable cv_;
  std::deque<Task> tasks_;
  std::deque<tier::messenger::InboundEvent> events_;

  // Worker-only: mailbox ids of delivered-but-not-yet-stored messages.
  std::map<std::uint64_t, gateway::MsgId> unacked_;
  // Worker-only: keeper record ids of kept messages handed to the UI but not
  // yet acked, and every kept id already handed over (not handed twice).
  std::map<std::uint64_t, tier::crypto::Digest256> kept_unacked_;
  std::set<tier::crypto::Digest256> kept_seen_;
  std::vector<tier::crypto::Digest256> kept_to_ack_;  // acks that did not go through yet
  std::uint64_t next_token_ = 1;
};

}  // namespace tier::client
