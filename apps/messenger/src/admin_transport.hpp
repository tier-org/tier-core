#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

#include "node_client.hpp"
#include "transport.hpp"

namespace tier::messenger {

// The legacy path: a user hosted on the node, reached over tierd's admin
// socket. Receiving is a background reader of the account's push stream that
// re-subscribes on a backoff when tierd restarts; sends are one-shot admin
// requests. Presence comes from the node.
class AdminTransport final : public Transport {
 public:
  explicit AdminTransport(NodeClient& client) : client_(client) {}
  ~AdminTransport() override { stop(); }
  AdminTransport(const AdminTransport&) = delete;
  AdminTransport& operator=(const AdminTransport&) = delete;

  void start(const tier::core::PeerId& account, Wake wake) override;
  void stop() override;
  [[nodiscard]] bool connected() const override { return connected_.load(); }
  std::vector<InboundEvent> drain() override;
  void ack(const InboundEvent& /*ev*/) override {}  // the stream has no acks
  SendResult send_text(const tier::core::PeerId& to, std::uint8_t suite,
                       const std::string& body) override;
  void send_receipt(const tier::core::PeerId& to, std::uint8_t suite,
                    const MsgId& msg_id) override;
  [[nodiscard]] bool has_presence() const override { return true; }
  tier::core::UserPresence presence(const tier::core::PeerId& user) override {
    return client_.user_status(user);
  }

 private:
  bool wait_backoff(std::chrono::milliseconds d);
  void run();
  void wake() {
    if (wake_) {
      wake_();
    }
  }

  NodeClient& client_;
  Wake wake_;
  std::thread thread_;
  std::atomic<bool> stop_{true};
  std::atomic<bool> connected_{false};
  tier::core::PeerId account_{};
  std::mutex fd_mu_;  // guards fd_ against a concurrent stop()
  int fd_ = -1;
  std::condition_variable cv_;  // interrupts a backoff wait on stop()
  std::mutex cv_mu_;
  std::mutex mu_;
  std::deque<InboundEvent> events_;
};

}  // namespace tier::messenger
