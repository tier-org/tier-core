// apps/tier SessionTransport (`tier messenger`'s network path) against an
// in-process tierd gateway: two transports exchange a text and its receipt;
// an un-acked message is redelivered after a restart of the transport, an
// acked one is not; a non-text frame is left alone; a send to an unknown key
// fails with a reason; with no gateway the transport reports disconnected and
// fails sends instead of hanging.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "gateway_server.hpp"
#include "messenger_transport.hpp"
#include "session.hpp"
#include "tier/app/registry.hpp"
#include "tier/crypto/identity.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

namespace fs = std::filesystem;
using tier::client::SessionTransport;
using tier::crypto::NodeIdentity;
using tier::messenger::InboundEvent;
using tier::messenger::Transport;

constexpr const char* kNetwork = "tier-messenger-test";

class GatewayThread {
 public:
  GatewayThread(const std::string& sock, const std::string& mbox)
      : gw_(sock, mbox), worker_([this] {
          while (!stop_.load()) {
            gw_.poll();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
          }
        }) {}
  GatewayThread(const GatewayThread&) = delete;
  GatewayThread& operator=(const GatewayThread&) = delete;
  ~GatewayThread() {
    stop_.store(true);
    worker_.join();
  }

 private:
  tier::node::GatewayServer gw_;
  std::atomic<bool> stop_{false};
  std::thread worker_;
};

tier::core::PeerId id_of(const NodeIdentity& id) {
  tier::core::PeerId out{};
  std::copy(id.public_key().begin(), id.public_key().end(), out.begin());
  return out;
}

bool wait_for(const std::function<bool()>& pred, int ms) {
  const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
  while (std::chrono::steady_clock::now() < end) {
    if (pred()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return pred();
}

// Collect events from `t` until one matches `kind` or the time runs out.
std::optional<InboundEvent> wait_event(Transport& t, InboundEvent::Kind kind,
                                       int ms) {
  std::optional<InboundEvent> got;
  wait_for(
      [&] {
        for (auto& ev : t.drain()) {
          if (!got && ev.kind == kind) {
            got = std::move(ev);
          }
        }
        return got.has_value();
      },
      ms);
  return got;
}

void test_exchange(const std::string& sock, const std::string& mbox) {
  GatewayThread gateway(sock, mbox);
  const auto alice = NodeIdentity::generate();
  const auto bob = NodeIdentity::generate();
  const auto stranger = NodeIdentity::generate();

  SessionTransport a(sock, alice, kNetwork);
  SessionTransport b(sock, bob, kNetwork);
  std::atomic<int> wakes{0};
  a.start(id_of(alice), [&wakes] { ++wakes; });
  b.start(id_of(bob), [] {});
  check(wait_for([&] { return a.connected() && b.connected(); }, 5000),
        "both transports connect");
  check(wakes.load() > 0, "connecting wakes the UI");
  check(!a.has_presence(), "gateway path has no presence");

  const auto sent = a.send_text(id_of(bob), 2, "hello bob");
  check(sent.outcome == Transport::SendOutcome::accepted, "alice's text accepted");

  const auto msg = wait_event(b, InboundEvent::Kind::message, 5000);
  check(msg.has_value(), "bob receives the text");
  if (msg) {
    check(msg->sender == id_of(alice), "sender is alice's key");
    check(msg->msg_id == sent.id, "msg id preserved");
    check(std::string(msg->payload.begin(), msg->payload.end()) == "hello bob",
          "body intact");
    check(msg->type == static_cast<std::uint16_t>(tier::app::AppType::text),
          "type is text");
    b.send_receipt(msg->sender, msg->suite, msg->msg_id);
    b.ack(*msg);
  }
  const auto rcpt = wait_event(a, InboundEvent::Kind::receipt, 5000);
  check(rcpt && rcpt->msg_id == sent.id, "alice gets the receipt for her text");

  // Un-acked: a second text is not acked, so a fresh transport for bob gets it
  // again; the acked first one is not redelivered.
  const auto second = a.send_text(id_of(bob), 2, "second");
  check(second.outcome == Transport::SendOutcome::accepted, "second text accepted");
  const auto m2 = wait_event(b, InboundEvent::Kind::message, 5000);
  check(m2 && m2->msg_id == second.id, "bob receives the second text");
  b.stop();

  // A payment frame to bob must stay in his mailbox for the wallet.
  {
    tier::client::Session raw(sock, alice, kNetwork);
    tier::app::AppFrame pay;
    pay.type = tier::app::AppType::payment;
    pay.msg_id = tier::client::new_msg_id();
    pay.payload = {1, 2, 3};
    check(raw.send(bob.public_key(), tier::msg::Suite::hybrid, pay) ==
              tier::client::Session::SendStatus::sent,
          "payment frame queued for bob");
  }

  SessionTransport b2(sock, bob, kNetwork);
  b2.start(id_of(bob), [] {});
  std::vector<InboundEvent> again;
  wait_for(
      [&] {
        for (auto& ev : b2.drain()) {
          again.push_back(std::move(ev));
        }
        return !again.empty();
      },
      5000);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  for (auto& ev : b2.drain()) {
    again.push_back(std::move(ev));
  }
  check(again.size() == 1 && again[0].msg_id == second.id,
        "only the un-acked text is redelivered; the payment frame is skipped");
  for (const auto& ev : again) {
    b2.ack(ev);
  }
  b2.stop();
  {
    tier::client::Session raw(sock, bob, kNetwork);
    check(raw.subscribe(), "bob subscribes directly");
    const auto left = raw.next(2000);
    check(left && left->frame.type == tier::app::AppType::payment,
          "the payment frame is still in bob's mailbox");
  }

  const auto unknown = a.send_text(id_of(stranger), 2, "hi?");
  check(unknown.outcome == Transport::SendOutcome::failed && !unknown.detail.empty(),
        "send to an unknown key fails with a reason");
  a.stop();
}

void test_no_gateway(const std::string& sock) {
  const auto alice = NodeIdentity::generate();
  SessionTransport a(sock, alice, kNetwork);
  a.start(id_of(alice), [] {});
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  check(!a.connected(), "no gateway: disconnected");
  const auto t0 = std::chrono::steady_clock::now();
  const auto r = a.send_text(id_of(alice), 2, "x");
  const auto took = std::chrono::steady_clock::now() - t0;
  check(r.outcome == Transport::SendOutcome::failed, "send fails without a gateway");
  check(took < std::chrono::seconds(10), "and does not hang");
  a.stop();
}

}  // namespace

int main() {
  const auto base = fs::temp_directory_path() / "tier_messenger_transport_test";
  fs::remove_all(base);
  fs::create_directories(base);
  test_exchange((base / "gw.sock").string(), (base / "mailbox.db").string());
  test_no_gateway((base / "none.sock").string());
  fs::remove_all(base);
  if (g_failures == 0) {
    std::puts("tier_messenger_transport: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
