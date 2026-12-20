#include "admin_transport.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>

namespace tier::messenger {

void AdminTransport::start(const tier::core::PeerId& account, Wake wake) {
  stop();
  account_ = account;
  wake_ = std::move(wake);
  stop_ = false;
  thread_ = std::thread([this] { run(); });
}

void AdminTransport::stop() {
  stop_ = true;
  {
    std::lock_guard<std::mutex> lk(fd_mu_);
    if (fd_ >= 0) {
      ::shutdown(fd_, SHUT_RDWR);  // unblock a pending recv
    }
  }
  cv_.notify_all();  // unblock a pending backoff wait
  if (thread_.joinable()) {
    thread_.join();
  }
  std::lock_guard<std::mutex> lk(fd_mu_);
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

std::vector<InboundEvent> AdminTransport::drain() {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<InboundEvent> out(events_.begin(), events_.end());
  events_.clear();
  return out;
}

Transport::SendResult AdminTransport::send_text(const tier::core::PeerId& to,
                                                std::uint8_t suite,
                                                const std::string& body) {
  const auto r = client_.send_text(account_, to, suite, body);
  SendResult out;
  out.id = r.id;
  switch (r.outcome) {
    case NodeClient::SendOutcome::accepted:
      out.outcome = SendOutcome::accepted;
      break;
    case NodeClient::SendOutcome::offline:
      out.outcome = SendOutcome::offline;
      out.detail = "recipient is offline";
      break;
    case NodeClient::SendOutcome::failed:
      out.outcome = SendOutcome::failed;
      out.detail = "is the node reachable?";
      break;
  }
  return out;
}

void AdminTransport::send_receipt(const tier::core::PeerId& to,
                                  std::uint8_t suite, const MsgId& msg_id) {
  (void)client_.send_receipt(account_, to, suite, msg_id);
}

bool AdminTransport::wait_backoff(std::chrono::milliseconds d) {
  std::unique_lock<std::mutex> lk(cv_mu_);
  cv_.wait_for(lk, d, [this] { return stop_.load(); });
  return !stop_;
}

void AdminTransport::run() {
  using namespace std::chrono_literals;
  constexpr auto kMinBackoff = 250ms;
  constexpr auto kMaxBackoff = 2000ms;
  auto backoff = kMinBackoff;
  std::array<std::uint8_t, 4096> buf{};
  while (!stop_) {
    // (Re)subscribe. A failure means tierd is unreachable (down or
    // restarting): announce the drop and retry on the backoff.
    const int fd = client_.open_stream(account_);
    if (fd < 0) {
      connected_ = false;
      wake();
      if (!wait_backoff(backoff)) break;
      backoff = std::min(backoff * 2, kMaxBackoff);
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(fd_mu_);
      if (stop_) {
        ::close(fd);
        break;
      }
      fd_ = fd;
    }
    connected_ = true;
    wake();
    backoff = kMinBackoff;  // reset after a good connection

    StreamParser parser;
    while (!stop_) {
      const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
      if (n <= 0) {
        break;  // closed or error -> reconnect
      }
      parser.feed(buf.data(), static_cast<std::size_t>(n));
      bool any = false;
      for (;;) {
        auto ev = parser.next();
        if (!ev.has_value()) {
          break;
        }
        InboundEvent in;
        if (ev->kind == tier::core::AdminStreamKind::message) {
          in.kind = InboundEvent::Kind::message;
          in.sender = ev->message.sender_user;
          in.type = ev->message.type;
          in.suite = ev->message.suite;
          in.msg_id = ev->message.msg_id;
          in.payload = std::move(ev->message.payload);
        } else {
          in.kind = InboundEvent::Kind::receipt;
          in.msg_id = ev->receipt.msg_id;
        }
        std::lock_guard<std::mutex> lock(mu_);
        events_.push_back(std::move(in));
        any = true;
      }
      if (any) {
        wake();
      }
    }

    // Stream dropped: close it, flag disconnected, and loop to re-subscribe.
    {
      std::lock_guard<std::mutex> lk(fd_mu_);
      if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
      }
    }
    connected_ = false;
    wake();
    if (stop_ || !wait_backoff(backoff)) break;
    backoff = std::min(backoff * 2, kMaxBackoff);
  }
  connected_ = false;
  wake();
}

}  // namespace tier::messenger
