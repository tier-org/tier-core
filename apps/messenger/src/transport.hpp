#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "store.hpp"
#include "tier/core/admin.hpp"
#include "tier/core/membership.hpp"

namespace tier::messenger {

// One thing the transport delivered for the account: a chat message or a
// delivery receipt for one of ours. Ids are 32 bytes whose meaning belongs to
// the transport (a hosted user id on the admin socket, an identity public key
// on the tierd gateway); the UI only stores and shows them.
struct InboundEvent {
  enum class Kind : std::uint8_t { message, receipt };
  Kind kind = Kind::message;
  tier::core::PeerId sender{};  // message: who sent it
  std::uint16_t type = 0;       // message: tier::app::AppType
  std::uint8_t suite = 0;       // message: suite it arrived under
  MsgId msg_id{};               // message id, or the receipted message's id
  std::vector<std::uint8_t> payload;  // message: application payload
  std::uint64_t token = 0;      // transport-private, for ack()
};

// What the terminal UI needs from a network path. Implemented by the tierd
// gateway session (tier::client::SessionTransport, apps/tier: the client holds
// the key); presence is optional (has_presence). All calls except
// presence() are made from the UI thread; presence() runs on a poller thread.
class Transport {
 public:
  using Wake = std::function<void()>;  // thread-safe: redraw the screen

  virtual ~Transport() = default;

  // Start receiving for `account`; `wake` is called (from any thread) when
  // events are ready or the connection state changes.
  virtual void start(const tier::core::PeerId& account, Wake wake) = 0;
  virtual void stop() = 0;
  [[nodiscard]] virtual bool connected() const = 0;

  // Events received since the last call.
  virtual std::vector<InboundEvent> drain() = 0;
  // The UI has stored this event: the transport may drop it from any queue.
  virtual void ack(const InboundEvent& ev) = 0;

  enum class SendOutcome : std::uint8_t { accepted, offline, failed };
  struct SendResult {
    SendOutcome outcome = SendOutcome::failed;
    MsgId id{};
    std::string detail;  // a short reason when not accepted
  };
  // Send `body` as a text frame to `to`, asking for a delivery receipt.
  virtual SendResult send_text(const tier::core::PeerId& to, std::uint8_t suite,
                               const std::string& body) = 0;
  // Send a delivery receipt for `msg_id` back to `to`. Best effort.
  virtual void send_receipt(const tier::core::PeerId& to, std::uint8_t suite,
                            const MsgId& msg_id) = 0;

  // Whether presence() means anything. The gateway path has a mailbox, so a
  // recipient need not be online and there is no presence to show.
  [[nodiscard]] virtual bool has_presence() const = 0;
  virtual tier::core::UserPresence presence(const tier::core::PeerId& user) = 0;
};

}  // namespace tier::messenger
