#include "tier/app/handler.hpp"

namespace tier::app {
namespace {

// Payment parcel (0x0004). The payload is an owned-object payment bundle
// (encode_transfer_commit: a transfer plus its quorum certificate), sealed end
// to end to the recipient. The node does not and cannot open it; it only routes
// it to the recipient user's live subscribers, exactly like chat text. The
// recipient's wallet verifies the certificate, records the coins it owns, and
// originates the end-to-end delivery receipt itself (see tierctl wallet
// receive). No live subscriber -> dropped (online-only); the sender retries the
// parcel until a receipt comes back (payments-v0-design.md section 7).
class PaymentHandler final : public AppMessageHandler {
 public:
  [[nodiscard]] AppType type() const override { return AppType::payment; }

  void handle(const IncomingAppMessage& in, AppContext& ctx) override {
    ctx.deliver_message(in.recipient_user, in.sender_user, in.suite, in.frame);
  }
};

}  // namespace

std::unique_ptr<AppMessageHandler> make_payment_handler() {
  return std::make_unique<PaymentHandler>();
}

}  // namespace tier::app
