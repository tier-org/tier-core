#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "gateway_client.hpp"
#include "tier/app/frame.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/gateway/protocol.hpp"
#include "tier/msg/sealed.hpp"

namespace tier::client {

using tier::crypto::Ed25519PublicKey;

// What travels through tierd for one message. The node treats it as an opaque
// blob; only the clients look inside:
//
//   [version:u8 = 1][sender identity pubkey:32][sealed message...]
//
// The sealed message (tier::msg::seal) authenticates the sender, but opening it
// needs the sender's Ed25519 key up front, and the gateway delivers blobs with
// no sender attached. So the sender puts its key in front; open() then checks
// that the envelope was signed by exactly that key, so a forged prefix only
// makes the message fail to open.
inline constexpr std::uint8_t kEnvelopeVersion = 1;

[[nodiscard]] std::vector<std::uint8_t> wrap_envelope(
    const Ed25519PublicKey& sender, tier::crypto::ByteSpan sealed);

struct Envelope {
  Ed25519PublicKey sender{};
  std::vector<std::uint8_t> sealed;
};
[[nodiscard]] std::optional<Envelope> unwrap_envelope(
    tier::crypto::ByteSpan blob);

// An authenticated gateway connection driven by one unlocked identity: publish
// our encryption keys, look up a peer's, seal app frames to peers and open the
// ones delivered to us. The node sees only opaque blobs in both directions.
class Session {
 public:
  // Connect to `socket_path`, authenticate as `self` and publish our signed
  // enc_keys announce (Register) so peers can seal to us. `self` must outlive
  // the session. Throws std::runtime_error with a readable reason on failure.
  Session(const std::string& socket_path, const tier::crypto::NodeIdentity& self,
          std::string network, int timeout_ms = 5000);

  [[nodiscard]] const Ed25519PublicKey& self_pubkey() const noexcept {
    return self_.public_key();
  }

  // Fetch and verify `peer`'s published encryption keys. nullopt if the node
  // does not know the peer or the record does not verify under `peer`.
  std::optional<tier::msg::PeerEncKeys> lookup(const Ed25519PublicKey& peer);

  enum class SendStatus : std::uint8_t {
    sent,               // handed to tierd (queued or forwarded)
    unknown_recipient,  // no verifiable enc keys for the peer
    no_route,           // tierd could not forward it, nor could keepers keep it
    kept,               // no route now: left with the recipient's keepers
    failed,             // connection lost or the frame did not fit
  };

  // Seal `frame` to `peer` under `suite` and hand it to tierd. Waits until tierd
  // has processed it. When tierd has no route (the recipient is offline), the
  // sealed message is left with the recipient's keepers (a message record,
  // kept up to kMaxTtl) and the result is kept; the recipient takes it with
  // fetch_kept(). no_route only when the keepers did not take it either.
  SendStatus send(const Ed25519PublicKey& peer, tier::msg::Suite suite,
                  const tier::app::AppFrame& frame);

  // Start the delivery stream: queued messages are pushed first.
  bool subscribe();

  struct Incoming {
    gateway::MsgId mail_id{};  // ack this to drop it from the node's queue
    Ed25519PublicKey sender{};
    tier::msg::Suite suite{};
    tier::app::AppFrame frame;
    // Set when it came from keepers (fetch_kept): ack it with ack_kept.
    std::optional<tier::crypto::Digest256> kept_id;
  };

  // The next delivered message that opens, waiting up to `timeout_ms`. Blobs
  // that do not open (corrupt, not for us, forged sender) are acked and
  // dropped; see dropped(). nullopt on timeout or a lost connection.
  std::optional<Incoming> next(int timeout_ms);

  // Tell tierd the message was handled so it leaves the mailbox.
  bool ack(const gateway::MsgId& mail_id);

  // Send a delivery receipt for `in` back to its sender if it asked for one.
  // Best effort: false when the sender cannot be reached.
  bool send_receipt(const Incoming& in);

  // Hand a signed transfer (a transfer_submit control message) to tierd, which
  // drives it through the payment committee. Waits up to `timeout_ms` for the
  // outcome: ok=true with the encoded transfer_commit (transfer + quorum
  // certificate), or ok=false with a reason. nullopt if tierd never answered.
  struct SubmitOutcome {
    bool ok = false;
    std::vector<std::uint8_t> detail;
  };
  std::optional<SubmitOutcome> submit_transfer(
      const std::vector<std::uint8_t>& transfer_submit, int timeout_ms = 20000);

  // Hand a shard request frame ([shard_message][kSubmit][request], e.g. a
  // multisig approve) to tierd, which forwards it to the committee. ok=true
  // means it was delivered to at least one member (detail says how many); the
  // shard decides acceptance later. nullopt if tierd never answered.
  std::optional<SubmitOutcome> submit_shard(const std::vector<std::uint8_t>& frame,
                                            int timeout_ms = 10000);

  // Ask a state-module instance (by MDA) a query (multisig::query_*), answered
  // from its live state as agreed by more than a third of the committee
  // (tierd checks that). ok=true: `state` is the result; ok=false: the reason.
  // nullopt if tierd did not answer.
  struct ModuleStateOutcome {
    bool ok = false;
    std::uint64_t seq = 0;
    std::vector<std::uint8_t> state;
  };
  std::optional<ModuleStateOutcome> query_module(const tier::crypto::Digest256& mda,
                                                 const std::vector<std::uint8_t>& query,
                                                 int timeout_ms = 10000);

  // Keeper storage (libs/keeper) through tierd. keeper_put stores a record
  // with every keeper responsible for its recipient; keeper_fetch reads all of
  // `recipient`'s records from every responsible keeper (signed with our key:
  // the recipient's own key or a member of the multisig it is), merged by
  // record id; keeper_ack deletes the given records everywhere. ok=false /
  // nullopt with the reason in `err`.
  struct KeeperOutcome {
    bool ok = false;
    std::string text;
  };
  std::optional<KeeperOutcome> keeper_put(const std::vector<std::uint8_t>& record,
                                          int timeout_ms = 15000);
  std::optional<std::vector<std::vector<std::uint8_t>>> keeper_fetch(
      const tier::crypto::Digest256& recipient, std::string& err, int timeout_ms = 15000);
  std::optional<KeeperOutcome> keeper_ack(const tier::crypto::Digest256& recipient,
                                          const std::vector<tier::crypto::Digest256>& ids,
                                          int timeout_ms = 15000);

  // Messages left for us with keepers while we were offline: the message
  // records among `records` (from keeper_fetch of our own owner id) that open.
  // Ones that do not open (corrupt, forged sender) are added to `unopened` so
  // the caller can delete them too.
  [[nodiscard]] std::vector<Incoming> open_kept(
      const std::vector<std::vector<std::uint8_t>>& records,
      std::vector<tier::crypto::Digest256>* unopened = nullptr) const;
  // keeper_fetch of our own records, then open_kept. nullopt with `err`.
  std::optional<std::vector<Incoming>> fetch_kept(
      std::string& err, std::vector<tier::crypto::Digest256>* unopened = nullptr);
  // Delete taken messages (by kept_id) from the keepers.
  bool ack_kept(const std::vector<tier::crypto::Digest256>& ids);
  // Our owner id (sha256 of our key): the recipient of our keeper records.
  [[nodiscard]] tier::crypto::Digest256 owner_id() const;

  [[nodiscard]] bool connected() const noexcept { return !client_.closed(); }
  [[nodiscard]] std::size_t dropped() const noexcept { return dropped_; }

 private:
  // Wait for a reply of type T, buffering pushed Deliver messages for next()
  // and remembering any Error seen meanwhile in `last_error_`.
  template <class T>
  std::optional<T> await(int timeout_ms);

  // Round trip that proves tierd processed everything sent before it.
  bool sync();

  // Unwrap, verify and decrypt one delivered blob. nullopt if it does not open.
  [[nodiscard]] std::optional<Incoming> open_delivery(
      const gateway::Deliver& d) const;

  GatewayClient client_;
  const tier::crypto::NodeIdentity& self_;
  std::string network_;
  int timeout_ms_;
  std::deque<gateway::Deliver> backlog_;
  std::optional<gateway::Error> last_error_;
  std::size_t dropped_ = 0;
  std::uint32_t keeper_tag_ = 0;

  // One keeper round trip; nullopt if tierd did not answer.
  std::optional<gateway::KeeperReply> keeper_call(std::uint8_t op, std::uint8_t replica,
                                                  std::vector<std::uint8_t> body,
                                                  int timeout_ms);
};

// Lowercase hex of `bytes`, and its inverse for exactly 32 bytes.
[[nodiscard]] std::string to_hex(tier::crypto::ByteSpan bytes);
[[nodiscard]] std::optional<Ed25519PublicKey> parse_pubkey_hex(
    const std::string& hex);

// A tier address is the bech32m text form (tier/core/address.hpp) of an
// identity's public key - the same form `tier messenger` shows in :profile.
// address_of prints it; parse_pubkey accepts an address (elided or tier1-) or,
// for compatibility, 64 hex characters.
[[nodiscard]] std::string address_of(const Ed25519PublicKey& pub);
[[nodiscard]] std::optional<Ed25519PublicKey> parse_pubkey(const std::string& s);

// Ask a module a query without an identity of ours: authenticate with a
// throwaway key (no directory enrollment, no registration). The state is
// public. nullopt with `err` if tierd is unreachable or silent.
[[nodiscard]] std::optional<Session::ModuleStateOutcome> query_module_anonymous(
    const std::string& socket_path, const tier::crypto::Digest256& mda,
    const std::vector<std::uint8_t>& query, std::string& err, int timeout_ms = 10000);

// A multisig (state module) address over its MDA: the same 58 characters as a
// key address, but checksummed under another prefix ("tierm"), so it never
// parses as a key address and vice versa.
[[nodiscard]] std::string module_address_of(const tier::crypto::Digest256& mda);
[[nodiscard]] std::optional<tier::crypto::Digest256> parse_module_address(
    const std::string& s);

// Who a payment goes to: a key (tier address / 64 hex) or a multisig address.
struct Recipient {
  bool module = false;
  Ed25519PublicKey key{};         // when !module
  tier::crypto::Digest256 mda{};  // when module
};
[[nodiscard]] std::optional<Recipient> parse_recipient(const std::string& s);

// A fresh random app-level message id.
[[nodiscard]] std::array<std::uint8_t, tier::app::kMsgIdLen> new_msg_id();

}  // namespace tier::client
