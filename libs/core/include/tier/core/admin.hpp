#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "tier/core/membership.hpp"

namespace tier::core {

// Local admin/diagnostics protocol, spoken over a Unix socket between the
// daemon and the tierctl CLI. One request, one response, then the connection
// closes. The wire is the project's bounded binary codec (same discipline as
// the node-to-node control plane), not HTTP or JSON: tiny and cheap to produce
// and parse. The response decoders still treat their input as untrusted and
// never crash, never trust a length, and reject trailing bytes.
enum class AdminOp : std::uint8_t {
  peers = 1,        // summarize known peers and list infrastructure peers
  send = 2,         // send an end-to-end encrypted message to a peer (device id)
  inbox = 3,        // drain and return messages received since the last inbox call
  id = 4,           // report this node's own device id
  user_add = 6,     // host a user identity on the node (optionally from a seed)
  user_list = 7,    // list the user ids hosted on the node
  user_remove = 8,  // stop hosting a user identity
  send_as = 9,      // send from a local user to a user id (fans out to devices)
  subscribe = 10,   // stream messages/receipts for a local user (push mode)
  user_status = 11, // query a recipient user id's online status (presence)
  // Sign a validator registration (the validator registry file) with the node
  // key. Added without a version bump: older clients never send it, and an
  // older tierd rejects the unknown op (the client then reports no answer).
  validator_register = 12,
};

// Status of a send_as (user) send. `accepted` means sent or queued; `failed`
// means it could not be accepted at all (e.g. the sending user is not hosted);
// `recipient_offline` means the recipient user has no online device, so the
// message was refused rather than dropped (see docs/messenger.md presence).
enum class SendStatus : std::uint8_t {
  accepted = 0,
  failed = 1,
  recipient_offline = 2,
};

// A recipient user's online status, as the node reports it to a client.
enum class UserPresence : std::uint8_t {
  unknown = 0,  // not resolved yet (keep asking)
  online = 1,
  offline = 2,
};

// Bumped to 2 when the embedded membership record grew a version field, to 3
// when the peers response grew the node's own network, to 4 when the send and
// inbox ops were added, to 5 when the id op was added, to 6 when multi-identity
// first arrived (a single boot-time user), and to 7 when user identities became
// runtime-managed: the user_add / user_list / user_remove ops, send_as (send
// from a chosen local user to a user), the recipient user id in inbox messages,
// and the id reply carrying the device id only (users are listed separately),
// and to 8 when the subscribe op and the daemon-to-client push event stream
// (message / receipt, used by `tierctl stream`) arrived.
// tierctl and tierd ship together in one package, so the admin plane need not
// stay compatible across versions, but the bump makes a mismatched pair fail
// cleanly. Bumped to 9 when presence arrived: the user_status op, and the
// send_as reply carrying a recipient_offline status (not just ok/failed).
// Bumped to 10 when peers replies began summarizing client-only peers instead
// of returning their full records.
inline constexpr std::uint8_t kAdminVersion = 10;

// Largest application-message plaintext accepted over the admin socket. Ample
// for text messages; a node-to-node sealed message can be larger (up to the
// transport frame budget), but the local admin path caps it so a client cannot
// make the daemon buffer without bound.
inline constexpr std::size_t kMaxAdminMessageBytes = 16384;

// A peer as the admin plane reports it: its membership record plus whether the
// daemon currently holds a live connection to it (known vs connected).
struct AdminPeer {
  PeerInfo info;
  bool connected = false;
};

// The peers response decoded: local membership counts and the infrastructure
// peer records. Client-only peers are summarized, not returned individually.
struct AdminPeersReply {
  std::string network;
  std::uint32_t known_count = 0;
  std::uint32_t connected_count = 0;
  std::uint32_t client_only_known_count = 0;
  std::uint32_t client_only_connected_count = 0;
  std::vector<AdminPeer> peers;
};

// A decoded admin request. For `peers`, `inbox`, `id` and `user_list` only `op`
// is set. `send` puts the recipient device id in `recipient`. `send_as` puts the
// sending local user in `from_user` and the recipient user in `recipient`, plus
// `suite`/`plaintext`. `user_remove` puts the user id in `recipient`. `user_add`
// sets `has_seed`/`seed` (a 32-byte Ed25519 seed to import, else generate).
// `subscribe` puts the local user id to stream in `recipient`.
struct AdminRequest {
  AdminOp op{};
  PeerId recipient{};   // device id (send), recipient user (send_as), user (user_remove)
  PeerId from_user{};   // sending local user (send_as)
  std::uint8_t suite = 0;
  std::vector<std::uint8_t> plaintext;
  bool has_seed = false;              // user_add: a seed was supplied to import
  std::array<std::uint8_t, 32> seed{};  // user_add: the imported seed
};

// request (peers/inbox/id/user_list): [version:1][op:1]
std::vector<std::uint8_t> encode_admin_request(AdminOp op);

// request (send): [version:1][op:2][recipient:32][suite:1][len:4 BE][plaintext]
std::vector<std::uint8_t> encode_admin_send(const PeerId& recipient,
                                            std::uint8_t suite,
                                            std::span<const std::uint8_t> plaintext);

// request (send_as):
//   [version:1][op:9][from_user:32][to_user:32][suite:1][len:4 BE][plaintext]
std::vector<std::uint8_t> encode_admin_send_as(const PeerId& from_user,
                                               const PeerId& to_user,
                                               std::uint8_t suite,
                                               std::span<const std::uint8_t> plaintext);

// request (user_add): [version:1][op:6][has_seed:1][seed:32?]
std::vector<std::uint8_t> encode_admin_user_add(
    std::optional<std::array<std::uint8_t, 32>> seed);

// request (user_remove): [version:1][op:8][user_id:32]
std::vector<std::uint8_t> encode_admin_user_remove(const PeerId& user_id);

// request (subscribe): [version:1][op:10][user_id:32]. After the daemon accepts
// it the connection stays open and carries push events (below), newest last,
// until either side closes. The client sends this, then half-closes its write
// side (SHUT_WR) and reads events.
std::vector<std::uint8_t> encode_admin_subscribe(const PeerId& user_id);

// Decode any admin request. std::nullopt on a wrong version, unknown op,
// oversize plaintext (> kMaxAdminMessageBytes) or trailing bytes.
std::optional<AdminRequest> decode_admin_request(std::span<const std::uint8_t> in);

// send response (shared by send and send_as): [version:1][op][status:1]
// (status 0 = accepted - sent or queued, 1 = failed). `op` echoes the request.
std::vector<std::uint8_t> encode_admin_send_reply(bool ok);
std::optional<bool> decode_admin_send_reply(std::span<const std::uint8_t> in);
// send_as reply: [version:1][op:9][status:1] where status is a SendStatus.
std::vector<std::uint8_t> encode_admin_send_as_reply(SendStatus status);
std::optional<SendStatus> decode_admin_send_as_reply(std::span<const std::uint8_t> in);

// user_status request: [version:1][op:11][user_id:32]. Reply:
// [version:1][op:11][state:1] where state is a UserPresence.
std::vector<std::uint8_t> encode_admin_user_status(const PeerId& user_id);
std::vector<std::uint8_t> encode_admin_user_status_reply(UserPresence state);
std::optional<UserPresence> decode_admin_user_status_reply(
    std::span<const std::uint8_t> in);

// user_add response: [version:1][op:6][status:1][user_id:32] (user id zeroed on
// failure). user_remove response: [version:1][op:8][existed:1].
struct AdminUserAddReply {
  bool ok = false;
  PeerId user_id{};
};
std::vector<std::uint8_t> encode_admin_user_add_reply(const AdminUserAddReply& r);
std::optional<AdminUserAddReply> decode_admin_user_add_reply(
    std::span<const std::uint8_t> in);
std::vector<std::uint8_t> encode_admin_user_remove_reply(bool existed);
std::optional<bool> decode_admin_user_remove_reply(std::span<const std::uint8_t> in);

// user_list response: [version:1][op:7][count:2 BE][user_id:32]*
std::vector<std::uint8_t> encode_admin_user_list(const std::vector<PeerId>& users);
std::optional<std::vector<PeerId>> decode_admin_user_list(
    std::span<const std::uint8_t> in);

// The node's own device id.
struct AdminId {
  PeerId device_id{};
  // The node's Ed25519 public key (device_id = sha256 of it): what a genesis
  // committee lists. Absent in replies from tierd before 0.8.4.
  std::optional<PeerId> public_key;
};

// id response: [version:1][op:4][device_id:32][public_key:32, optional]
std::vector<std::uint8_t> encode_admin_id_reply(const AdminId& id);
std::optional<AdminId> decode_admin_id_reply(std::span<const std::uint8_t> in);

// Outcome of validator_register.
enum class RegisterStatus : std::uint8_t {
  ok = 0,
  not_validator = 1,  // the node does not hold the validator role
  no_address = 2,     // the node has not learned a public address yet
};

struct AdminRegistration {
  RegisterStatus status = RegisterStatus::ok;
  std::string network;
  std::string text;  // the signed registry file (TOML); empty unless ok
};

// validator_register response:
//   [version:1][op:12][status:1][net_len:1][network][len:4 BE][text]
std::vector<std::uint8_t> encode_admin_register_reply(
    const AdminRegistration& reg);
std::optional<AdminRegistration> decode_admin_register_reply(
    std::span<const std::uint8_t> in);

// One received message as the inbox reports it. `sender_user` is set when the
// message was a user message that authenticated the sending user; `recipient_user`
// names which local user it was addressed to (both unset for a node message).
struct AdminInboxMessage {
  PeerId sender{};
  std::optional<PeerId> sender_user;
  std::optional<PeerId> recipient_user;
  std::uint8_t suite = 0;
  std::vector<std::uint8_t> plaintext;
};

// inbox response:
//   [version:1][op:3][count:2 BE]
//   ( [sender:32][has_user:1][user:32?][has_rcpt:1][rcpt:32?]
//     [suite:1][len:4 BE][plaintext] )*
std::vector<std::uint8_t> encode_admin_inbox(
    const std::vector<AdminInboxMessage>& messages);
std::optional<std::vector<AdminInboxMessage>> decode_admin_inbox(
    std::span<const std::uint8_t> in);

// --- subscription push events (daemon -> client, on a subscribed connection) -
// Each event is one self-contained record. The daemon writes them back to back;
// a client frames them with an outer length prefix (handled at the call sites,
// not here). `message` is a chat-visible application message delivered to the
// subscribed user; `receipt` marks a msg_id the user previously sent as
// delivered to a live peer. The subscribed user is implicit (the connection's),
// so it is not repeated in the event.
enum class AdminStreamKind : std::uint8_t {
  message = 1,
  receipt = 2,
};

struct AdminStreamMessage {
  PeerId sender_user{};                 // authenticated sending user
  std::uint8_t suite = 0;               // transport suite it arrived under
  std::uint16_t type = 0;               // application type (tier::app::AppType)
  std::array<std::uint8_t, 16> msg_id{};
  std::vector<std::uint8_t> payload;    // application payload (e.g. UTF-8 text)
};

struct AdminStreamReceipt {
  std::array<std::uint8_t, 16> msg_id{};  // the delivered message's id
};

// A decoded push event: exactly one of the members is meaningful per `kind`.
struct AdminStreamEvent {
  AdminStreamKind kind{};
  AdminStreamMessage message;
  AdminStreamReceipt receipt;
};

// message event:
//   [version:1][kind:1=1][sender_user:32][suite:1][type:2 BE][msg_id:16]
//   [len:4 BE][payload]
std::vector<std::uint8_t> encode_admin_stream_message(const AdminStreamMessage& m);
// receipt event: [version:1][kind:1=2][msg_id:16]
std::vector<std::uint8_t> encode_admin_stream_receipt(const AdminStreamReceipt& r);
// Decode one event record (no outer length prefix). std::nullopt on a wrong
// version, unknown kind, oversize payload, or trailing bytes.
std::optional<AdminStreamEvent> decode_admin_stream_event(
    std::span<const std::uint8_t> in);

// peers response:
//   [version:1][op:1=peers][net_len:1][network]
//   [known:4 BE][connected:4 BE][client_only_known:4 BE]
//   [client_only_connected:4 BE][membership_len:4 BE][membership-message]
//   [connected_infrastructure_count:4 BE][id:32]*
// The membership-message contains infrastructure peers only; the ID list names
// its connected subset. Decoding joins the two into AdminPeer{info, connected}.
std::vector<std::uint8_t> encode_admin_peers(
    std::string_view network, std::uint32_t known_count,
    std::uint32_t connected_count, std::uint32_t client_only_known_count,
    std::uint32_t client_only_connected_count,
    const std::vector<PeerInfo>& infrastructure_peers,
    const std::vector<PeerId>& connected_infrastructure);
std::optional<AdminPeersReply> decode_admin_peers(
    std::span<const std::uint8_t> in);

}  // namespace tier::core
