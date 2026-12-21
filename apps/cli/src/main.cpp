// tierctl: local admin/diagnostics CLI. Talks to a running tierd over its Unix
// admin socket (one request, one response) and renders the result. Read-only
// for now: `tierctl peers` summarizes the node's view and lists infrastructure.
#include <sys/socket.h>
#include <pwd.h>
#include <termios.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <random>
#include <string>
#include <thread>
#include <string_view>
#include <vector>

#include "tier/app/frame.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/hash.hpp"
#include "tier/core/admin.hpp"
#include "tier/core/control.hpp"
#include "tier/core/genesis_path.hpp"
#include "tier/core/membership.hpp"
#include "tier/core/seeds.hpp"
#include "tier/core/version.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/genesis_json.hpp"
#include "tier/ledger/payment_client.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/quorum.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/msg/registration.hpp"
#include "tier/net/node.hpp"
#include "backup.hpp"
#include "wallet_store.hpp"

namespace {

const char* kDefaultSocket = "/run/tierd/tierd.sock";

std::string resolve_socket(const char* override_path) {
  if (override_path != nullptr) {
    return override_path;
  }
  if (const char* const env = std::getenv("TIER_ADMIN_SOCK"); env != nullptr) {
    return env;
  }
  return kDefaultSocket;
}

// Connect, send the request, read the whole reply to EOF. Returns false (and
// prints why) if the daemon is not reachable.
bool query_bytes(const std::string& path, const std::vector<std::uint8_t>& req,
                 std::vector<std::uint8_t>& out) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    std::perror("socket");
    return false;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() + 1 > sizeof(addr.sun_path)) {
    std::fprintf(stderr, "socket path too long: %s\n", path.c_str());
    ::close(fd);
    return false;
  }
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);

  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    std::fprintf(stderr, "cannot connect to tierd at %s: %s\n", path.c_str(),
                 std::strerror(errno));
    std::fprintf(stderr, "is tierd running? (override with TIER_ADMIN_SOCK or --sock)\n");
    ::close(fd);
    return false;
  }

  if (::send(fd, req.data(), req.size(), 0) != static_cast<ssize_t>(req.size())) {
    std::perror("send");
    ::close(fd);
    return false;
  }
  ::shutdown(fd, SHUT_WR);  // signal end-of-request so the daemon can reply

  std::array<std::uint8_t, 4096> buf{};
  for (;;) {
    const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
    if (n < 0) {
      std::perror("recv");
      ::close(fd);
      return false;
    }
    if (n == 0) {
      break;  // daemon closed: full reply received
    }
    out.insert(out.end(), buf.data(), buf.data() + n);
  }
  ::close(fd);
  return true;
}

// Convenience for the no-argument ops (peers, inbox).
bool query(const std::string& path, tier::core::AdminOp op,
           std::vector<std::uint8_t>& out) {
  return query_bytes(path, tier::core::encode_admin_request(op), out);
}

std::string short_id(const tier::core::PeerId& id) {
  static const char* const hex = "0123456789abcdef";
  std::string out;
  for (std::size_t i = 0; i < 8 && i < id.size(); ++i) {  // first 8 bytes
    out += hex[id[i] >> 4];
    out += hex[id[i] & 0x0F];
  }
  return out;
}

std::string full_id(const tier::core::PeerId& id) {
  static const char* const hex = "0123456789abcdef";
  std::string out;
  for (const auto b : id) {
    out += hex[b >> 4];
    out += hex[b & 0x0F];
  }
  return out;
}

std::string roles_string(tier::core::RoleSet roles) {
  using tier::core::Role;
  struct Named { Role r; const char* name; };
  static const Named kAll[] = {{Role::client, "client"},
                               {Role::validator, "validator"},
                               {Role::keeper, "keeper"},
                               {Role::transmitter, "transmitter"},
                               {Role::communicator, "communicator"},
                               {Role::witness, "witness"}};
  std::string out;
  for (const Named& n : kAll) {
    if (tier::core::has_role(roles, n.r)) {
      if (!out.empty()) {
        out += '|';
      }
      out += n.name;
    }
  }
  return out.empty() ? "-" : out;
}

const char* liveness_string(tier::core::Liveness l) {
  switch (l) {
    case tier::core::Liveness::alive:
      return "alive";
    case tier::core::Liveness::suspect:
      return "suspect";
    case tier::core::Liveness::dead:
      return "dead";
  }
  return "?";
}

std::string join_addresses(const std::vector<std::string>& addrs) {
  std::string out;
  for (const std::string& a : addrs) {
    if (!out.empty()) {
      out += ',';
    }
    out += a;
  }
  return out.empty() ? "-" : out;
}

int cmd_id(const std::string& path) {
  std::vector<std::uint8_t> reply;
  if (!query(path, tier::core::AdminOp::id, reply)) {
    return 1;
  }
  const auto id = tier::core::decode_admin_id_reply(reply);
  if (!id) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  // The full 64-hex device id (what `tierctl send <peer-id>` expects). User
  // identities hosted on this node are listed separately by `tierctl user ls`.
  std::printf("device %s\n", full_id(id->device_id).c_str());
  if (id->public_key) {
    // The key a genesis committee lists (and validator-register signs).
    std::printf("public_key %s\n", full_id(*id->public_key).c_str());
  }
  return 0;
}

int cmd_peers(const std::string& path) {
  std::vector<std::uint8_t> reply;
  if (!query(path, tier::core::AdminOp::peers, reply)) {
    return 1;
  }
  const auto reply_decoded = tier::core::decode_admin_peers(reply);
  if (!reply_decoded) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  const auto& peers = reply_decoded->peers;

  std::printf("network=%s  known=%zu connected=%zu\n"
              "client-only known=%zu connected=%zu (not listed)\n\n",
              reply_decoded->network.empty() ? "-"
                                             : reply_decoded->network.c_str(),
              static_cast<std::size_t>(reply_decoded->known_count),
              static_cast<std::size_t>(reply_decoded->connected_count),
              static_cast<std::size_t>(
                  reply_decoded->client_only_known_count),
              static_cast<std::size_t>(
                  reply_decoded->client_only_connected_count));
  std::printf("%-16s  %-4s  %-8s  %-22s  %-10s  %s\n", "PEER", "CONN",
              "LIVENESS", "ROLES", "VERSION", "ADDRESSES");
  for (const auto& p : peers) {
    std::printf("%-16s  %-4s  %-8s  %-22s  %-10s  %s\n",
                short_id(p.info.id).c_str(), p.connected ? "yes" : "no",
                liveness_string(p.info.liveness),
                roles_string(p.info.roles).c_str(),
                p.info.version.empty() ? "-" : p.info.version.c_str(),
                join_addresses(p.info.addresses).c_str());
  }
  return 0;
}

// Parse exactly 64 hex characters into a 32-byte peer id.
std::optional<tier::core::PeerId> parse_peer_id(std::string_view s) {
  if (s.size() != tier::core::PeerId{}.size() * 2) {
    return std::nullopt;
  }
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  tier::core::PeerId id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    const int hi = nib(s[2 * i]);
    const int lo = nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    id[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return id;
}

std::optional<std::array<std::uint8_t, tier::app::kMsgIdLen>> parse_msg_id(
    std::string_view s) {
  if (s.size() != tier::app::kMsgIdLen * 2) {
    return std::nullopt;
  }
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::array<std::uint8_t, tier::app::kMsgIdLen> id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    const int hi = nib(s[2 * i]);
    const int lo = nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    id[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return id;
}

std::optional<std::uint8_t> parse_suite(std::string_view name) {
  if (name == "classical") return static_cast<std::uint8_t>(1);
  if (name == "hybrid") return static_cast<std::uint8_t>(2);
  if (name == "pq") return static_cast<std::uint8_t>(3);
  return std::nullopt;
}

const char* suite_name(std::uint8_t s) {
  switch (s) {
    case 1: return "classical";
    case 2: return "hybrid";
    case 3: return "pq";
    default: return "?";
  }
}

int cmd_send(const std::string& path, std::string_view peer_hex,
             std::string_view suite_name_arg, std::string_view message) {
  const auto id = parse_peer_id(peer_hex);
  if (!id) {
    std::fprintf(stderr, "invalid peer id (expected 64 hex chars)\n");
    return 2;
  }
  const auto suite = parse_suite(suite_name_arg);
  if (!suite) {
    std::fprintf(stderr, "invalid suite (expected classical|hybrid|pq)\n");
    return 2;
  }
  const std::vector<std::uint8_t> pt(message.begin(), message.end());
  if (pt.size() > tier::core::kMaxAdminMessageBytes) {
    std::fprintf(stderr, "message too large (max %zu bytes)\n",
                 tier::core::kMaxAdminMessageBytes);
    return 2;
  }
  const auto req = tier::core::encode_admin_send(
      *id, *suite, std::span<const std::uint8_t>(pt.data(), pt.size()));
  std::vector<std::uint8_t> reply;
  if (!query_bytes(path, req, reply)) {
    return 1;
  }
  const auto ok = tier::core::decode_admin_send_reply(reply);
  if (!ok) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  if (!*ok) {
    std::fprintf(stderr,
                 "not accepted: unknown suite, or no way to reach the peer\n");
    return 1;
  }
  // Accepted for delivery: sent now if already connected, otherwise queued while
  // the node resolves the peer through a communicator and connects to it.
  std::printf("accepted (%s) for %s\n", suite_name(*suite), short_id(*id).c_str());
  return 0;
}

int cmd_send_as(const std::string& path, std::string_view from_hex,
                std::string_view to_hex, std::string_view suite_name_arg,
                std::string_view message) {
  const auto from = parse_peer_id(from_hex);
  const auto to = parse_peer_id(to_hex);
  if (!from || !to) {
    std::fprintf(stderr, "invalid user id (expected 64 hex chars)\n");
    return 2;
  }
  const auto suite = parse_suite(suite_name_arg);
  if (!suite) {
    std::fprintf(stderr, "invalid suite (expected classical|hybrid|pq)\n");
    return 2;
  }
  // Wrap the text in a layer-2 application frame (type text, wanting a delivery
  // receipt, with a random correlation id). The recipient node routes it to the
  // recipient user's live subscriber and, on delivery, returns a receipt. See
  // docs/messenger.md.
  tier::app::AppFrame frame;
  frame.type = tier::app::AppType::text;
  frame.flags = tier::app::kFlagWantsReceipt;
  {
    std::random_device rd;
    for (auto& b : frame.msg_id) {
      b = static_cast<std::uint8_t>(rd());
    }
  }
  frame.payload.assign(message.begin(), message.end());
  const auto framed = tier::app::encode_app_frame(frame);
  if (framed.size() > tier::core::kMaxAdminMessageBytes) {
    std::fprintf(stderr, "message too large (max %zu bytes)\n",
                 tier::core::kMaxAdminMessageBytes - 20);
    return 2;
  }
  const auto req = tier::core::encode_admin_send_as(
      *from, *to, *suite,
      std::span<const std::uint8_t>(framed.data(), framed.size()));
  std::vector<std::uint8_t> reply;
  if (!query_bytes(path, req, reply)) {
    return 1;
  }
  const auto status = tier::core::decode_admin_send_as_reply(reply);
  if (!status) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  if (*status == tier::core::SendStatus::recipient_offline) {
    std::fprintf(stderr,
                 "not sent: the recipient user is offline (no online device)\n");
    return 1;
  }
  if (*status != tier::core::SendStatus::accepted) {
    std::fprintf(stderr,
                 "not accepted: unknown suite, or the from-user is not hosted "
                 "on this node\n");
    return 1;
  }
  // Fans out to the recipient user's online devices once resolved through a
  // communicator (a recipient on this same node is delivered locally).
  std::printf("accepted (%s) from user %s to user %s\n", suite_name(*suite),
              short_id(*from).c_str(), short_id(*to).c_str());
  return 0;
}

int cmd_user_add(const std::string& path,
                 std::optional<std::string_view> seed_hex) {
  std::optional<std::array<std::uint8_t, 32>> seed;
  if (seed_hex) {
    const auto parsed = parse_peer_id(*seed_hex);
    if (!parsed) {
      std::fprintf(stderr, "invalid seed (expected 64 hex chars)\n");
      return 2;
    }
    std::array<std::uint8_t, 32> s{};
    std::copy(parsed->begin(), parsed->end(), s.begin());
    seed = s;
  }
  std::vector<std::uint8_t> reply;
  if (!query_bytes(path, tier::core::encode_admin_user_add(seed), reply)) {
    return 1;
  }
  const auto rep = tier::core::decode_admin_user_add_reply(reply);
  if (!rep) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  if (!rep->ok) {
    std::fprintf(stderr, "could not add user (could not persist the seed)\n");
    return 1;
  }
  std::printf("user %s\n", full_id(rep->user_id).c_str());
  return 0;
}

int cmd_user_list(const std::string& path) {
  std::vector<std::uint8_t> reply;
  if (!query(path, tier::core::AdminOp::user_list, reply)) {
    return 1;
  }
  const auto users = tier::core::decode_admin_user_list(reply);
  if (!users) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  std::printf("%zu user(s)\n", users->size());
  for (const auto& u : *users) {
    std::printf("%s\n", full_id(u).c_str());
  }
  return 0;
}

int cmd_user_remove(const std::string& path, std::string_view user_hex) {
  const auto id = parse_peer_id(user_hex);
  if (!id) {
    std::fprintf(stderr, "invalid user id (expected 64 hex chars)\n");
    return 2;
  }
  std::vector<std::uint8_t> reply;
  if (!query_bytes(path, tier::core::encode_admin_user_remove(*id), reply)) {
    return 1;
  }
  const auto existed = tier::core::decode_admin_user_remove_reply(reply);
  if (!existed) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  std::printf("%s %s\n", *existed ? "removed" : "no such user",
              full_id(*id).c_str());
  return *existed ? 0 : 1;
}

int cmd_inbox(const std::string& path) {
  std::vector<std::uint8_t> reply;
  if (!query(path, tier::core::AdminOp::inbox, reply)) {
    return 1;
  }
  const auto messages = tier::core::decode_admin_inbox(reply);
  if (!messages) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  std::printf("%zu message(s)\n", messages->size());
  for (const auto& m : *messages) {
    std::string text(m.plaintext.begin(), m.plaintext.end());
    const std::string user =
        m.sender_user ? ("user " + short_id(*m.sender_user)) : std::string("-");
    // For a user message, also show which local user it was addressed to.
    const std::string to =
        m.recipient_user ? ("  to-user " + short_id(*m.recipient_user))
                         : std::string();
    std::printf("from %s (%s)%s  suite=%s  %zu bytes: %s\n",
                short_id(m.sender).c_str(), user.c_str(), to.c_str(),
                suite_name(m.suite), m.plaintext.size(), text.c_str());
  }
  return 0;
}

std::string short_hex(const std::array<std::uint8_t, 16>& id) {
  static const char* const hex = "0123456789abcdef";
  std::string out;
  for (std::size_t i = 0; i < 8; ++i) {  // first 8 bytes
    out += hex[id[i] >> 4];
    out += hex[id[i] & 0x0F];
  }
  return out;
}

// Subscribe as a local user and print the push event stream (chat messages and
// delivery receipts) until the daemon closes or this process is stopped. This
// is the observation path for user messages (they are not buffered in the
// inbox).
int cmd_status(const std::string& path, std::string_view user_hex) {
  const auto user = parse_peer_id(user_hex);
  if (!user) {
    std::fprintf(stderr, "invalid user id (expected 64 hex chars)\n");
    return 2;
  }
  std::vector<std::uint8_t> reply;
  if (!query_bytes(path, tier::core::encode_admin_user_status(*user), reply)) {
    return 1;
  }
  const auto state = tier::core::decode_admin_user_status_reply(reply);
  if (!state) {
    std::fprintf(stderr, "malformed response from tierd\n");
    return 1;
  }
  const char* s = "unknown";
  if (*state == tier::core::UserPresence::online) {
    s = "online";
  } else if (*state == tier::core::UserPresence::offline) {
    s = "offline";
  }
  std::printf("%s %s\n", short_id(*user).c_str(), s);
  return 0;
}

// End-to-end acknowledgment from `tierctl stream`: having received a text
// message, send a delivery_receipt for it from the local user `me` back to its
// sender, so the sender's checkmark reflects a real client receipt. The node no
// longer acks on a subscriber's behalf (a buffered socket write is not proof the
// client read it), so an observing subscriber must ack what it actually got.
// Best-effort; a failure just means no checkmark upstream, never a lost message.
void stream_ack(const std::string& path, const tier::core::PeerId& me,
                const tier::core::PeerId& sender, std::uint8_t suite,
                const std::array<std::uint8_t, tier::app::kMsgIdLen>& msg_id) {
  tier::app::AppFrame frame;
  frame.type = tier::app::AppType::delivery_receipt;
  frame.flags = 0;  // a receipt is never itself receipted (no loop)
  frame.msg_id = msg_id;
  frame.payload.assign(msg_id.begin(), msg_id.end());
  const auto framed = tier::app::encode_app_frame(frame);
  if (framed.size() > tier::core::kMaxAdminMessageBytes) {
    return;
  }
  const auto req = tier::core::encode_admin_send_as(
      me, sender, suite,
      std::span<const std::uint8_t>(framed.data(), framed.size()));
  std::vector<std::uint8_t> reply;
  (void)query_bytes(path, req, reply);
}

int cmd_stream(const std::string& path, std::string_view user_hex) {
  const auto user = parse_peer_id(user_hex);
  if (!user) {
    std::fprintf(stderr, "invalid user id (expected 64 hex chars)\n");
    return 2;
  }

  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    std::perror("socket");
    return 1;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() + 1 > sizeof(addr.sun_path)) {
    std::fprintf(stderr, "socket path too long: %s\n", path.c_str());
    ::close(fd);
    return 1;
  }
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    std::fprintf(stderr, "cannot connect to tierd at %s: %s\n", path.c_str(),
                 std::strerror(errno));
    ::close(fd);
    return 1;
  }

  const auto req = tier::core::encode_admin_subscribe(*user);
  if (::send(fd, req.data(), req.size(), 0) != static_cast<ssize_t>(req.size())) {
    std::perror("send");
    ::close(fd);
    return 1;
  }
  ::shutdown(fd, SHUT_WR);  // half-close write; the daemon keeps pushing events

  const std::string me = short_id(*user);
  std::printf("streaming for user %s\n", me.c_str());
  std::fflush(stdout);

  // Events arrive as [u32 BE len][record]; accumulate and decode whole records.
  std::vector<std::uint8_t> buf;
  std::array<std::uint8_t, 4096> tmp{};
  for (;;) {
    const ssize_t n = ::recv(fd, tmp.data(), tmp.size(), 0);
    if (n < 0) {
      std::perror("recv");
      ::close(fd);
      return 1;
    }
    if (n == 0) {
      break;  // daemon closed the stream
    }
    buf.insert(buf.end(), tmp.data(), tmp.data() + n);
    for (;;) {
      if (buf.size() < 4) {
        break;
      }
      const std::uint32_t len = (static_cast<std::uint32_t>(buf[0]) << 24) |
                                (static_cast<std::uint32_t>(buf[1]) << 16) |
                                (static_cast<std::uint32_t>(buf[2]) << 8) |
                                static_cast<std::uint32_t>(buf[3]);
      if (buf.size() < 4 + len) {
        break;  // record not fully arrived yet
      }
      const auto ev = tier::core::decode_admin_stream_event(
          std::span<const std::uint8_t>(buf.data() + 4, len));
      if (ev) {
        if (ev->kind == tier::core::AdminStreamKind::message) {
          const std::string text(ev->message.payload.begin(),
                                 ev->message.payload.end());
          std::printf("from user %s  to-user %s  suite=%s  type=0x%04x  %zu bytes: %s\n",
                      short_id(ev->message.sender_user).c_str(), me.c_str(),
                      suite_name(ev->message.suite), ev->message.type,
                      ev->message.payload.size(), text.c_str());
          // Acknowledge chat text end to end (receipts are not themselves acked).
          if (ev->message.type ==
              static_cast<std::uint16_t>(tier::app::AppType::text)) {
            stream_ack(path, *user, ev->message.sender_user, ev->message.suite,
                       ev->message.msg_id);
          }
        } else {
          std::printf("receipt %s\n", short_hex(ev->receipt.msg_id).c_str());
        }
        std::fflush(stdout);
      }
      buf.erase(buf.begin(), buf.begin() + 4 + static_cast<std::ptrdiff_t>(len));
    }
  }
  ::close(fd);
  return 0;
}

// Where validator registrations are proposed: an issue from the registration
// form of the tier-core repository. A workflow there checks it and opens the
// pull request that adds validators/<network>/<node_id>.toml.
constexpr std::string_view kRegistryRepo = "https://github.com/tier-org/tier-core";
constexpr std::string_view kRegistryForm = "register-validator.yml";

std::string percent_encode(std::string_view s) {
  static const char* const hex = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size() * 3);
  for (const char ch : s) {
    const auto c = static_cast<unsigned char>(ch);
    const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                            c == '_' || c == '~';
    if (unreserved) {
      out += static_cast<char>(c);
    } else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 0x0F];
    }
  }
  return out;
}

// validator-register: have tierd sign a registry entry, then print it and a
// GitHub link that opens the registration issue form with the entry filled in.
// Submitting the issue is all the operator does: no fork, no git, no token on
// the server.
int cmd_validator_register(const std::string& path) {
  std::vector<std::uint8_t> reply;
  if (!query(path, tier::core::AdminOp::validator_register, reply)) {
    return 1;
  }
  const auto res = tier::core::decode_admin_register_reply(reply);
  if (!res) {
    std::fprintf(stderr,
                 "no valid answer from tierd (is tierd at least as new as "
                 "tierctl?)\n");
    return 1;
  }
  if (res->status == tier::core::RegisterStatus::not_validator) {
    std::fprintf(stderr,
                 "this node is not a validator: set preset = \"validator\" in "
                 "/etc/tier/tierd.toml, restart tierd and retry\n");
    return 1;
  }
  if (res->status == tier::core::RegisterStatus::no_address) {
    std::fprintf(stderr,
                 "the node has not learned a public address yet: check that "
                 "UDP port 7777 is open and that `tierctl peers` lists peers, "
                 "then retry in a minute\n");
    return 1;
  }
  std::string error;
  const auto reg = tier::msg::parse_registration(res->text, error);
  if (!reg) {
    std::fprintf(stderr, "tierd returned a malformed registration: %s\n",
                 error.c_str());
    return 1;
  }
  if (const std::string bad = tier::msg::verify_registration(
          *reg, static_cast<std::uint64_t>(std::time(nullptr)));
      !bad.empty()) {
    std::fprintf(stderr, "tierd returned an invalid registration: %s\n",
                 bad.c_str());
    return 1;
  }
  const std::string id = full_id(tier::msg::registration_node_id(*reg));
  const std::string form =
      std::string(kRegistryRepo) + "/issues/new?template=" +
      std::string(kRegistryForm);
  const std::string url =
      form + "&title=" +
      percent_encode("Validator registration: " + id.substr(0, 16) + " on " +
                     reg->network) +
      "&registration=" + percent_encode(res->text);
  std::printf(
      "%s\n"
      "To register this node, open the link below in a browser where you are\n"
      "signed in to GitHub. It opens the registration form with the text above\n"
      "filled in. Optionally fill in Operator and Contact, then submit the\n"
      "issue. A bot checks the registration and answers in the issue.\n\n"
      "%s\n\n"
      "If the link does not open, open %s\n"
      "and paste the text above into it.\n",
      res->text.c_str(), url.c_str(), form.c_str());
  return 0;
}

// validator-verify: check registry files - each one's syntax, addresses and
// signature, that it is named <node_id>.toml inside a directory named after its
// network, and that no address is registered twice. Directories are searched
// recursively for *.toml. Used by CI on the repository's validators/ tree.
int cmd_validator_verify(const std::vector<std::string_view>& args) {
  namespace fs = std::filesystem;
  std::vector<fs::path> files;
  for (const std::string_view a : args) {
    const fs::path p{std::string(a)};
    std::error_code ec;
    if (fs::is_directory(p, ec)) {
      for (const auto& e : fs::recursive_directory_iterator(p, ec)) {
        if (e.is_regular_file() && e.path().extension() == ".toml") {
          files.push_back(e.path());
        }
      }
    } else if (fs::is_regular_file(p, ec)) {
      files.push_back(p);
    } else {
      std::fprintf(stderr, "FAIL %s: no such file or directory\n",
                   p.string().c_str());
      return 1;
    }
  }
  std::sort(files.begin(), files.end());
  const auto now = static_cast<std::uint64_t>(std::time(nullptr));
  std::map<std::string, std::string> address_owner;  // "net/address" -> file
  int failures = 0;
  for (const fs::path& f : files) {
    std::ifstream in(f, std::ios::binary);
    std::stringstream buf;
    buf << in.rdbuf();
    std::string reason;
    std::string error;
    // Where the file sits and whether its addresses are already taken.
    const auto placement =
        [&f, &address_owner](
            const tier::msg::ValidatorRegistration& reg) -> std::string {
      const std::string id = full_id(tier::msg::registration_node_id(reg));
      if (f.filename().string() != id + ".toml") {
        return "file must be named " + id + ".toml";
      }
      if (f.parent_path().filename().string() != reg.network) {
        return "file must be in a directory named " + reg.network;
      }
      for (const std::string& a : reg.addresses) {
        const auto [it, fresh] =
            address_owner.emplace(reg.network + "/" + a, f.string());
        if (!fresh) {
          return "address " + a + " is already registered by " + it->second;
        }
      }
      return {};
    };
    if (const auto reg = tier::msg::parse_registration(buf.str(), error)) {
      reason = tier::msg::verify_registration(*reg, now);
      if (reason.empty()) {
        reason = placement(*reg);
      }
    } else {
      reason = error;
    }
    if (reason.empty()) {
      std::printf("ok   %s\n", f.string().c_str());
    } else {
      std::printf("FAIL %s: %s\n", f.string().c_str(), reason.c_str());
      ++failures;
    }
  }
  std::printf("%zu registration(s), %d failed\n", files.size(), failures);
  return failures == 0 ? 0 : 1;
}

// ---- pay: build a transfer, gather votes into a certificate, commit ----

int usage();  // defined below; cmd_pay reports it on a bad invocation

std::optional<std::array<tier::crypto::Byte, 32>> parse_hex32(std::string_view s) {
  if (s.size() != 64) {
    return std::nullopt;
  }
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::array<tier::crypto::Byte, 32> out{};
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nib(s[2 * i]);
    const int lo = nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out[i] = static_cast<tier::crypto::Byte>((hi << 4) | lo);
  }
  return out;
}

std::optional<std::uint64_t> parse_u64(std::string_view s) {
  if (s.empty() || s.size() > 20) {
    return std::nullopt;
  }
  std::uint64_t v = 0;
  for (const char c : s) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    const std::uint64_t d = static_cast<std::uint64_t>(c - '0');
    if (v > (std::numeric_limits<std::uint64_t>::max() - d) / 10) {
      return std::nullopt;  // overflow
    }
    v = v * 10 + d;
  }
  return v;
}

// Split "host:port", stripping [..] around an IPv6 literal. Port is 1..65535.
std::optional<std::pair<std::string, std::uint16_t>> parse_ip_port(
    std::string_view s) {
  const std::size_t colon = s.rfind(':');
  if (colon == std::string_view::npos || colon + 1 >= s.size()) {
    return std::nullopt;
  }
  std::string_view host = s.substr(0, colon);
  const std::string_view port_str = s.substr(colon + 1);
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  const auto port = parse_u64(port_str);
  if (host.empty() || !port || *port == 0 || *port > 65535) {
    return std::nullopt;
  }
  return std::make_pair(std::string(host), static_cast<std::uint16_t>(*port));
}

// Bring up an ephemeral client node, submit `transfer` to each validator,
// gather votes, assemble a quorum certificate, then broadcast the commit to
// every validator reached. Returns the certificate (nullopt on no quorum).
// `votes_out`/`reached_out` report how many votes arrived and how many
// validators were submitted to, for diagnostics. The transport identity is
// unrelated to the coin owner; the spend is authorized by the owner witness in
// the body.
std::optional<tier::codec::Certificate> submit_and_commit(
    const std::string& network, const tier::codec::CommitteeVersion& committee,
    const tier::ledger::Transfer& transfer,
    const std::vector<std::pair<std::string, std::uint16_t>>& validators,
    std::size_t& votes_out, std::size_t& reached_out) {
  const tier::crypto::Digest256 tx_hash = tier::ledger::transfer_hash(transfer);
  const auto submit = tier::ledger::encode_transfer_submit(transfer);

  tier::net::Node node(tier::crypto::NodeIdentity::generate(),
                       tier::core::role_bit(tier::core::Role::client), "::", 0,
                       {}, network, {});
  std::vector<tier::codec::Vote> votes;
  node.on_transfer_vote(
      [&votes](const tier::core::PeerId& /*from*/,
               std::span<const tier::crypto::Byte> payload) {
        if (auto vote = tier::ledger::decode_transfer_vote(payload)) {
          votes.push_back(*vote);
        }
      });
  for (const auto& hp : validators) {
    node.connect(hp.first, hp.second);
  }

  std::set<tier::core::PeerId> submitted_to;
  std::optional<tier::codec::Certificate> cert;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < deadline) {
    node.poll(100);
    for (const auto& p : node.connected_peers()) {
      if (submitted_to.insert(p).second) {
        (void)node.send_control(p, submit);
      }
    }
    if (!submitted_to.empty()) {
      if (auto c =
              tier::ledger::assemble_certificate(votes, committee, tx_hash)) {
        cert = std::move(c);
        break;
      }
    }
  }
  votes_out = votes.size();
  reached_out = submitted_to.size();
  if (!cert) {
    return std::nullopt;
  }

  const auto commit = tier::ledger::encode_transfer_commit(transfer, *cert);
  for (const auto& p : node.connected_peers()) {
    (void)node.send_control(p, commit);
  }
  const auto flush_until =
      std::chrono::steady_clock::now() + std::chrono::seconds(1);
  while (std::chrono::steady_clock::now() < flush_until) {
    node.poll(100);
  }
  return cert;
}

// Parse a list of "ip:port" validator addresses; nullopt (and a message) on the
// first bad one.
std::optional<std::vector<std::pair<std::string, std::uint16_t>>>
parse_validators(const std::vector<std::string>& addrs, const char* cmd) {
  std::vector<std::pair<std::string, std::uint16_t>> out;
  out.reserve(addrs.size());
  for (const auto& addr : addrs) {
    const auto hp = parse_ip_port(addr);
    if (!hp) {
      std::fprintf(stderr, "%s: bad --validator address %s\n", cmd,
                   addr.c_str());
      return std::nullopt;
    }
    out.push_back(*hp);
  }
  return out;
}

// tierctl pay --key <seed> --coin <genesis-index> --to <pubkey-hex>
//             --amount <n> [--fee <n>] --validator <ip:port> [--validator ...]
// The genesis (committee 0 + coins) is resolved by network, not passed in.
int cmd_pay(const std::vector<std::string_view>& args) {
  std::string key_file;
  std::string to_hex;
  std::vector<std::string> validators;
  std::optional<std::uint64_t> amount;
  std::uint64_t fee = 0;
  std::optional<std::uint64_t> coin_index;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto need = [&](std::string_view& dst) -> bool {
      if (i + 1 >= args.size()) {
        return false;
      }
      dst = args[++i];
      return true;
    };
    std::string_view v;
    if (args[i] == "--key") {
      if (!need(v)) return usage();
      key_file = std::string(v);
    } else if (args[i] == "--to") {
      if (!need(v)) return usage();
      to_hex = std::string(v);
    } else if (args[i] == "--validator") {
      if (!need(v)) return usage();
      validators.emplace_back(v);
    } else if (args[i] == "--amount") {
      if (!need(v)) return usage();
      amount = parse_u64(v);
      if (!amount) { std::fputs("pay: bad --amount\n", stderr); return 2; }
    } else if (args[i] == "--fee") {
      if (!need(v)) return usage();
      const auto f = parse_u64(v);
      if (!f) { std::fputs("pay: bad --fee\n", stderr); return 2; }
      fee = *f;
    } else if (args[i] == "--coin") {
      if (!need(v)) return usage();
      coin_index = parse_u64(v);
      if (!coin_index || *coin_index > 0xFFFF) {
        std::fputs("pay: bad --coin (genesis index 0..65535)\n", stderr);
        return 2;
      }
    } else {
      return usage();
    }
  }
  if (key_file.empty() || to_hex.empty() || !amount || !coin_index ||
      validators.empty()) {
    return usage();
  }

  const std::string network = [] {
    const char* const env = std::getenv("TIER_NETWORK");
    return (env != nullptr && *env != '\0')
               ? std::string(env)
               : std::string(tier::core::kDefaultNetwork);
  }();

  const auto genesis_path = tier::core::genesis_path_for(network);
  if (!genesis_path) {
    std::fprintf(stderr,
                 "pay: no genesis for network %s (set TIER_GENESIS)\n",
                 network.c_str());
    return 2;
  }
  std::string raw;
  {
    std::ifstream in(*genesis_path, std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "pay: cannot open genesis %s\n",
                   genesis_path->c_str());
      return 2;
    }
    raw.assign(std::istreambuf_iterator<char>(in),
               std::istreambuf_iterator<char>());
  }
  std::string gen_error;
  const auto gen = tier::ledger::load_genesis_json(raw, network, &gen_error);
  if (!gen) {
    std::fprintf(stderr, "pay: bad genesis %s: %s\n", genesis_path->c_str(),
                 gen_error.c_str());
    return 2;
  }
  if (*coin_index >= gen->outputs.size()) {
    std::fprintf(stderr, "pay: coin index %llu out of range (%zu genesis coins)\n",
                 static_cast<unsigned long long>(*coin_index),
                 gen->outputs.size());
    return 2;
  }
  const tier::codec::Output coin = gen->outputs[*coin_index];

  // The owner key (the coin's owner) from a 32-byte seed file.
  std::vector<tier::crypto::Byte> seed_bytes;
  {
    std::ifstream in(key_file, std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "pay: cannot open key file %s\n", key_file.c_str());
      return 2;
    }
    seed_bytes.assign(std::istreambuf_iterator<char>(in),
                      std::istreambuf_iterator<char>());
  }
  if (seed_bytes.size() != tier::crypto::kEd25519SeedSize) {
    std::fprintf(stderr, "pay: key file must be a %zu-byte Ed25519 seed\n",
                 static_cast<std::size_t>(tier::crypto::kEd25519SeedSize));
    return 2;
  }
  tier::crypto::NodeIdentity owner = tier::crypto::NodeIdentity::from_seed(
      tier::crypto::ByteSpan(seed_bytes.data(), seed_bytes.size()));

  const auto to_pub = parse_hex32(to_hex);
  if (!to_pub) {
    std::fputs("pay: --to must be a 64-hex Ed25519 public key\n", stderr);
    return 2;
  }
  const tier::ledger::Owner recipient{
      1, tier::crypto::sha256(
             tier::crypto::ByteSpan(to_pub->data(), to_pub->size()))};

  const auto transfer = tier::ledger::build_genesis_spend(
      gen->committee, owner.signer(), static_cast<std::uint16_t>(*coin_index),
      coin, recipient, *amount, fee);
  if (!transfer) {
    std::fputs("pay: cannot build transfer (check that the key owns the coin "
               "and amount+fee <= coin value)\n",
               stderr);
    return 2;
  }
  const auto parsed = parse_validators(validators, "pay");
  if (!parsed) {
    return 2;
  }
  std::size_t n_votes = 0;
  std::size_t n_reached = 0;
  const auto cert =
      submit_and_commit(network, gen->committee, *transfer, *parsed, n_votes,
                        n_reached);
  if (!cert) {
    std::fprintf(stderr,
                 "pay: no quorum - %zu vote(s) from %zu connected validator(s)\n",
                 n_votes, n_reached);
    return 1;
  }

  const tier::crypto::Digest256 tx_hash = tier::ledger::transfer_hash(*transfer);
  std::fputs("committed tx ", stdout);
  for (const auto b : tx_hash) {
    std::printf("%02x", static_cast<unsigned>(b));
  }
  std::printf("\n  %zu vote(s), %zu validator(s)\n", n_votes, n_reached);
  return 0;
}

// tierctl keygen <seed-out>
// Generate a fresh Ed25519 identity, write its 32-byte seed to <seed-out>
// (mode 0600), and print the 64-hex public key on stdout. The public key is
// what a committee member (the "key" field in genesis/<network>.json) and a
// payee address (pay --to) use; the seed file is what a validator loads as its
// node identity
// and what `pay --key` spends with. Offline: touches no tierd and no network.
// Generate a fresh Ed25519 identity, write its 32-byte seed to `path` (0600),
// and return its 64-hex public key. nullopt (with a diagnostic under `cmd`) on a
// write failure. Shared by `keygen` and `wallet id new`.
std::optional<std::string> create_identity_file(const std::string& path,
                                                const char* cmd) {
  const auto identity = tier::crypto::NodeIdentity::generate();
  const auto& seed = identity.seed();
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
      std::fprintf(stderr, "%s: cannot write %s\n", cmd, path.c_str());
      return std::nullopt;
    }
    out.write(reinterpret_cast<const char*>(seed.data()),
              static_cast<std::streamsize>(seed.size()));
    if (!out) {
      std::fprintf(stderr, "%s: write failed %s\n", cmd, path.c_str());
      return std::nullopt;
    }
  }
  std::error_code ec;
  std::filesystem::permissions(
      path,
      std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
      std::filesystem::perm_options::replace, ec);

  std::string hex;
  hex.reserve(64);
  char buf[3];
  for (const auto b : identity.public_key()) {
    std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(b));
    hex += buf;
  }
  return hex;
}

int cmd_keygen(const std::vector<std::string_view>& args) {
  if (args.size() != 1) {
    return usage();
  }
  const auto pub = create_identity_file(std::string(args[0]), "keygen");
  if (!pub) {
    return 2;
  }
  std::printf("%s\n", pub->c_str());
  return 0;
}

// tierctl genesis show <file> [--network <name>]
// Parse a genesis JSON file (genesis/<network>.json) and print its derived
// identity for inspection: network_id (computed from the content), the committee
// hash, member/coin counts, and each coin's genesis_index -> coin_id. There is
// no generator: a genesis file is authored by hand and committed to the repo as
// the single source of truth. Offline: touches no tierd and no network. With
// --network, the file's "network" field must match (same check tierd makes).
int cmd_genesis_show(const std::vector<std::string_view>& args) {
  std::string path;
  std::string network;  // empty = do not cross-check the "network" field
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--network") {
      if (i + 1 >= args.size()) return usage();
      network = std::string(args[++i]);
    } else if (path.empty() && !args[i].empty() && args[i][0] != '-') {
      path = std::string(args[i]);
    } else {
      return usage();
    }
  }
  if (path.empty()) {
    return usage();
  }

  std::string raw;
  {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "genesis show: cannot open %s\n", path.c_str());
      return 2;
    }
    raw.assign(std::istreambuf_iterator<char>(in),
               std::istreambuf_iterator<char>());
  }
  std::string err;
  const auto loaded = tier::ledger::load_genesis_json(raw, network, &err);
  if (!loaded) {
    std::fprintf(stderr, "genesis show: %s\n", err.c_str());
    return 2;
  }
  const tier::ledger::GenesisFile& gen = *loaded;

  const auto print_hex = [](const tier::crypto::Digest256& d) {
    for (const auto b : d) {
      std::printf("%02x", static_cast<unsigned>(b));
    }
  };
  std::printf("genesis %s\n  members=%zu modules=%zu coins=%zu\n  network_id=",
              path.c_str(), gen.committee.members.size(), gen.modules.size(),
              gen.outputs.size());
  print_hex(gen.committee.network_id);
  std::printf("\n  committee_hash=");
  print_hex(tier::codec::committee_version_hash(gen.committee));
  std::printf("\n");
  for (std::size_t i = 0; i < gen.modules.size(); ++i) {
    const auto& m = gen.modules[i];
    std::printf("  module[%zu] type=%u %u-of-%zu mda=", i,
                static_cast<unsigned>(m.type),
                static_cast<unsigned>(m.threshold), m.members.size());
    print_hex(m.mda);
    std::printf("\n");
  }
  for (std::size_t i = 0; i < gen.outputs.size(); ++i) {
    const auto coin_id = tier::codec::compute_coin_id(
        gen.committee.network_id, static_cast<std::uint16_t>(i));
    std::printf("  coin[%zu] amount=%llu asset=%u owner(kind=%u,id=", i,
                static_cast<unsigned long long>(gen.outputs[i].amount),
                gen.outputs[i].asset_id,
                static_cast<unsigned>(gen.outputs[i].owner.kind));
    print_hex(gen.outputs[i].owner.id);
    std::printf(") coin_id=");
    print_hex(coin_id);
    std::printf("\n");
  }
  return 0;
}

// ---- wallet: a persistent owned-object wallet (SQLite) ----

std::string hex_of(tier::crypto::ByteSpan b) {
  static const char* const hex = "0123456789abcdef";
  std::string out;
  out.reserve(b.size() * 2);
  for (const auto v : b) {
    out += hex[v >> 4];
    out += hex[v & 0x0F];
  }
  return out;
}

std::string current_network() {
  const char* const env = std::getenv("TIER_NETWORK");
  return (env != nullptr && *env != '\0')
             ? std::string(env)
             : std::string(tier::core::kDefaultNetwork);
}

// Resolve and parse the genesis (committee + coins) for a network. Prints a
// diagnostic prefixed with `cmd` on failure.
std::optional<tier::ledger::GenesisFile> load_genesis_for(
    const std::string& network, const char* cmd) {
  const auto genesis_path = tier::core::genesis_path_for(network);
  if (!genesis_path) {
    std::fprintf(stderr, "%s: no genesis for network %s (set TIER_GENESIS)\n",
                 cmd, network.c_str());
    return std::nullopt;
  }
  std::string raw;
  {
    std::ifstream in(*genesis_path, std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "%s: cannot open genesis %s\n", cmd,
                   genesis_path->c_str());
      return std::nullopt;
    }
    raw.assign(std::istreambuf_iterator<char>(in),
               std::istreambuf_iterator<char>());
  }
  std::string err;
  auto gen = tier::ledger::load_genesis_json(raw, network, &err);
  if (!gen) {
    std::fprintf(stderr, "%s: bad genesis: %s\n", cmd, err.c_str());
    return std::nullopt;
  }
  return gen;
}

// Load a 32-byte Ed25519 seed file into a node identity (the money key).
std::optional<tier::crypto::NodeIdentity> load_seed_identity(
    const std::string& key_file, const char* cmd) {
  std::vector<tier::crypto::Byte> seed;
  {
    std::ifstream in(key_file, std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "%s: cannot open key file %s\n", cmd,
                   key_file.c_str());
      return std::nullopt;
    }
    seed.assign(std::istreambuf_iterator<char>(in),
                std::istreambuf_iterator<char>());
  }
  if (seed.size() != tier::crypto::kEd25519SeedSize) {
    std::fprintf(stderr, "%s: key file must be a %zu-byte Ed25519 seed\n", cmd,
                 static_cast<std::size_t>(tier::crypto::kEd25519SeedSize));
    return std::nullopt;
  }
  return tier::crypto::NodeIdentity::from_seed(
      tier::crypto::ByteSpan(seed.data(), seed.size()));
}

// Open the wallet DB, bind it to the network, and ingest (idempotently) any
// genesis coins owned by owner_id. Returns the open store->
std::optional<tier::cli::WalletStore> open_wallet(
    const std::string& db_path, const std::string& network,
    const tier::ledger::GenesisFile& gen,
    const tier::crypto::Digest256& owner_id, const char* cmd) {
  auto store = tier::cli::WalletStore::open(db_path);
  if (!store) {
    std::fprintf(stderr, "%s: cannot open wallet %s\n", cmd, db_path.c_str());
    return std::nullopt;
  }
  if (!store->bind_network(network, hex_of(gen.committee.network_id))) {
    std::fprintf(stderr, "%s: wallet %s belongs to a different network\n", cmd,
                 db_path.c_str());
    return std::nullopt;
  }
  const std::string owner_hex = hex_of(owner_id);
  for (std::size_t i = 0; i < gen.outputs.size(); ++i) {
    const auto& out = gen.outputs[i];
    if (out.owner.kind != 1 || out.owner.id != owner_id) {
      continue;
    }
    tier::cli::WalletCoin c;
    c.coin_id = hex_of(tier::codec::compute_coin_id(
        gen.committee.network_id, static_cast<std::uint16_t>(i)));
    c.owner_id = owner_hex;
    c.asset_id = out.asset_id;
    c.amount = out.amount;
    c.source = 0;
    c.genesis_index = static_cast<std::uint16_t>(i);
    c.status = 0;
    store->add_coin(c);
  }
  return store;
}

// Parse "--key <f> --wallet <db>" plus optional extras shared by wallet reads.
struct WalletCommon {
  std::string key_file;
  std::string wallet_db;
};

bool parse_wallet_common(const std::vector<std::string_view>& args,
                         WalletCommon& common) {
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--key" && i + 1 < args.size()) {
      common.key_file = std::string(args[++i]);
    } else if (args[i] == "--wallet" && i + 1 < args.size()) {
      common.wallet_db = std::string(args[++i]);
    } else {
      return false;
    }
  }
  return !common.key_file.empty() && !common.wallet_db.empty();
}

// Load identity + genesis + open the (ingested) wallet. Shared prologue of the
// wallet commands. On success returns the store and sets owner_id.
std::optional<tier::cli::WalletStore> wallet_prologue(
    const std::string& key_file, const std::string& wallet_db, const char* cmd,
    tier::crypto::NodeIdentity& identity_out,
    tier::ledger::GenesisFile& gen_out, tier::crypto::Digest256& owner_id_out) {
  const std::string network = current_network();
  auto gen = load_genesis_for(network, cmd);
  if (!gen) {
    return std::nullopt;
  }
  auto identity = load_seed_identity(key_file, cmd);
  if (!identity) {
    return std::nullopt;
  }
  const auto owner_id = tier::crypto::sha256(identity->public_key());
  auto store = open_wallet(wallet_db, network, *gen, owner_id, cmd);
  if (!store) {
    return std::nullopt;
  }
  identity_out = std::move(*identity);
  gen_out = std::move(*gen);
  owner_id_out = owner_id;
  return store;
}

int cmd_wallet_balance(const std::vector<std::string_view>& args) {
  WalletCommon common;
  if (!parse_wallet_common(args, common)) {
    return usage();
  }
  tier::crypto::NodeIdentity identity = tier::crypto::NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  tier::crypto::Digest256 owner_id{};
  auto store = wallet_prologue(common.key_file, common.wallet_db,
                               "wallet balance", identity, gen, owner_id);
  if (!store) {
    return 2;
  }
  std::map<std::uint32_t, std::uint64_t> by_asset;
  for (const auto& c : store->spendable(hex_of(owner_id))) {
    by_asset[c.asset_id] += c.amount;
  }
  if (by_asset.empty()) {
    std::printf("no spendable coins\n");
    return 0;
  }
  for (const auto& [asset, total] : by_asset) {
    std::printf("asset %u: %llu\n", asset,
                static_cast<unsigned long long>(total));
  }
  return 0;
}

int cmd_wallet_list(const std::vector<std::string_view>& args) {
  WalletCommon common;
  if (!parse_wallet_common(args, common)) {
    return usage();
  }
  tier::crypto::NodeIdentity identity = tier::crypto::NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  tier::crypto::Digest256 owner_id{};
  auto store = wallet_prologue(common.key_file, common.wallet_db,
                               "wallet list", identity, gen, owner_id);
  if (!store) {
    return 2;
  }
  const char* const kStatus[] = {"spendable", "?", "spent"};
  for (const auto& c : store->coins()) {
    const char* st = c.status <= 2 ? kStatus[c.status] : "?";
    std::printf("%s  asset=%u amount=%llu %s %s\n", c.coin_id.c_str(),
                c.asset_id, static_cast<unsigned long long>(c.amount),
                c.source == 0 ? "genesis" : "tx", st);
  }
  return 0;
}

// Subscribe as from_user and watch for a delivery receipt for `target` up to
// `deadline`. Returns true if the receipt arrived. Best-effort.
bool await_receipt(const std::string& path, const tier::core::PeerId& from_user,
                   const std::array<std::uint8_t, tier::app::kMsgIdLen>& target,
                   std::chrono::seconds window) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return false;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() + 1 > sizeof(addr.sun_path)) {
    ::close(fd);
    return false;
  }
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return false;
  }
  const auto req = tier::core::encode_admin_subscribe(from_user);
  if (::send(fd, req.data(), req.size(), 0) !=
      static_cast<ssize_t>(req.size())) {
    ::close(fd);
    return false;
  }
  ::shutdown(fd, SHUT_WR);

  const auto deadline = std::chrono::steady_clock::now() + window;
  std::vector<std::uint8_t> buf;
  std::array<std::uint8_t, 4096> tmp{};
  bool got = false;
  while (!got && std::chrono::steady_clock::now() < deadline) {
    const ssize_t n = ::recv(fd, tmp.data(), tmp.size(), MSG_DONTWAIT);
    if (n > 0) {
      buf.insert(buf.end(), tmp.data(), tmp.data() + n);
    } else if (n == 0) {
      break;
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    for (;;) {
      if (buf.size() < 4) {
        break;
      }
      const std::uint32_t len = (static_cast<std::uint32_t>(buf[0]) << 24) |
                                (static_cast<std::uint32_t>(buf[1]) << 16) |
                                (static_cast<std::uint32_t>(buf[2]) << 8) |
                                static_cast<std::uint32_t>(buf[3]);
      if (buf.size() < 4 + len) {
        break;
      }
      const auto ev = tier::core::decode_admin_stream_event(
          std::span<const std::uint8_t>(buf.data() + 4, len));
      if (ev && ev->kind == tier::core::AdminStreamKind::receipt &&
          ev->receipt.msg_id == target) {
        got = true;
      }
      buf.erase(buf.begin(), buf.begin() + 4 + static_cast<std::ptrdiff_t>(len));
    }
  }
  ::close(fd);
  return got;
}

// Deliver a payment parcel to `to_id` on behalf of `from_user` over the admin
// socket, correlating the delivery receipt by `msg_id`. Returns true iff a
// receipt arrived within `window`. Best-effort: a false result means the parcel
// is undelivered (recipient offline), to be retried later from the outgoing
// queue.
bool deliver_parcel(const std::string& sock, const tier::core::PeerId& from_user,
                    const tier::crypto::Digest256& to_id,
                    const std::array<std::uint8_t, tier::app::kMsgIdLen>& msg_id,
                    const std::vector<std::uint8_t>& parcel,
                    std::chrono::seconds window) {
  tier::app::AppFrame frame;
  frame.type = tier::app::AppType::payment;
  frame.flags = tier::app::kFlagWantsReceipt;
  frame.msg_id = msg_id;
  frame.payload = parcel;
  const auto framed = tier::app::encode_app_frame(frame);
  if (framed.size() > tier::core::kMaxAdminMessageBytes) {
    std::fputs("deliver: parcel too large for a single message\n", stderr);
    return false;
  }
  constexpr std::uint8_t kHybrid = 2;
  const auto req = tier::core::encode_admin_send_as(
      from_user, to_id, kHybrid,
      std::span<const std::uint8_t>(framed.data(), framed.size()));
  std::vector<std::uint8_t> reply;
  const bool sent = query_bytes(sock, req, reply) &&
                    tier::core::decode_admin_send_as_reply(reply) ==
                        tier::core::SendStatus::accepted;
  if (!sent) {
    return false;
  }
  return await_receipt(sock, from_user, msg_id, window);
}

// tierctl wallet pay --key <seed> --wallet <db> --from-user <user-id>
//   --to <user-id> --amount <n> [--fee <n>] --validator <ip:port>... [--sock p]
// Spends a coin the wallet owns (auto-selected), commits it with the validators,
// records the change, and delivers the payment parcel to the recipient user over
// the messaging path. --to is the recipient's user id (= the coin owner id).
int cmd_wallet_pay(const std::string& sock,
                   const std::vector<std::string_view>& args) {
  std::string key_file;
  std::string wallet_db;
  std::string from_hex;
  std::string to_hex;
  std::optional<std::uint64_t> amount;
  std::uint64_t fee = 0;
  std::vector<std::string> validators;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto need = [&](std::string& dst) -> bool {
      if (i + 1 >= args.size()) return false;
      dst = std::string(args[++i]);
      return true;
    };
    if (args[i] == "--key") {
      if (!need(key_file)) return usage();
    } else if (args[i] == "--wallet") {
      if (!need(wallet_db)) return usage();
    } else if (args[i] == "--from-user") {
      if (!need(from_hex)) return usage();
    } else if (args[i] == "--to") {
      if (!need(to_hex)) return usage();
    } else if (args[i] == "--validator") {
      std::string v;
      if (!need(v)) return usage();
      validators.push_back(v);
    } else if (args[i] == "--amount") {
      std::string v;
      if (!need(v)) return usage();
      amount = parse_u64(v);
      if (!amount) { std::fputs("wallet pay: bad --amount\n", stderr); return 2; }
    } else if (args[i] == "--fee") {
      std::string v;
      if (!need(v)) return usage();
      const auto f = parse_u64(v);
      if (!f) { std::fputs("wallet pay: bad --fee\n", stderr); return 2; }
      fee = *f;
    } else {
      return usage();
    }
  }
  if (key_file.empty() || wallet_db.empty() || from_hex.empty() ||
      to_hex.empty() || !amount || validators.empty()) {
    return usage();
  }
  const auto from_user_opt = parse_peer_id(from_hex);
  const auto to_id_opt = parse_hex32(to_hex);
  if (!from_user_opt || !to_id_opt) {
    std::fputs("wallet pay: --from-user and --to must be 64-hex user ids\n",
               stderr);
    return 2;
  }
  // Bind the checked values so later use does not re-trip the optional-access
  // analysis across this long function.
  const tier::core::PeerId from_user = *from_user_opt;
  const tier::crypto::Digest256 to_id = *to_id_opt;

  tier::crypto::NodeIdentity identity = tier::crypto::NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  tier::crypto::Digest256 owner_id{};
  auto store = wallet_prologue(key_file, wallet_db, "wallet pay", identity, gen,
                               owner_id);
  if (!store) {
    return 2;
  }

  // Conservation check up front (amount + fee must not overflow).
  if (fee > std::numeric_limits<std::uint64_t>::max() - *amount) {
    std::fputs("wallet pay: amount + fee overflows\n", stderr);
    return 2;
  }
  const std::uint64_t need_total = *amount + fee;

  // Select one spendable coin that covers amount + fee (smallest-first).
  std::optional<tier::cli::WalletCoin> chosen;
  for (const auto& c : store->spendable(hex_of(owner_id))) {
    if (c.asset_id == 0 && c.amount >= need_total) {
      chosen = c;
      break;
    }
  }
  if (!chosen) {
    std::fprintf(stderr,
                 "wallet pay: no single spendable coin covers %llu (asset 0); "
                 "multi-input spends are not in v0\n",
                 static_cast<unsigned long long>(need_total));
    return 1;
  }

  const tier::ledger::Owner recipient{1, to_id};
  std::optional<tier::ledger::Transfer> transfer;
  if (chosen->source == 0) {
    const tier::codec::Output coin{
        tier::ledger::Owner{1, owner_id}, chosen->asset_id, chosen->amount};
    transfer = tier::ledger::build_genesis_spend(
        gen.committee, identity.signer(),
        chosen->genesis_index.value_or(0), coin, recipient, *amount, fee);
  } else {
    const auto parent = tier::ledger::decode_transfer_commit(
        tier::crypto::ByteSpan(chosen->proof.data(), chosen->proof.size()));
    if (!parent) {
      std::fputs("wallet pay: stored coin proof is corrupt\n", stderr);
      return 1;
    }
    transfer = tier::ledger::build_tx_spend(
        gen.committee, identity.signer(), parent->transfer.body, parent->cert,
        chosen->output_index.value_or(0), recipient, *amount, fee);
  }
  if (!transfer) {
    std::fputs("wallet pay: cannot build transfer\n", stderr);
    return 1;
  }

  const auto parsed = parse_validators(validators, "wallet pay");
  if (!parsed) {
    return 2;
  }
  std::size_t n_votes = 0;
  std::size_t n_reached = 0;
  const auto cert = submit_and_commit(current_network(), gen.committee,
                                      *transfer, *parsed, n_votes, n_reached);
  if (!cert) {
    std::fprintf(stderr,
                 "wallet pay: no quorum - %zu vote(s) from %zu validator(s)\n",
                 n_votes, n_reached);
    return 1;
  }

  const auto tx_hash = tier::ledger::transfer_hash(*transfer);
  const std::string tx_hex = hex_of(tx_hash);
  store->mark_spent(chosen->coin_id, tx_hex);

  // Record our own change outputs as new spendable coins, with the committed
  // parcel as their proof (the input proof a later spend will need).
  const auto parcel = tier::ledger::encode_transfer_commit(*transfer, *cert);
  for (const auto& owned :
       tier::ledger::scan_owned_outputs(transfer->body, owner_id)) {
    tier::cli::WalletCoin c;
    c.coin_id = hex_of(owned.coin_id);
    c.owner_id = hex_of(owner_id);
    c.asset_id = owned.output.asset_id;
    c.amount = owned.output.amount;
    c.source = 1;
    c.output_index = owned.output_index;
    c.proof = parcel;
    c.status = 0;
    store->add_coin(c);
  }

  // Deliver the parcel to the recipient over the messaging path. Record it in
  // the outgoing queue first so an undelivered parcel can be resent later
  // (wallet resend) once the recipient comes online.
  std::array<std::uint8_t, tier::app::kMsgIdLen> msg_id{};
  {
    std::random_device rd;
    for (auto& b : msg_id) {
      b = static_cast<std::uint8_t>(rd());
    }
  }
  tier::cli::OutgoingParcel op;
  op.msg_id = hex_of(msg_id);
  op.to_user = to_hex;
  op.parcel = parcel;
  op.ts = static_cast<std::int64_t>(std::time(nullptr));
  op.delivered = false;
  store->add_outgoing(op);
  const bool delivered =
      deliver_parcel(sock, from_user, to_id, msg_id, parcel,
                     std::chrono::seconds(5));
  if (delivered) {
    store->mark_delivered(op.msg_id);
  }

  std::printf("committed tx %s\n  %zu vote(s), %zu validator(s); delivery %s\n",
              tx_hex.c_str(), n_votes, n_reached,
              delivered ? "confirmed"
                        : "pending (recipient offline? run wallet resend "
                          "later to retry)");
  return 0;
}

// tierctl wallet receive --key <seed> --wallet <db> --user <user-id> [--sock p]
// Subscribe as the local user and ingest payment parcels addressed to it: verify
// the certificate, record the owned coins, and acknowledge. Runs until the
// daemon closes or the process is stopped.
int cmd_wallet_receive(const std::string& sock,
                       const std::vector<std::string_view>& args) {
  std::string key_file;
  std::string wallet_db;
  std::string user_hex;
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--key" && i + 1 < args.size()) {
      key_file = std::string(args[++i]);
    } else if (args[i] == "--wallet" && i + 1 < args.size()) {
      wallet_db = std::string(args[++i]);
    } else if (args[i] == "--user" && i + 1 < args.size()) {
      user_hex = std::string(args[++i]);
    } else {
      return usage();
    }
  }
  if (key_file.empty() || wallet_db.empty() || user_hex.empty()) {
    return usage();
  }
  const auto user_opt = parse_peer_id(user_hex);
  if (!user_opt) {
    std::fputs("wallet receive: --user must be a 64-hex user id\n", stderr);
    return 2;
  }
  const tier::core::PeerId user = *user_opt;

  tier::crypto::NodeIdentity identity = tier::crypto::NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  tier::crypto::Digest256 owner_id{};
  auto store_opt = wallet_prologue(key_file, wallet_db, "wallet receive",
                                   identity, gen, owner_id);
  if (!store_opt) {
    return 2;
  }
  // Bind past the optional checks so the long receive loop below does not
  // re-trip the optional-access analysis.
  tier::cli::WalletStore& store = *store_opt;
  const auto committee_hash =
      tier::codec::committee_version_hash(gen.committee);

  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    std::perror("socket");
    return 1;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (sock.size() + 1 > sizeof(addr.sun_path)) {
    std::fprintf(stderr, "socket path too long\n");
    ::close(fd);
    return 1;
  }
  std::memcpy(addr.sun_path, sock.c_str(), sock.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    std::fprintf(stderr, "cannot connect to tierd at %s: %s\n", sock.c_str(),
                 std::strerror(errno));
    ::close(fd);
    return 1;
  }
  const auto req = tier::core::encode_admin_subscribe(user);
  if (::send(fd, req.data(), req.size(), 0) !=
      static_cast<ssize_t>(req.size())) {
    std::perror("send");
    ::close(fd);
    return 1;
  }
  ::shutdown(fd, SHUT_WR);
  std::printf("receiving for user %s\n", short_id(user).c_str());
  std::fflush(stdout);

  std::vector<std::uint8_t> buf;
  std::array<std::uint8_t, 4096> tmp{};
  for (;;) {
    const ssize_t n = ::recv(fd, tmp.data(), tmp.size(), 0);
    if (n < 0) {
      std::perror("recv");
      ::close(fd);
      return 1;
    }
    if (n == 0) {
      break;
    }
    buf.insert(buf.end(), tmp.data(), tmp.data() + n);
    for (;;) {
      if (buf.size() < 4) {
        break;
      }
      const std::uint32_t len = (static_cast<std::uint32_t>(buf[0]) << 24) |
                                (static_cast<std::uint32_t>(buf[1]) << 16) |
                                (static_cast<std::uint32_t>(buf[2]) << 8) |
                                static_cast<std::uint32_t>(buf[3]);
      if (buf.size() < 4 + len) {
        break;
      }
      const auto ev = tier::core::decode_admin_stream_event(
          std::span<const std::uint8_t>(buf.data() + 4, len));
      if (ev && ev->kind == tier::core::AdminStreamKind::message &&
          ev->message.type ==
              static_cast<std::uint16_t>(tier::app::AppType::payment)) {
        const tier::core::AdminStreamMessage& msg = ev->message;
        const auto parcel = tier::ledger::decode_transfer_commit(
            tier::crypto::ByteSpan(msg.payload.data(), msg.payload.size()));
        bool ingested = false;
        if (parcel &&
            parcel->transfer.body.network_id == gen.committee.network_id &&
            parcel->cert.committee_hash == committee_hash &&
            parcel->cert.tx_hash ==
                tier::ledger::transfer_hash(parcel->transfer) &&
            tier::ledger::verify_certificate(parcel->cert, gen.committee)) {
          const auto received = tier::ledger::encode_transfer_commit(
              parcel->transfer, parcel->cert);
          for (const auto& owned : tier::ledger::scan_owned_outputs(
                   parcel->transfer.body, owner_id)) {
            tier::cli::WalletCoin c;
            c.coin_id = hex_of(owned.coin_id);
            c.owner_id = hex_of(owner_id);
            c.asset_id = owned.output.asset_id;
            c.amount = owned.output.amount;
            c.source = 1;
            c.output_index = owned.output_index;
            c.proof = received;
            c.status = 0;
            store.add_coin(c);
            ingested = true;
            std::printf("received coin %s amount=%llu\n", c.coin_id.c_str(),
                        static_cast<unsigned long long>(c.amount));
          }
        }
        if (ingested) {
          stream_ack(sock, user, msg.sender_user, msg.suite, msg.msg_id);
        }
        std::fflush(stdout);
      }
      buf.erase(buf.begin(), buf.begin() + 4 + static_cast<std::ptrdiff_t>(len));
    }
  }
  ::close(fd);
  return 0;
}

// tierctl wallet resend --key <seed> --wallet <db> [--sock <path>]
// Re-deliver every payment parcel still pending in the outgoing queue (the
// recipient was offline when it was paid). A delivery receipt marks the parcel
// delivered. In v0 the sender's user id equals its coin-owner id, so from_user
// is the wallet owner id and no --from-user is needed.
int cmd_wallet_resend(const std::string& sock,
                      const std::vector<std::string_view>& args) {
  WalletCommon common;
  if (!parse_wallet_common(args, common)) {
    return usage();
  }
  tier::crypto::NodeIdentity identity = tier::crypto::NodeIdentity::generate();
  tier::ledger::GenesisFile gen;
  tier::crypto::Digest256 owner_id{};
  auto store = wallet_prologue(common.key_file, common.wallet_db,
                               "wallet resend", identity, gen, owner_id);
  if (!store) {
    return 2;
  }
  const tier::core::PeerId from_user = owner_id;
  const auto pending = store->pending_outgoing();
  if (pending.empty()) {
    std::printf("no pending parcels\n");
    return 0;
  }
  std::size_t delivered_count = 0;
  for (const auto& op : pending) {
    const auto to_id_opt = parse_hex32(op.to_user);
    const auto msg_id_opt = parse_msg_id(op.msg_id);
    if (!to_id_opt || !msg_id_opt) {
      std::fprintf(stderr, "wallet resend: skipping malformed parcel %s\n",
                   op.msg_id.c_str());
      continue;
    }
    const tier::crypto::Digest256 to_id = *to_id_opt;
    const std::array<std::uint8_t, tier::app::kMsgIdLen> msg_id = *msg_id_opt;
    const bool delivered = deliver_parcel(sock, from_user, to_id, msg_id,
                                          op.parcel, std::chrono::seconds(5));
    if (delivered) {
      store->mark_delivered(op.msg_id);
      ++delivered_count;
    }
    std::printf("parcel %s -> %s: %s\n", op.msg_id.c_str(), op.to_user.c_str(),
                delivered ? "delivered" : "still pending");
  }
  std::printf("resend: %zu delivered, %zu still pending\n", delivered_count,
              pending.size() - delivered_count);
  return 0;
}

// tierctl wallet id new <label> --wallet <db> [--seed-out <file>]
//                    ls  --wallet <db>
//                    rm  <label> --wallet <db>
//                    use <label> --wallet <db>
// The keyring of money/signing identities. `new` generates a key, writes its
// seed to a 0600 file (default "<label>.key"), and records label+pubkey+path (no
// secret in the DB). `use` sets the default signer. Offline; no tierd.
int cmd_wallet_id(const std::vector<std::string_view>& args) {
  if (args.empty()) {
    return usage();
  }
  const std::string_view op = args[0];
  std::string wallet_db;
  std::string seed_out;
  std::vector<std::string_view> pos;
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] == "--wallet" && i + 1 < args.size()) {
      wallet_db = std::string(args[++i]);
    } else if (args[i] == "--seed-out" && i + 1 < args.size()) {
      seed_out = std::string(args[++i]);
    } else if (!args[i].empty() && args[i].front() != '-') {
      pos.push_back(args[i]);
    } else {
      return usage();
    }
  }
  if (wallet_db.empty()) {
    return usage();
  }
  auto store = tier::cli::WalletStore::open(wallet_db);
  if (!store) {
    std::fprintf(stderr, "wallet id: cannot open wallet %s\n",
                 wallet_db.c_str());
    return 2;
  }

  if (op == "new") {
    if (pos.size() != 1) {
      return usage();
    }
    const std::string label(pos[0]);
    if (store->identity(label)) {
      std::fprintf(stderr, "wallet id: label '%s' already exists\n",
                   label.c_str());
      return 2;
    }
    const std::string path = seed_out.empty() ? (label + ".key") : seed_out;
    const auto pub = create_identity_file(path, "wallet id new");
    if (!pub) {
      return 2;
    }
    tier::cli::WalletIdentity id;
    id.label = label;
    id.pubkey = *pub;
    id.seed_path = path;
    id.created_at = static_cast<std::int64_t>(std::time(nullptr));
    if (!store->add_identity(id)) {
      std::fprintf(stderr, "wallet id: could not record identity '%s'\n",
                   label.c_str());
      return 2;
    }
    std::printf("%s  %s  %s\n", id.label.c_str(), id.pubkey.c_str(),
                id.seed_path.c_str());
    return 0;
  }
  if (op == "ls") {
    if (!pos.empty()) {
      return usage();
    }
    const auto ids = store->identities();
    const auto active = store->active_identity();
    std::printf("%zu identity(ies)\n", ids.size());
    for (const auto& id : ids) {
      const bool is_active = active == id.label;  // optional==value: false if empty
      std::printf("%s%s  %s  %s\n", is_active ? "* " : "  ", id.label.c_str(),
                  id.pubkey.c_str(), id.seed_path.c_str());
    }
    return 0;
  }
  if (op == "rm") {
    if (pos.size() != 1) {
      return usage();
    }
    const std::string label(pos[0]);
    const bool existed = store->remove_identity(label);
    std::printf("%s %s\n", existed ? "removed" : "no such identity",
                label.c_str());
    return existed ? 0 : 2;
  }
  if (op == "use") {
    if (pos.size() != 1) {
      return usage();
    }
    const std::string label(pos[0]);
    if (!store->set_active_identity(label)) {
      std::fprintf(stderr, "wallet id: no such identity '%s'\n", label.c_str());
      return 2;
    }
    std::printf("active identity: %s\n", label.c_str());
    return 0;
  }
  return usage();
}

std::string hex32(const std::array<tier::crypto::Byte, 32>& b) {
  static const char* const hx = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (const auto x : b) {
    out += hx[x >> 4];
    out += hx[x & 0x0F];
  }
  return out;
}

// Resolve a --member argument to a 64-hex pubkey: a 64-hex literal passes
// through; anything else is looked up as a keyring label. nullopt (with a
// message) if a label is unknown or the literal is malformed.
std::optional<std::string> resolve_member(const std::string& arg,
                                          tier::cli::WalletStore& store) {
  if (arg.size() == 64 && parse_hex32(arg)) {
    std::string lower;
    lower.reserve(64);
    for (const char c : arg) {
      lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return lower;
  }
  if (const auto id = store.identity(arg)) {
    return id->pubkey;
  }
  std::fprintf(stderr, "multisig: member '%s' is not a 64-hex key or a known "
                       "keyring label\n",
               arg.c_str());
  return std::nullopt;
}

// Send pre-framed control bytes to each validator, fire-and-forget (approvals
// enter consensus; there is no synchronous reply). Returns how many validators
// we managed to connect to. Mirrors submit_and_commit's transport.
std::size_t submit_control(
    const std::string& network, const std::vector<tier::crypto::Byte>& frame,
    const std::vector<std::pair<std::string, std::uint16_t>>& validators) {
  tier::net::Node node(tier::crypto::NodeIdentity::generate(),
                       tier::core::role_bit(tier::core::Role::client), "::", 0,
                       {}, network, {});
  for (const auto& hp : validators) {
    node.connect(hp.first, hp.second);
  }
  std::set<tier::core::PeerId> sent;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < deadline) {
    node.poll(100);
    for (const auto& p : node.connected_peers()) {
      if (sent.insert(p).second) {
        (void)node.send_control(
            p, std::span<const tier::crypto::Byte>(frame.data(), frame.size()));
      }
    }
    if (sent.size() >= validators.size()) {
      break;
    }
  }
  // Give the sends a moment to flush before the node tears down.
  const auto flush_until =
      std::chrono::steady_clock::now() + std::chrono::seconds(1);
  while (std::chrono::steady_clock::now() < flush_until) {
    node.poll(100);
  }
  return sent.size();
}

// Wrap an encoded multisig request as a shard_message/kSubmit control frame.
// The envelope is [ControlType::shard_message][kind][payload]; kind 2 = submit
// (a client request for the shard leader). Mirrors ShardService::Kind::kSubmit.
std::vector<tier::crypto::Byte> frame_shard_submit(
    const std::vector<tier::crypto::Byte>& request) {
  constexpr tier::crypto::Byte kSubmit = 2;
  std::vector<tier::crypto::Byte> frame;
  frame.reserve(request.size() + 2);
  frame.push_back(
      static_cast<tier::crypto::Byte>(tier::core::ControlType::shard_message));
  frame.push_back(kSubmit);
  frame.insert(frame.end(), request.begin(), request.end());
  return frame;
}

// tierctl wallet multisig create --label <name> --threshold <n>
//                    --member <label|64hex> [--member ...] --wallet <db>
//                 ls --wallet <db>
//                 approve --multisig <label> --tx <64hex> (--key <f>|--signer <label>)
//                    --wallet <db> --validator <ip:port>...
//                 set-config --multisig <label> --threshold <n> --member <...>...
//                    [--epoch <n>] (--key <f>|--signer <label>) --wallet <db>
//                    --validator <ip:port>...
int cmd_wallet_multisig(const std::string& /*sock*/,
                        const std::vector<std::string_view>& args) {
  if (args.empty()) {
    return usage();
  }
  const std::string_view op = args[0];

  // Shared flag parsing.
  std::string wallet_db;
  std::string label;        // create: instance label
  std::string ms_label;     // approve/set-config: which instance
  std::string key_file;     // signer seed file
  std::string signer_label;  // or signer by keyring label
  std::string tx_hex;       // approve: the tx_hash
  std::uint64_t threshold = 0;
  std::uint64_t epoch = 0;
  std::vector<std::string> member_args;
  std::vector<std::string> validators;
  const auto need = [&](std::size_t& i, std::string& dst) -> bool {
    if (i + 1 >= args.size()) {
      return false;
    }
    dst = std::string(args[++i]);
    return true;
  };
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] == "--wallet") {
      if (!need(i, wallet_db)) return usage();
    } else if (args[i] == "--label") {
      if (!need(i, label)) return usage();
    } else if (args[i] == "--multisig") {
      if (!need(i, ms_label)) return usage();
    } else if (args[i] == "--key") {
      if (!need(i, key_file)) return usage();
    } else if (args[i] == "--signer") {
      if (!need(i, signer_label)) return usage();
    } else if (args[i] == "--tx") {
      if (!need(i, tx_hex)) return usage();
    } else if (args[i] == "--threshold") {
      std::string v;
      if (!need(i, v)) return usage();
      threshold = std::strtoull(v.c_str(), nullptr, 10);
    } else if (args[i] == "--epoch") {
      std::string v;
      if (!need(i, v)) return usage();
      epoch = std::strtoull(v.c_str(), nullptr, 10);
    } else if (args[i] == "--member") {
      std::string v;
      if (!need(i, v)) return usage();
      member_args.push_back(v);
    } else if (args[i] == "--validator") {
      std::string v;
      if (!need(i, v)) return usage();
      validators.push_back(v);
    } else {
      return usage();
    }
  }
  if (wallet_db.empty()) {
    return usage();
  }
  auto store_opt = tier::cli::WalletStore::open(wallet_db);
  if (!store_opt) {
    std::fprintf(stderr, "multisig: cannot open wallet %s\n", wallet_db.c_str());
    return 2;
  }
  tier::cli::WalletStore& store = *store_opt;

  namespace ms = tier::modules::multisig;

  if (op == "create") {
    if (label.empty() || member_args.empty() || threshold == 0 ||
        threshold > member_args.size() ||
        member_args.size() > ms::kMaxMembers) {
      std::fprintf(stderr, "multisig create: need --label, 1..64 --member and "
                           "--threshold in 1..members\n");
      return 2;
    }
    if (store.multisig(label)) {
      std::fprintf(stderr, "multisig create: label '%s' already exists\n",
                   label.c_str());
      return 2;
    }
    std::vector<std::string> members;
    members.reserve(member_args.size());
    for (const auto& m : member_args) {
      const auto pk = resolve_member(m, store);
      if (!pk) {
        return 2;
      }
      members.push_back(*pk);
    }
    // A fresh random 32 bytes (CSPRNG via Ed25519 keygen) as the opaque MDA salt.
    const auto salt = tier::crypto::NodeIdentity::generate().seed();
    std::array<tier::crypto::Byte, 32> salt32{};
    std::copy(salt.begin(), salt.end(), salt32.begin());
    const auto mda = tier::codec::compute_module_address(
        ms::kType, tier::codec::ByteSpan(salt32.data(), salt32.size()));
    std::array<tier::crypto::Byte, 32> mda32{};
    std::copy(mda.begin(), mda.end(), mda32.begin());

    tier::cli::WalletMultisig inst;
    inst.label = label;
    inst.salt = hex32(salt32);
    inst.threshold = static_cast<std::uint16_t>(threshold);
    inst.members = members;
    inst.mda = hex32(mda32);
    if (!store.add_multisig(inst)) {
      std::fprintf(stderr, "multisig create: could not record instance\n");
      return 2;
    }
    std::printf("multisig '%s' created\n", label.c_str());
    std::printf("  MDA (owner id): %s\n", inst.mda.c_str());
    std::printf("  threshold: %u of %zu\n", static_cast<unsigned>(threshold),
                members.size());
    // Ready-to-paste genesis modules[] entry (its MDA owns the emission coin).
    std::printf("\n  genesis modules[] entry:\n");
    std::printf("    { \"type\": %u, \"salt\": \"%s\", \"threshold\": %u,\n",
                static_cast<unsigned>(ms::kType), inst.salt.c_str(),
                static_cast<unsigned>(threshold));
    std::printf("      \"members\": [");
    for (std::size_t i = 0; i < members.size(); ++i) {
      std::printf("%s\"%s\"", i == 0 ? "" : ", ", members[i].c_str());
    }
    std::printf("] }\n");
    std::printf(
        "  a coin owned by it: { \"module\": <index>, \"asset\": 0, "
        "\"amount\": <n> }\n");
    return 0;
  }

  if (op == "ls") {
    const auto all = store.multisigs();
    std::printf("%zu multisig(s)\n", all.size());
    for (const auto& m : all) {
      std::printf("  %s  mda=%s  %u-of-%zu\n", m.label.c_str(), m.mda.c_str(),
                  static_cast<unsigned>(m.threshold), m.members.size());
    }
    return 0;
  }

  if (op == "approve" || op == "set-config") {
    const auto inst_opt = store.multisig(ms_label);
    if (!inst_opt) {
      std::fprintf(stderr, "multisig: no instance '%s' in this wallet\n",
                   ms_label.c_str());
      return 2;
    }
    const tier::cli::WalletMultisig& inst = *inst_opt;
    // Resolve the signer: --key <file> or --signer <keyring-label>.
    std::string seed_path = key_file;
    if (seed_path.empty() && !signer_label.empty()) {
      const auto id = store.identity(signer_label);
      if (!id) {
        std::fprintf(stderr, "multisig: no keyring identity '%s'\n",
                     signer_label.c_str());
        return 2;
      }
      seed_path = id->seed_path;
    }
    if (seed_path.empty()) {
      std::fprintf(stderr, "multisig: need --key <file> or --signer <label>\n");
      return 2;
    }
    const auto signer_opt = load_seed_identity(seed_path, "multisig");
    if (!signer_opt) {
      return 2;
    }
    const tier::crypto::NodeIdentity& signer = *signer_opt;
    // The signer must be a current member; its index is its position in the set.
    std::array<tier::crypto::Byte, 32> signer_pub{};
    std::copy(signer.public_key().begin(), signer.public_key().end(),
              signer_pub.begin());
    const std::string signer_hex = hex32(signer_pub);
    bool is_member = false;
    std::uint16_t midx = 0;
    for (std::size_t i = 0; i < inst.members.size(); ++i) {
      if (inst.members[i] == signer_hex) {
        midx = static_cast<std::uint16_t>(i);
        is_member = true;
        break;
      }
    }
    if (!is_member) {
      std::fprintf(stderr, "multisig: the signer is not a member of '%s'\n",
                   ms_label.c_str());
      return 2;
    }

    std::vector<tier::crypto::Byte> request;
    if (op == "approve") {
      const auto tx = parse_hex32(tx_hex);
      if (!tx) {
        std::fprintf(stderr, "multisig approve: --tx must be 64 hex chars\n");
        return 2;
      }
      const auto& tx_bytes = *tx;
      tier::crypto::Digest256 tx_digest{};
      std::copy(tx_bytes.begin(), tx_bytes.end(), tx_digest.begin());
      const auto sig = signer.signer().sign(
          tier::codec::ByteSpan(tx_digest.data(), tx_digest.size()));
      request = ms::encode_spend_approve(
          tx_digest, midx, tier::codec::ByteSpan(sig.data(), sig.size()));
    } else {  // set-config
      if (member_args.empty() || threshold == 0 ||
          threshold > member_args.size() ||
          member_args.size() > ms::kMaxMembers) {
        std::fprintf(stderr, "multisig set-config: need 1..64 --member and "
                             "--threshold in 1..members\n");
        return 2;
      }
      std::vector<tier::crypto::Ed25519PublicKey> new_members;
      new_members.reserve(member_args.size());
      for (const auto& m : member_args) {
        const auto pk = resolve_member(m, store);
        if (!pk) {
          return 2;
        }
        const auto b = parse_hex32(*pk);
        if (!b) {
          std::fprintf(stderr, "multisig set-config: bad member key\n");
          return 2;
        }
        tier::crypto::Ed25519PublicKey k{};
        std::copy(b->begin(), b->end(), k.begin());
        new_members.push_back(k);
      }
      const auto payload = ms::encode_set_config_payload(
          epoch, static_cast<std::uint16_t>(threshold), new_members);
      const auto digest =
          ms::set_config_digest(tier::codec::ByteSpan(payload.data(), payload.size()));
      const auto sig = signer.signer().sign(
          tier::codec::ByteSpan(digest.data(), digest.size()));
      request = ms::encode_set_config_approve(
          tier::codec::ByteSpan(payload.data(), payload.size()), midx,
          tier::codec::ByteSpan(sig.data(), sig.size()));
    }

    const auto parsed = parse_validators(validators, "multisig");
    if (!parsed || parsed->empty()) {
      std::fprintf(stderr, "multisig: need at least one --validator <ip:port>\n");
      return 2;
    }
    const auto& validator_list = *parsed;
    const std::string network = current_network();
    const auto frame = frame_shard_submit(request);
    const std::size_t reached = submit_control(network, frame, validator_list);
    std::printf("multisig %s: submitted as member %u to %zu validator(s)\n",
                std::string(op).c_str(), static_cast<unsigned>(midx), reached);
    std::printf("  (fire-and-forget: it takes effect once the shard folds "
                ">= threshold approvals; verify with the shard/validator)\n");
    return reached > 0 ? 0 : 2;
  }

  return usage();
}

// tierctl wallet multisig-send --coin <genesis-index> --to <64hex>
//     --amount <n> [--fee <n>] [--out <file>] [--submit --validator <ip:port>...]
// Builds a keyless spend of a module(MDA)-owned genesis coin and prints its
// tx_hash so the signers can approve it (wallet multisig approve --tx <tx_hash>).
// The spend only commits once the shard has folded >= threshold approvals; --out
// writes the encoded transfer for a later submit, --submit pushes it now.
int cmd_wallet_multisig_send(const std::vector<std::string_view>& args) {
  std::uint64_t coin_index = 0;
  bool have_coin = false;
  std::string to_hex;
  std::uint64_t amount = 0;
  std::uint64_t fee = 0;
  std::string out_file;
  bool do_submit = false;
  std::vector<std::string> validators;
  const auto take = [&](std::size_t& i, std::string& dst) -> bool {
    if (i + 1 >= args.size()) {
      return false;
    }
    dst = std::string(args[++i]);
    return true;
  };
  for (std::size_t i = 0; i < args.size(); ++i) {
    std::string v;
    if (args[i] == "--coin") {
      if (!take(i, v)) return usage();
      coin_index = std::strtoull(v.c_str(), nullptr, 10);
      have_coin = true;
    } else if (args[i] == "--to") {
      if (!take(i, to_hex)) return usage();
    } else if (args[i] == "--amount") {
      if (!take(i, v)) return usage();
      amount = std::strtoull(v.c_str(), nullptr, 10);
    } else if (args[i] == "--fee") {
      if (!take(i, v)) return usage();
      fee = std::strtoull(v.c_str(), nullptr, 10);
    } else if (args[i] == "--out") {
      if (!take(i, out_file)) return usage();
    } else if (args[i] == "--submit") {
      do_submit = true;
    } else if (args[i] == "--validator") {
      if (!take(i, v)) return usage();
      validators.push_back(v);
    } else {
      return usage();
    }
  }
  if (!have_coin || to_hex.empty() || amount == 0) {
    std::fprintf(stderr,
                 "multisig-send: need --coin <genesis-index>, --to <64hex> and "
                 "--amount <n>\n");
    return 2;
  }
  const auto to = parse_hex32(to_hex);
  if (!to) {
    std::fprintf(stderr, "multisig-send: --to must be 64 hex chars\n");
    return 2;
  }
  tier::crypto::Digest256 to_id{};
  std::copy(to->begin(), to->end(), to_id.begin());

  const std::string network = current_network();
  const auto gen = load_genesis_for(network, "multisig-send");
  if (!gen) {
    return 2;
  }
  if (coin_index >= gen->outputs.size()) {
    std::fprintf(stderr, "multisig-send: coin index %llu out of range (%zu)\n",
                 static_cast<unsigned long long>(coin_index),
                 gen->outputs.size());
    return 2;
  }
  const tier::codec::Output coin = gen->outputs[coin_index];
  if (coin.owner.kind != tier::codec::kOwnerKindModule) {
    std::fprintf(stderr,
                 "multisig-send: coin %llu is not module-owned (kind=%u); use "
                 "wallet pay for key-owned coins\n",
                 static_cast<unsigned long long>(coin_index),
                 static_cast<unsigned>(coin.owner.kind));
    return 2;
  }

  const tier::ledger::Owner recipient{1, to_id};
  const auto transfer = tier::ledger::build_genesis_module_spend(
      gen->committee, static_cast<std::uint16_t>(coin_index), coin, recipient,
      amount, fee);
  if (!transfer) {
    std::fprintf(stderr,
                 "multisig-send: cannot build spend (amount+fee exceeds the "
                 "coin, or bad owner)\n");
    return 2;
  }
  const auto tx_hash = tier::ledger::transfer_hash(*transfer);
  const std::string tx_hex = hex_of(
      tier::crypto::ByteSpan(tx_hash.data(), tx_hash.size()));
  std::printf("multisig-send: built spend of coin %llu\n",
              static_cast<unsigned long long>(coin_index));
  std::printf("  tx_hash: %s\n", tx_hex.c_str());
  std::printf("  signers approve with: wallet multisig approve --multisig "
              "<label> --tx %s --signer <label> --validator <ip:port>...\n",
              tx_hex.c_str());

  const auto encoded = tier::ledger::encode_transfer(*transfer);
  if (!out_file.empty()) {
    std::ofstream out(out_file, std::ios::binary);
    if (!out) {
      std::fprintf(stderr, "multisig-send: cannot write %s\n", out_file.c_str());
      return 2;
    }
    out.write(reinterpret_cast<const char*>(encoded.data()),
              static_cast<std::streamsize>(encoded.size()));
    std::printf("  transfer written to %s (%zu bytes)\n", out_file.c_str(),
                encoded.size());
  }

  if (!do_submit) {
    std::printf("  (not submitted; re-run with --submit --validator ... after "
                ">= threshold approvals are committed)\n");
    return 0;
  }
  const auto parsed = parse_validators(validators, "multisig-send");
  if (!parsed || parsed->empty()) {
    std::fprintf(stderr, "multisig-send: --submit needs --validator <ip:port>\n");
    return 2;
  }
  std::size_t n_votes = 0;
  std::size_t n_reached = 0;
  const auto cert = submit_and_commit(network, gen->committee, *transfer,
                                      *parsed, n_votes, n_reached);
  if (!cert) {
    std::fprintf(stderr,
                 "multisig-send: no quorum - %zu vote(s) from %zu validator(s) "
                 "(are >= threshold approvals committed on the shard?)\n",
                 n_votes, n_reached);
    return 1;
  }
  std::printf("multisig-send: committed (%zu vote(s) from %zu validator(s))\n",
              n_votes, n_reached);
  return 0;
}

int cmd_wallet(const std::string& sock,
               const std::vector<std::string_view>& args) {
  if (args.empty()) {
    return usage();
  }
  const std::string_view sub = args[0];
  const std::vector<std::string_view> rest(args.begin() + 1, args.end());
  if (sub == "id") {
    return cmd_wallet_id(rest);
  }
  if (sub == "multisig") {
    return cmd_wallet_multisig(sock, rest);
  }
  if (sub == "multisig-send") {
    return cmd_wallet_multisig_send(rest);
  }
  if (sub == "balance") {
    return cmd_wallet_balance(rest);
  }
  if (sub == "list") {
    return cmd_wallet_list(rest);
  }
  if (sub == "pay") {
    return cmd_wallet_pay(sock, rest);
  }
  if (sub == "receive") {
    return cmd_wallet_receive(sock, rest);
  }
  if (sub == "resend") {
    return cmd_wallet_resend(sock, rest);
  }
  return usage();
}

// --- backup / restore ---------------------------------------------------------

// A passphrase from TIER_BACKUP_PASSPHRASE or the terminal (echo off).
std::optional<std::string> backup_passphrase(bool confirm) {
  if (const char* const env = std::getenv("TIER_BACKUP_PASSPHRASE");
      env != nullptr) {
    return std::string(env);
  }
  const auto ask = [](const char* prompt) -> std::optional<std::string> {
    std::FILE* tty = std::fopen("/dev/tty", "r+");
    if (tty == nullptr) {
      return std::nullopt;
    }
    const int fd = ::fileno(tty);
    termios old{};
    const bool have = ::tcgetattr(fd, &old) == 0;
    if (have) {
      termios quiet = old;
      quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
      (void)::tcsetattr(fd, TCSAFLUSH, &quiet);
    }
    std::fputs(prompt, tty);
    std::fflush(tty);
    std::string line;
    int c = 0;
    while ((c = std::fgetc(tty)) != EOF && c != '\n') {
      line.push_back(static_cast<char>(c));
    }
    if (have) {
      (void)::tcsetattr(fd, TCSAFLUSH, &old);
    }
    std::fputs("\n", tty);
    std::fclose(tty);
    return line;
  };
  auto first = ask("Backup passphrase: ");
  if (!first) {
    std::fputs("tierctl: no terminal for the passphrase (set "
               "TIER_BACKUP_PASSPHRASE, or --no-encrypt)\n",
               stderr);
    return std::nullopt;
  }
  if (confirm) {
    if (first->size() < 8) {
      std::fputs("tierctl: use a passphrase of at least 8 characters\n", stderr);
      return std::nullopt;
    }
    const auto again = ask("Repeat passphrase: ");
    if (!again || *again != *first) {
      std::fputs("tierctl: passphrases do not match\n", stderr);
      return std::nullopt;
    }
  }
  return first;
}

std::string this_host() {
  std::array<char, 256> name{};
  if (::gethostname(name.data(), name.size() - 1) != 0) {
    return "unknown";
  }
  return name.data();
}

// tierd answers on its admin socket = it is running.
bool node_running(const std::string& sock_path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return false;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (sock_path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return false;
  }
  std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);
  const bool up =
      ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0;
  ::close(fd);
  return up;
}

// Shared flag parsing: --full, --include=, --exclude=, --state-dir=.
struct BackupFlags {
  bool full = false;
  std::optional<std::set<tier::backup::Category>> include;
  std::set<tier::backup::Category> exclude;
  std::string state_dir = "/var/lib/tier";
};

bool parse_backup_flag(std::string_view a, BackupFlags& f, bool& matched) {
  matched = true;
  std::string err;
  const auto value = [&](std::string_view key) {
    return std::string(a.substr(key.size()));
  };
  if (a == "--full") {
    f.full = true;
  } else if (a.rfind("--include=", 0) == 0) {
    f.include = tier::backup::parse_categories(value("--include="), err);
  } else if (a.rfind("--exclude=", 0) == 0) {
    auto ex = tier::backup::parse_categories(value("--exclude="), err);
    if (ex) {
      f.exclude = *ex;
    }
  } else if (a.rfind("--state-dir=", 0) == 0) {
    f.state_dir = value("--state-dir=");
  } else {
    matched = false;
  }
  if (!err.empty()) {
    std::fprintf(stderr, "tierctl: %s\n", err.c_str());
    return false;
  }
  return true;
}

std::set<tier::backup::Category> chosen_categories(const BackupFlags& f) {
  auto cats = f.include ? *f.include
                        : (f.full ? tier::backup::full_categories()
                                  : tier::backup::default_categories());
  for (const auto c : f.exclude) {
    cats.erase(c);
  }
  return cats;
}

bool needs_root(const std::set<tier::backup::Category>& cats) {
  using tier::backup::Category;
  return std::any_of(cats.begin(), cats.end(), [](Category c) {
    return c == Category::node || c == Category::agent || c == Category::config ||
           c == Category::state;
  });
}

// tierctl backup [-o <file>] [--full] [--include=..] [--exclude=..] [--no-encrypt]
int cmd_backup(const std::vector<std::string_view>& args) {
  BackupFlags flags;
  std::string out;
  bool encrypt = true;
  for (std::size_t i = 1; i < args.size(); ++i) {
    bool matched = false;
    if (!parse_backup_flag(args[i], flags, matched)) {
      return 2;
    }
    if (matched) {
      continue;
    }
    if ((args[i] == "-o" || args[i] == "--output") && i + 1 < args.size()) {
      out = std::string(args[++i]);
    } else if (args[i] == "--no-encrypt") {
      encrypt = false;
    } else {
      return usage();
    }
  }
  tier::backup::BackupOptions opt;
  opt.categories = chosen_categories(flags);
  if (opt.categories.empty()) {
    std::fputs("tierctl: nothing selected\n", stderr);
    return 2;
  }
  const bool root = ::geteuid() == 0;
  if (!root && needs_root(opt.categories)) {
    std::fputs("tierctl: node, agent, config and state need root - run with "
               "sudo, or back up only your own files with "
               "--include=wallet,messenger,history\n",
               stderr);
    return 2;
  }
  opt.layout.state_dir = flags.state_dir;
  tier::backup::resolve_state_paths(opt.layout);
  if (root) {
    opt.users = tier::backup::users_with_tier_home();
  } else if (const passwd* pw = ::getpwuid(::geteuid());
             pw != nullptr && pw->pw_name != nullptr) {
    if (auto me = tier::backup::find_user(pw->pw_name)) {
      opt.users.push_back(*me);
    }
  }
  opt.host = this_host();
  opt.tier_version = std::string(tier::core::version());
  if (encrypt) {
    opt.passphrase = backup_passphrase(/*confirm=*/true);
    if (!opt.passphrase) {
      return 1;
    }
  }
  if (out.empty()) {
    std::array<char, 32> stamp{};
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
    ::localtime_r(&now, &tm);
    std::strftime(stamp.data(), stamp.size(), "%Y%m%d-%H%M%S", &tm);
    out = "tier-backup-" + opt.host + "-" + stamp.data() + ".tbk";
  }
  std::string err;
  if (!tier::backup::create_backup(opt, out, stdout, err)) {
    std::fprintf(stderr, "tierctl: backup failed: %s\n", err.c_str());
    return 1;
  }
  if (!encrypt) {
    std::fputs("WARNING: the archive is not encrypted and holds private keys\n",
               stderr);
  }
  return 0;
}

// tierctl restore <file> [--full] [--include=..] [--exclude=..] [--override]
//                        [--dry-run]
int cmd_restore(const std::vector<std::string_view>& args,
                const std::string& admin_sock) {
  BackupFlags flags;
  std::string file;
  tier::backup::RestoreOptions opt;
  for (std::size_t i = 1; i < args.size(); ++i) {
    bool matched = false;
    if (!parse_backup_flag(args[i], flags, matched)) {
      return 2;
    }
    if (matched) {
      continue;
    }
    if (args[i] == "--override") {
      opt.override_existing = true;
    } else if (args[i] == "--dry-run") {
      opt.dry_run = true;
    } else if (file.empty() && !args[i].empty() && args[i][0] != '-') {
      file = std::string(args[i]);
    } else {
      return usage();
    }
  }
  if (file.empty()) {
    return usage();
  }
  opt.categories = chosen_categories(flags);
  if (::geteuid() != 0 && needs_root(opt.categories) && !opt.dry_run) {
    std::fputs("tierctl: restoring node, agent, config or state needs root "
               "(sudo), or limit it with --include=wallet,messenger,history\n",
               stderr);
    return 2;
  }
  opt.layout.state_dir = flags.state_dir;
  tier::backup::resolve_state_paths(opt.layout);
  {
    using tier::backup::Category;
    std::error_code ec;
    if ((opt.categories.count(Category::node) != 0 ||
         opt.categories.count(Category::state) != 0) &&
        !std::filesystem::exists(opt.layout.state_dir, ec)) {
      // The packaged unit uses DynamicUser: systemd owns the state directory
      // (/var/lib/tier -> /var/lib/private/tier) and must create it itself.
      std::fprintf(stderr,
                   "tierctl: %s does not exist - start and stop tierd once so "
                   "systemd creates it (systemctl start tierd && systemctl "
                   "stop tierd), then restore\n",
                   opt.layout.state_dir.c_str());
      return 2;
    }
  }
  opt.find_user = [](const std::string& name) {
    return tier::backup::find_user(name);
  };
  opt.passphrase = [] { return backup_passphrase(/*confirm=*/false); };
  opt.node_running = node_running(admin_sock);
  opt.set_owner = ::geteuid() == 0;
  opt.host = this_host();
  tier::backup::RestoreReport rep;
  std::string err;
  if (!tier::backup::restore_backup(file, opt, stdout, rep, err)) {
    std::fprintf(stderr, "tierctl: restore failed: %s\n", err.c_str());
    return 1;
  }
  std::printf("%s: %d created, %d replaced, %d unchanged, %d skipped\n",
              opt.dry_run ? "dry run (nothing written)" : "restored", rep.created,
              rep.replaced, rep.unchanged, rep.skipped);
  return 0;
}

int usage() {
  std::fputs(
      "usage: tierctl [--sock <path>] <command>\n"
      "  id                         print this node's own peer id (64 hex)\n"
      "  peers                      list the node's view of the mesh\n"
      "  send <peer-id> [suite] <message>\n"
      "                             send an encrypted node message to a peer "
      "(device)\n"
      "                             (peer-id: 64 hex chars; suite: "
      "classical|hybrid|pq, default hybrid)\n"
      "  user add [seed]            host a new user identity (optionally import a\n"
      "                             64-hex Ed25519 seed); prints its user id\n"
      "  user ls                    list the user ids hosted on this node\n"
      "  user rm <user-id>          stop hosting a user identity\n"
      "  send-user <from-user> <to-user> [suite] <message>\n"
      "                             send from a local user to a user (fans out to "
      "its online devices)\n"
      "  stream <user-id>           subscribe as a local user and print its "
      "message/receipt stream\n"
      "  status <user-id>           print a user's online status "
      "(online|offline|unknown)\n"
      "  inbox                      print and drain received node messages\n"
      "  validator-register         sign this validator's registry entry and "
      "print\n"
      "                             a GitHub link to propose it\n"
      "  backup [-o <file>] [--full] [--include=<c,..>] [--exclude=<c,..>] [--no-encrypt]\n"
      "                             archive keys, configs and wallets (encrypted;\n"
      "                             passphrase from TIER_BACKUP_PASSPHRASE or tty).\n"
      "                             Default: node,agent,config,wallet,messenger;\n"
      "                             --full adds state (mailbox, coins, shard) and\n"
      "                             history (messenger DBs)\n"
      "  restore <file> [--full] [--include=..] [--exclude=..] [--override] [--dry-run]\n"
      "                             restore what the target lacks; users missing\n"
      "                             here are skipped; --override replaces differing\n"
      "                             files (old kept as .bak-<time>); node/state need\n"
      "                             tierd stopped\n"
      "  validator-verify <path>... check registry files (or directories of "
      "them);\n"
      "                             works offline, no tierd needed\n"
      "  pay --key <seed> --coin <genesis-index> --to <pubkey-hex>\n"
      "      --amount <n> [--fee <n>] --validator <ip:port> [--validator ...]\n"
      "                             spend a genesis coin: build, gather votes, "
      "commit\n"
      "                             (network from TIER_NETWORK; genesis via "
      "TIER_GENESIS)\n"
      "  keygen <seed-out>          write a fresh 32-byte Ed25519 seed (0600) "
      "and\n"
      "                             print its 64-hex public key (offline)\n"
      "  genesis show <file> [--network <name>]\n"
      "                             parse a genesis JSON file and print its "
      "network_id,\n"
      "                             committee hash and coin ids (offline)\n"
      "  wallet id new <label> --wallet <db> [--seed-out <file>]\n"
      "                             create a keyring identity: write its seed "
      "(0600) and\n"
      "                             record label+pubkey+path (secret stays a "
      "file)\n"
      "  wallet id ls --wallet <db> list keyring identities (active marked *)\n"
      "  wallet id rm <label> --wallet <db>     forget a keyring identity "
      "(seed file kept)\n"
      "  wallet id use <label> --wallet <db>    set the default signing "
      "identity\n"
      "  wallet multisig create --label <name> --threshold <n>\n"
      "      --member <label|64hex> [--member ...] --wallet <db>\n"
      "                             make a multisig instance (random salt): "
      "prints its\n"
      "                             MDA and a ready-to-paste genesis modules[] "
      "entry\n"
      "  wallet multisig ls --wallet <db>       list known multisig instances\n"
      "  wallet multisig approve --multisig <label> --tx <64hex>\n"
      "      (--key <seed>|--signer <label>) --wallet <db> --validator "
      "<ip:port>...\n"
      "                             sign and submit a spend approval into the "
      "shard\n"
      "  wallet multisig set-config --multisig <label> --threshold <n>\n"
      "      --member <...> ... [--epoch <n>] (--key <seed>|--signer <label>)\n"
      "      --wallet <db> --validator <ip:port>...\n"
      "                             sign and submit a signer-set rotation into "
      "the shard\n"
      "  wallet multisig-send --coin <genesis-index> --to <64hex> --amount <n>\n"
      "      [--fee <n>] [--out <file>] [--submit --validator <ip:port>...]\n"
      "                             build a keyless spend of a module-owned "
      "coin; prints\n"
      "                             the tx_hash for signers to approve, then "
      "--submit\n"
      "  wallet balance --key <seed> --wallet <db>\n"
      "                             sum spendable coins by asset\n"
      "  wallet list --key <seed> --wallet <db>\n"
      "                             list the wallet's coins and their status\n"
      "  wallet pay --key <seed> --wallet <db> --from-user <user-id>\n"
      "      --to <user-id> --amount <n> [--fee <n>] --validator <ip:port>...\n"
      "                             spend a coin, commit it, and deliver the "
      "parcel\n"
      "  wallet receive --key <seed> --wallet <db> --user <user-id>\n"
      "                             subscribe and ingest incoming payments\n"
      "                             (network from TIER_NETWORK; genesis via "
      "TIER_GENESIS)\n"
      "  wallet resend --key <seed> --wallet <db>\n"
      "                             re-deliver payment parcels still pending "
      "(recipient was offline)\n"
      "\n"
      "The socket defaults to " "/run/tierd/tierd.sock"
      ", or $TIER_ADMIN_SOCK.\n",
      stderr);
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--version") {
    std::printf("tierctl %.*s\n", static_cast<int>(tier::core::version().size()),
                tier::core::version().data());
    return 0;
  }
  const char* sock_override = nullptr;
  std::vector<std::string_view> positional;

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--sock") {
      if (i + 1 >= argc) {
        return usage();
      }
      sock_override = argv[++i];
    } else if (arg == "-h" || arg == "--help") {
      return usage();
    } else {
      positional.push_back(arg);
    }
  }

  const std::string path = resolve_socket(sock_override);
  const std::string_view command = positional.empty() ? "peers" : positional[0];

  if (command == "id") {
    return cmd_id(path);
  }
  if (command == "backup") {
    return cmd_backup(positional);
  }
  if (command == "restore") {
    return cmd_restore(positional, path);
  }
  if (command == "validator-register") {
    if (positional.size() != 1) {
      return usage();
    }
    return cmd_validator_register(path);
  }
  if (command == "validator-verify") {
    if (positional.size() < 2) {
      return usage();
    }
    return cmd_validator_verify(
        std::vector<std::string_view>(positional.begin() + 1, positional.end()));
  }
  if (command == "pay") {
    return cmd_pay(
        std::vector<std::string_view>(positional.begin() + 1, positional.end()));
  }
  if (command == "keygen") {
    return cmd_keygen(
        std::vector<std::string_view>(positional.begin() + 1, positional.end()));
  }
  if (command == "genesis") {
    if (positional.size() >= 2 && positional[1] == "show") {
      return cmd_genesis_show(std::vector<std::string_view>(
          positional.begin() + 2, positional.end()));
    }
    return usage();
  }
  if (command == "wallet") {
    return cmd_wallet(path, std::vector<std::string_view>(
                                positional.begin() + 1, positional.end()));
  }
  if (command == "peers") {
    return cmd_peers(path);
  }
  if (command == "inbox") {
    return cmd_inbox(path);
  }
  if (command == "send") {
    // send <peer-id> <message>            (suite defaults to hybrid)
    // send <peer-id> <suite> <message>
    if (positional.size() == 3) {
      return cmd_send(path, positional[1], "hybrid", positional[2]);
    }
    if (positional.size() == 4) {
      return cmd_send(path, positional[1], positional[2], positional[3]);
    }
    return usage();
  }
  if (command == "user") {
    // user add [seed] | user ls | user rm <user-id>
    if (positional.size() >= 2 && positional[1] == "add") {
      if (positional.size() == 2) {
        return cmd_user_add(path, std::nullopt);
      }
      if (positional.size() == 3) {
        return cmd_user_add(path, positional[2]);
      }
      return usage();
    }
    if (positional.size() == 2 && positional[1] == "ls") {
      return cmd_user_list(path);
    }
    if (positional.size() == 3 && positional[1] == "rm") {
      return cmd_user_remove(path, positional[2]);
    }
    return usage();
  }
  if (command == "send-user") {
    // send-user <from-user> <to-user> <message>          (suite defaults hybrid)
    // send-user <from-user> <to-user> <suite> <message>
    if (positional.size() == 4) {
      return cmd_send_as(path, positional[1], positional[2], "hybrid",
                         positional[3]);
    }
    if (positional.size() == 5) {
      return cmd_send_as(path, positional[1], positional[2], positional[3],
                         positional[4]);
    }
    return usage();
  }
  if (command == "stream") {
    if (positional.size() == 2) {
      return cmd_stream(path, positional[1]);
    }
    return usage();
  }
  if (command == "status") {
    if (positional.size() == 2) {
      return cmd_status(path, positional[1]);
    }
    return usage();
  }
  return usage();
}
