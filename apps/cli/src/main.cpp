// tierctl: local admin/diagnostics CLI. Talks to a running tierd over its Unix
// admin socket (one request, one response) and renders the result. Read-only
// for now: `tierctl peers` summarizes the node's view and lists infrastructure.
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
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
#include <string_view>
#include <vector>

#include "tier/app/frame.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/hash.hpp"
#include "tier/core/admin.hpp"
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
#include "tier/msg/registration.hpp"
#include "tier/net/node.hpp"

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
// inbox); tier-messenger uses the same protocol. See docs/messenger.md.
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
  const tier::crypto::Digest256 tx_hash = tier::ledger::transfer_hash(*transfer);
  const auto submit = tier::ledger::encode_transfer_submit(*transfer);

  // Bring up an ephemeral client node (the transport identity is unrelated to
  // the coin owner; the spend is authorized by the owner witness in the body).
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

  for (const auto& addr : validators) {
    const auto hp = parse_ip_port(addr);
    if (!hp) {
      std::fprintf(stderr, "pay: bad --validator address %s\n", addr.c_str());
      return 2;
    }
    node.connect(hp->first, hp->second);
  }

  // Submit to each validator as it connects, gather votes, and assemble a
  // certificate as soon as quorum is reached, or give up after the deadline.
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
      if (auto c = tier::ledger::assemble_certificate(votes, gen->committee,
                                                      tx_hash)) {
        cert = std::move(c);
        break;
      }
    }
  }

  if (!cert) {
    std::fprintf(stderr,
                 "pay: no quorum - %zu vote(s) from %zu connected validator(s)\n",
                 votes.size(), submitted_to.size());
    return 1;
  }

  // Commit: hand the certificate to every validator we reached.
  const auto commit = tier::ledger::encode_transfer_commit(*transfer, *cert);
  for (const auto& p : node.connected_peers()) {
    (void)node.send_control(p, commit);
  }
  const auto flush_until =
      std::chrono::steady_clock::now() + std::chrono::seconds(1);
  while (std::chrono::steady_clock::now() < flush_until) {
    node.poll(100);
  }

  std::fputs("committed tx ", stdout);
  for (const auto b : tx_hash) {
    std::printf("%02x", static_cast<unsigned>(b));
  }
  std::printf("\n  %zu vote(s), %zu validator(s)\n", votes.size(),
              submitted_to.size());
  return 0;
}

// tierctl keygen <seed-out>
// Generate a fresh Ed25519 identity, write its 32-byte seed to <seed-out>
// (mode 0600), and print the 64-hex public key on stdout. The public key is
// what a committee member (the "key" field in genesis/<network>.json) and a
// payee address (pay --to) use; the seed file is what a validator loads as its
// node identity
// and what `pay --key` spends with. Offline: touches no tierd and no network.
int cmd_keygen(const std::vector<std::string_view>& args) {
  if (args.size() != 1) {
    return usage();
  }
  const std::string out_path(args[0]);
  const auto identity = tier::crypto::NodeIdentity::generate();
  const auto& seed = identity.seed();
  {
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    if (!out) {
      std::fprintf(stderr, "keygen: cannot write %s\n", out_path.c_str());
      return 2;
    }
    out.write(reinterpret_cast<const char*>(seed.data()),
              static_cast<std::streamsize>(seed.size()));
    if (!out) {
      std::fprintf(stderr, "keygen: write failed %s\n", out_path.c_str());
      return 2;
    }
  }
  std::error_code ec;
  std::filesystem::permissions(
      out_path,
      std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
      std::filesystem::perm_options::replace, ec);

  const auto& pub = identity.public_key();
  for (const auto b : pub) {
    std::printf("%02x", static_cast<unsigned>(b));
  }
  std::printf("\n");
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
  std::printf("genesis %s\n  members=%zu coins=%zu\n  network_id=", path.c_str(),
              gen.committee.members.size(), gen.outputs.size());
  print_hex(gen.committee.network_id);
  std::printf("\n  committee_hash=");
  print_hex(tier::codec::committee_version_hash(gen.committee));
  std::printf("\n");
  for (std::size_t i = 0; i < gen.outputs.size(); ++i) {
    const auto coin_id = tier::codec::compute_coin_id(
        gen.committee.network_id, static_cast<std::uint16_t>(i));
    std::printf("  coin[%zu] amount=%llu asset=%u coin_id=", i,
                static_cast<unsigned long long>(gen.outputs[i].amount),
                gen.outputs[i].asset_id);
    print_hex(coin_id);
    std::printf("\n");
  }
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
