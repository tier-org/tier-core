// `tier` - the user-side client. It holds the user's identity (encrypted at
// rest in ~/.tier), signs and seals everything itself, and reaches the network
// only through the local tierd's gateway socket. tierd never sees a private key
// or a plaintext message.
#include <termios.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "keyring.hpp"
#include "paths.hpp"
#include "session.hpp"
#include "tier/app/registry.hpp"
#include "tier/core/version.hpp"

namespace {

using tier::client::Keyring;
using tier::client::Session;

int usage() {
  std::fputs(
      "usage: tier <command>\n"
      "  id new <label>             create an identity (asks for a passphrase)\n"
      "  id ls                      list identities\n"
      "  id show <label>            print an identity's public key (your address)\n"
      "  msg send <label> <pubkey> [--suite classical|hybrid|pq] <text...>\n"
      "                             send an end-to-end encrypted text message\n"
      "  msg recv <label> [--follow] [--wait <seconds>]\n"
      "                             print received messages (and queued ones)\n"
      "\n"
      "State lives in $TIER_HOME (default ~/.tier). tierd is reached at\n"
      "$TIER_CLIENT_SOCK (default /run/tierd/client.sock); the network name\n"
      "comes from $TIER_NETWORK and must match tierd's. $TIER_PASSPHRASE, if\n"
      "set, is used instead of prompting (for scripts and tests).\n",
      stderr);
  return 2;
}

// Read a passphrase from the terminal with echo off. nullopt if there is no
// terminal to ask on.
std::optional<std::string> prompt_secret(const char* prompt) {
  FILE* tty = std::fopen("/dev/tty", "r+");
  if (tty == nullptr) {
    return std::nullopt;
  }
  const int fd = ::fileno(tty);
  termios old{};
  const bool have_tc = ::tcgetattr(fd, &old) == 0;
  if (have_tc) {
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
  if (have_tc) {
    (void)::tcsetattr(fd, TCSAFLUSH, &old);
  }
  std::fputs("\n", tty);
  std::fclose(tty);
  return line;
}

std::optional<std::string> passphrase(bool confirm) {
  if (const char* const env = std::getenv("TIER_PASSPHRASE"); env != nullptr) {
    return std::string(env);
  }
  auto first = prompt_secret("Passphrase: ");
  if (!first) {
    std::fputs("tier: no terminal to ask for a passphrase "
               "(set TIER_PASSPHRASE)\n",
               stderr);
    return std::nullopt;
  }
  if (confirm) {
    if (first->empty()) {
      std::fputs("tier: empty passphrase refused\n", stderr);
      return std::nullopt;
    }
    const auto second = prompt_secret("Repeat passphrase: ");
    if (!second || *second != *first) {
      std::fputs("tier: passphrases do not match\n", stderr);
      return std::nullopt;
    }
  }
  return first;
}

void wipe(std::string& s) {
  if (!s.empty()) {
    tier::client::secure_zero(s.data(), s.size());
  }
  s.clear();
}

std::optional<tier::crypto::NodeIdentity> unlock(const Keyring& ring,
                                                 const std::string& label) {
  if (!ring.find(label)) {
    std::fprintf(stderr, "tier: no identity '%s' (see `tier id ls`)\n",
                 label.c_str());
    return std::nullopt;
  }
  auto pass = passphrase(/*confirm=*/false);
  if (!pass) {
    return std::nullopt;
  }
  std::string err;
  auto id = ring.unlock(label, *pass, err);
  wipe(*pass);
  if (!id) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
  }
  return id;
}

std::string hex(const tier::crypto::Ed25519PublicKey& k) {
  return tier::client::to_hex(tier::crypto::ByteSpan(k.data(), k.size()));
}

int cmd_id(const Keyring& ring, const std::vector<std::string>& args) {
  if (args.size() == 2 && args[1] == "ls") {
    const auto entries = ring.list();
    for (const auto& e : entries) {
      std::printf("%-20s %s\n", e.label.c_str(), hex(e.pubkey).c_str());
    }
    if (entries.empty()) {
      std::fputs("no identities yet; create one with `tier id new <label>`\n",
                 stderr);
    }
    return 0;
  }
  if (args.size() == 3 && args[1] == "new") {
    auto pass = passphrase(/*confirm=*/true);
    if (!pass) {
      return 1;
    }
    std::string err;
    const auto pub = ring.create(args[2], *pass, err);
    wipe(*pass);
    if (!pub) {
      std::fprintf(stderr, "tier: %s\n", err.c_str());
      return 1;
    }
    std::printf("%s\n", hex(*pub).c_str());
    return 0;
  }
  if (args.size() == 3 && args[1] == "show") {
    const auto e = ring.find(args[2]);
    if (!e) {
      std::fprintf(stderr, "tier: no identity '%s'\n", args[2].c_str());
      return 1;
    }
    std::printf("%s\n", hex(e->pubkey).c_str());
    return 0;
  }
  return usage();
}

std::optional<tier::msg::Suite> parse_suite(std::string_view s) {
  if (s == "classical") return tier::msg::Suite::classical;
  if (s == "hybrid") return tier::msg::Suite::hybrid;
  if (s == "pq") return tier::msg::Suite::pq;
  return std::nullopt;
}

const char* suite_name(tier::msg::Suite s) {
  switch (s) {
    case tier::msg::Suite::classical:
      return "classical";
    case tier::msg::Suite::hybrid:
      return "hybrid";
    case tier::msg::Suite::pq:
      return "pq";
  }
  return "?";
}

std::optional<Session> open_session(const tier::crypto::NodeIdentity& id) {
  try {
    return std::optional<Session>(std::in_place, tier::client::client_socket_path(),
                                  id, tier::client::network_name());
  } catch (const std::exception& e) {
    std::fprintf(stderr, "tier: %s\n", e.what());
    return std::nullopt;
  }
}

int cmd_msg_send(const Keyring& ring, const std::vector<std::string>& args) {
  // msg send <label> <pubkey> [--suite s] <text...>
  if (args.size() < 5) {
    return usage();
  }
  const std::string& label = args[2];
  const auto peer = tier::client::parse_pubkey_hex(args[3]);
  if (!peer) {
    std::fputs("tier: <pubkey> must be 64 hex characters\n", stderr);
    return 2;
  }
  auto suite = tier::msg::Suite::hybrid;
  std::size_t i = 4;
  if (args[i] == "--suite") {
    if (i + 1 >= args.size()) {
      return usage();
    }
    const auto s = parse_suite(args[i + 1]);
    if (!s) {
      std::fputs("tier: --suite must be classical, hybrid or pq\n", stderr);
      return 2;
    }
    suite = *s;
    i += 2;
  }
  if (i >= args.size()) {
    return usage();
  }
  std::string text;
  for (; i < args.size(); ++i) {
    if (!text.empty()) {
      text.push_back(' ');
    }
    text += args[i];
  }

  const auto id = unlock(ring, label);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  tier::app::AppFrame frame;
  frame.type = tier::app::AppType::text;
  frame.flags = tier::app::kFlagWantsReceipt;
  frame.msg_id = tier::client::new_msg_id();
  frame.payload.assign(text.begin(), text.end());

  switch (session->send(*peer, suite, frame)) {
    case Session::SendStatus::sent:
      std::printf("sent %s to %s\n",
                  tier::client::to_hex(frame.msg_id).c_str(),
                  hex(*peer).c_str());
      return 0;
    case Session::SendStatus::unknown_recipient:
      std::fputs("tier: recipient unknown to tierd (it has not connected to "
                 "this network through a reachable node yet)\n",
                 stderr);
      return 1;
    case Session::SendStatus::no_route:
      std::fputs("tier: tierd has no route to the recipient\n", stderr);
      return 1;
    case Session::SendStatus::failed:
      break;
  }
  std::fputs("tier: send failed (connection to tierd lost?)\n", stderr);
  return 1;
}

int cmd_msg_recv(const Keyring& ring, const std::vector<std::string>& args) {
  // msg recv <label> [--follow] [--wait <seconds>]
  if (args.size() < 3) {
    return usage();
  }
  const std::string& label = args[2];
  bool follow = false;
  int wait_ms = 2000;
  for (std::size_t i = 3; i < args.size(); ++i) {
    if (args[i] == "--follow") {
      follow = true;
    } else if (args[i] == "--wait" && i + 1 < args.size()) {
      const int s = std::atoi(args[++i].c_str());
      if (s <= 0) {
        return usage();
      }
      wait_ms = s * 1000;
    } else {
      return usage();
    }
  }

  const auto id = unlock(ring, label);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  if (!session->subscribe()) {
    std::fputs("tier: lost connection to tierd\n", stderr);
    return 1;
  }
  for (;;) {
    auto in = session->next(follow ? 1000 : wait_ms);
    if (!in) {
      if (!session->connected()) {
        std::fputs("tier: lost connection to tierd\n", stderr);
        return 1;
      }
      if (follow) {
        continue;
      }
      break;
    }
    const std::string from = hex(in->sender);
    if (in->frame.type == tier::app::AppType::text) {
      const std::string text(in->frame.payload.begin(), in->frame.payload.end());
      std::printf("msg %s from %s (%s): %s\n",
                  tier::client::to_hex(in->frame.msg_id).c_str(), from.c_str(),
                  suite_name(in->suite), text.c_str());
      (void)session->send_receipt(*in);
    } else if (in->frame.type == tier::app::AppType::delivery_receipt) {
      std::printf("receipt from %s for %s\n", from.c_str(),
                  tier::client::to_hex(in->frame.payload).c_str());
    } else {
      std::printf("frame type %u from %s (%zu bytes, ignored)\n",
                  static_cast<unsigned>(in->frame.type), from.c_str(),
                  in->frame.payload.size());
    }
    std::fflush(stdout);
    (void)session->ack(in->mail_id);
  }
  if (session->dropped() > 0) {
    std::fprintf(stderr, "tier: dropped %zu message(s) that did not open\n",
                 session->dropped());
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args(argv + 1, argv + argc);
  if (args.size() == 1 && args[0] == "--version") {
    std::printf("tier %.*s\n", static_cast<int>(tier::core::version().size()),
                tier::core::version().data());
    return 0;
  }
  if (args.empty() || args[0] == "-h" || args[0] == "--help") {
    return usage();
  }
  const Keyring ring(
      tier::client::messenger_keystore_dir(tier::client::tier_home()));
  if (args[0] == "id" && args.size() >= 2) {
    return cmd_id(ring, args);
  }
  if (args[0] == "msg" && args.size() >= 2) {
    if (args[1] == "send") {
      return cmd_msg_send(ring, args);
    }
    if (args[1] == "recv") {
      return cmd_msg_recv(ring, args);
    }
  }
  return usage();
}
