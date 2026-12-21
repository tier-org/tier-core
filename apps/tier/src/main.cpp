// `tier` - the user-side client. It holds the user's identity (encrypted at
// rest in ~/.tier), signs and seals everything itself, and reaches the network
// only through the local tierd's gateway socket. tierd never sees a private key
// or a plaintext message.
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <iostream>
#include <limits>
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
#include "tier/crypto/random.hpp"
#include "tier/codec/coin.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "wallet.hpp"

#ifdef TIER_WITH_TUI
#include <filesystem>

#include "messenger_transport.hpp"
#include "store.hpp"
#include "ui.hpp"
#endif

namespace {

using tier::client::Keyring;
using tier::client::Session;

int usage() {
  std::fputs(
      "usage: tier <command>\n"
      "  id new <label>             create an identity (asks for a passphrase)\n"
      "  id import <label> <seed-file>\n"
      "                             store an existing 32-byte seed as an identity\n"
      "  id ls                      list identities\n"
      "  id show <label>            print an identity's tier address (share it)\n"
      "  msg send <label> <address> [--suite classical|hybrid|pq] <text...>\n"
      "                             send an end-to-end encrypted text message\n"
      "  messenger <label> [--db <path>]\n"
      "                             interactive messenger (TUI; ? for help)\n"
      "  msg recv <label> [--follow] [--wait <seconds>]\n"
      "                             print received messages (and queued ones)\n"
      "  wallet id new|import|ls|show ...\n"
      "                             wallet identities (a separate keystore)\n"
      "  wallet balance <label>     spendable coins by asset\n"
      "  wallet list <label>        every coin the wallet knows, with status\n"
      "  wallet pay <label> <address> <amount> [--fee <n>]\n"
      "                             spend a coin through tierd, deliver the parcel\n"
      "  wallet receive <label> [--follow] [--wait <seconds>]\n"
      "                             take in payments addressed to this identity\n"
      "  wallet resend <label>      re-deliver parcels that did not reach tierd\n"
      "  wallet multisig create <label> --threshold <n> --member <label|address>...\n"
      "                             define a multisig (offline; no genesis needed)\n"
      "                             and print its genesis modules[] entry\n"
      "  wallet multisig ls         list known multisig instances\n"
      "  wallet multisig send <label> --coin <i> --to <address> --amount <n>\n"
      "                    [--fee <n>] [--submit]\n"
      "                             build the spend of module-owned genesis coin i,\n"
      "                             print its tx hash; --submit commits it (after\n"
      "                             >= threshold approvals) and delivers the parcel\n"
      "  wallet multisig approve <signer> <tx-hash> [--multisig <name>]\n"
      "                             approve a spend as a member of the multisig\n"
      "  wallet multisig set-config <signer> --threshold <n> --member <label|address>...\n"
      "                    [--epoch <n>] [--multisig <name>]\n"
      "                             approve a new member set / threshold\n"
      "  (approve/set-config use the genesis multisig unless --multisig names a\n"
      "   locally created one)\n"
      "\n"
      "State lives in $TIER_HOME (default ~/.tier). tierd is reached at\n"
      "$TIER_CLIENT_SOCK (default /run/tierd/client.sock); the network name\n"
      "comes from $TIER_NETWORK and must match tierd's; the wallet reads the\n"
      "network genesis from $TIER_GENESIS or the packaged file. $TIER_PASSPHRASE, if\n"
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

void wipe_bytes(std::vector<std::uint8_t>& b) {
  if (!b.empty()) {
    tier::client::secure_zero(b.data(), b.size());
  }
  b.clear();
}

std::optional<tier::crypto::NodeIdentity> unlock(const Keyring& ring,
                                                 const std::string& label) {
  if (!ring.find(label)) {
    std::fprintf(stderr, "tier: no identity '%s' in %s\n",
                 label.c_str(), ring.dir().c_str());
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

// The tier address of a key: what the user sees and shares.
std::string addr(const tier::crypto::Ed25519PublicKey& k) {
  return tier::client::address_of(k);
}

int cmd_id(const Keyring& ring, const std::vector<std::string>& args) {
  if (args.size() == 2 && args[1] == "ls") {
    const auto entries = ring.list();
    for (const auto& e : entries) {
      std::printf("%-20s %s\n", e.label.c_str(), addr(e.pubkey).c_str());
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
    std::printf("%s\n", addr(*pub).c_str());
    return 0;
  }
  if (args.size() == 4 && args[1] == "import") {
    std::ifstream in(args[3], std::ios::binary);
    std::vector<std::uint8_t> seed((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
    if (seed.size() != 32) {
      std::fprintf(stderr, "tier: %s is not a 32-byte seed file\n",
                   args[3].c_str());
      wipe_bytes(seed);
      return 1;
    }
    auto pass = passphrase(/*confirm=*/true);
    if (!pass) {
      wipe_bytes(seed);
      return 1;
    }
    std::string err;
    const auto pub = ring.import_seed(
        args[2], tier::crypto::ByteSpan(seed.data(), seed.size()), *pass, err);
    wipe(*pass);
    wipe_bytes(seed);
    if (!pub) {
      std::fprintf(stderr, "tier: %s\n", err.c_str());
      return 1;
    }
    std::printf("%s\n", addr(*pub).c_str());
    return 0;
  }
  if (args.size() == 3 && args[1] == "show") {
    const auto e = ring.find(args[2]);
    if (!e) {
      std::fprintf(stderr, "tier: no identity '%s'\n", args[2].c_str());
      return 1;
    }
    std::printf("%s\n", addr(e->pubkey).c_str());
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
  // msg send <label> <address> [--suite s] <text...>
  if (args.size() < 5) {
    return usage();
  }
  const std::string& label = args[2];
  const auto peer = tier::client::parse_pubkey(args[3]);
  if (!peer) {
    std::fputs("tier: <address> is not a valid tier address\n", stderr);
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
                  addr(*peer).c_str());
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
  // Bind past the optional checks: clang-tidy's optional-access analysis does
  // not follow them through the loop below.
  Session& sess = *session;
  if (!sess.subscribe()) {
    std::fputs("tier: lost connection to tierd\n", stderr);
    return 1;
  }
  for (;;) {
    auto next = sess.next(follow ? 1000 : wait_ms);
    if (!next) {
      if (!sess.connected()) {
        std::fputs("tier: lost connection to tierd\n", stderr);
        return 1;
      }
      if (follow) {
        continue;
      }
      break;
    }
    const Session::Incoming* const in = &*next;
    const std::string from = addr(in->sender);
    if (in->frame.type == tier::app::AppType::text) {
      const std::string text(in->frame.payload.begin(), in->frame.payload.end());
      std::printf("msg %s from %s (%s): %s\n",
                  tier::client::to_hex(in->frame.msg_id).c_str(), from.c_str(),
                  suite_name(in->suite), text.c_str());
      (void)sess.send_receipt(*in);
    } else if (in->frame.type == tier::app::AppType::delivery_receipt) {
      std::printf("receipt from %s for %s\n", from.c_str(),
                  tier::client::to_hex(in->frame.payload).c_str());
    } else {
      std::printf("frame type %u from %s (%zu bytes, ignored)\n",
                  static_cast<unsigned>(in->frame.type), from.c_str(),
                  in->frame.payload.size());
    }
    std::fflush(stdout);
    (void)sess.ack(in->mail_id);
  }
  if (sess.dropped() > 0) {
    std::fprintf(stderr, "tier: dropped %zu message(s) that did not open\n",
                 sess.dropped());
  }
  return 0;
}

std::optional<std::uint64_t> parse_u64(const std::string& s) {
  if (s.empty() || s.size() > 20) {
    return std::nullopt;
  }
  std::uint64_t v = 0;
  for (const char c : s) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    const auto d = static_cast<std::uint64_t>(c - '0');
    if (v > (std::numeric_limits<std::uint64_t>::max() - d) / 10) {
      return std::nullopt;
    }
    v = v * 10 + d;
  }
  return v;
}

std::optional<std::array<std::uint8_t, tier::app::kMsgIdLen>> parse_msg_id(
    const std::string& hex) {
  std::array<std::uint8_t, tier::app::kMsgIdLen> out{};
  if (hex.size() != out.size() * 2) {
    return std::nullopt;
  }
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nib(hex[2 * i]);
    const int lo = nib(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return out;
}

// Genesis + wallet DB for the identity `label` (no passphrase needed: the
// owner id comes from the public key in the keystore header).
std::optional<tier::client::Wallet> wallet_for(const Keyring& ring,
                                               const std::string& label) {
  const auto entry = ring.find(label);
  if (!entry) {
    std::fprintf(stderr, "tier: no wallet identity '%s' (see `tier wallet id ls`)\n",
                 label.c_str());
    return std::nullopt;
  }
  const std::string network = tier::client::network_name();
  std::string err;
  auto genesis = tier::client::load_genesis(network, err);
  if (!genesis) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return std::nullopt;
  }
  const std::string home = tier::client::tier_home();
  if (!tier::client::ensure_private_dir(home + "/wallet")) {
    std::fprintf(stderr, "tier: cannot create %s/wallet\n", home.c_str());
    return std::nullopt;
  }
  auto w = tier::client::open_wallet(tier::client::wallet_db_path(home, network),
                                     network, std::move(*genesis), entry->pubkey,
                                     err);
  if (!w) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
  }
  return w;
}

// Hand a payment parcel to `to` as a sealed payment frame. true if tierd took
// it (queued in the recipient's mailbox or forwarded).
bool deliver_parcel(Session& session, const tier::crypto::Ed25519PublicKey& to,
                    const std::array<std::uint8_t, tier::app::kMsgIdLen>& msg_id,
                    const std::vector<std::uint8_t>& parcel) {
  tier::app::AppFrame frame;
  frame.type = tier::app::AppType::payment;
  frame.flags = tier::app::kFlagWantsReceipt;
  frame.msg_id = msg_id;
  frame.payload = parcel;
  return session.send(to, tier::msg::Suite::hybrid, frame) ==
         Session::SendStatus::sent;
}

int cmd_wallet_view(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet balance|list <label>
  if (args.size() != 3) {
    return usage();
  }
  auto w = wallet_for(ring, args[2]);
  if (!w) {
    return 1;
  }
  if (args[1] == "balance") {
    std::map<std::uint32_t, std::uint64_t> by_asset;
    for (const auto& c : w->store.spendable(w->owner_hex)) {
      by_asset[c.asset_id] += c.amount;
    }
    if (by_asset.empty()) {
      std::printf("no spendable coins\n");
    }
    for (const auto& [asset, total] : by_asset) {
      std::printf("asset %u: %llu\n", asset,
                  static_cast<unsigned long long>(total));
    }
    return 0;
  }
  for (const auto& c : w->store.coins()) {
    if (c.owner_id != w->owner_hex) {
      continue;
    }
    std::printf("%s  asset=%u amount=%llu %s %s\n", c.coin_id.c_str(),
                c.asset_id, static_cast<unsigned long long>(c.amount),
                c.source == 0 ? "genesis" : "tx",
                c.status == 0 ? "spendable" : (c.status == 2 ? "spent" : "?"));
  }
  return 0;
}

int cmd_wallet_pay(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet pay <label> <address> <amount> [--fee <n>]
  if (args.size() != 5 && args.size() != 7) {
    return usage();
  }
  const auto to = tier::client::parse_pubkey(args[3]);
  const auto amount = parse_u64(args[4]);
  std::uint64_t fee = 0;
  if (args.size() == 7) {
    const auto f = args[5] == "--fee" ? parse_u64(args[6]) : std::nullopt;
    if (!f) {
      return usage();
    }
    fee = *f;
  }
  if (!to || !amount) {
    std::fputs("tier: <address> must be a valid tier address and <amount> a "
               "whole number\n",
               stderr);
    return 2;
  }
  auto w = wallet_for(ring, args[2]);
  if (!w) {
    return 1;
  }
  const auto id = unlock(ring, args[2]);
  if (!id) {
    return 1;
  }
  std::string err;
  const auto spend = tier::client::plan_payment(
      *w, *id, tier::client::owner_id_of(*to), *amount, fee, err);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  const auto outcome = session->submit_transfer(
      tier::ledger::encode_transfer_submit(spend->transfer));
  if (!outcome) {
    std::fputs("tier: tierd did not answer the submit\n", stderr);
    return 1;
  }
  if (!outcome->ok) {
    const std::string why(outcome->detail.begin(), outcome->detail.end());
    std::fprintf(stderr, "tier: not committed: %s\n", why.c_str());
    return 1;
  }
  const auto commit = tier::client::verify_parcel(
      w->genesis,
      tier::crypto::ByteSpan(outcome->detail.data(), outcome->detail.size()));
  const auto tx_hash = tier::ledger::transfer_hash(spend->transfer);
  if (!commit || tier::ledger::transfer_hash(commit->transfer) != tx_hash) {
    std::fputs("tier: tierd returned a commit that does not verify for this "
               "transfer; the coin is left unspent locally\n",
               stderr);
    return 1;
  }
  tier::client::apply_own_spend(*w, *spend, outcome->detail);

  tier::cli::OutgoingParcel op;
  const auto msg_id = tier::client::new_msg_id();
  op.msg_id = tier::client::to_hex(msg_id);
  op.to_user = hex(*to);  // canonical form, whatever the user typed
  op.parcel = outcome->detail;
  op.ts = static_cast<std::int64_t>(std::time(nullptr));
  w->store.add_outgoing(op);
  const bool delivered = deliver_parcel(*session, *to, msg_id, outcome->detail);
  if (delivered) {
    w->store.mark_delivered(op.msg_id);
  }
  std::printf("committed tx %s\n  parcel %s\n",
              tier::client::to_hex(tx_hash).c_str(),
              delivered ? "handed to tierd for the recipient"
                        : "pending (recipient unknown to tierd; run "
                          "`tier wallet resend` later)");
  return 0;
}

int cmd_wallet_receive(const Keyring& ring,
                       const std::vector<std::string>& args) {
  // wallet receive <label> [--follow] [--wait <seconds>]
  if (args.size() < 3) {
    return usage();
  }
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
  auto w = wallet_for(ring, args[2]);
  if (!w) {
    return 1;
  }
  const auto id = unlock(ring, args[2]);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session || !session->subscribe()) {
    return 1;
  }
  // Bind past the optional checks (see cmd_msg_recv).
  Session& sess = *session;
  tier::client::Wallet& wallet = *w;
  for (;;) {
    auto next = sess.next(follow ? 1000 : wait_ms);
    if (!next) {
      if (!sess.connected()) {
        std::fputs("tier: lost connection to tierd\n", stderr);
        return 1;
      }
      if (follow) {
        continue;
      }
      break;
    }
    const Session::Incoming* const in = &*next;
    if (in->frame.type == tier::app::AppType::payment) {
      const auto coins = tier::client::ingest_parcel(wallet, in->frame.payload);
      for (const auto& c : coins) {
        std::printf("received coin %s amount=%llu from %s\n", c.coin_id.c_str(),
                    static_cast<unsigned long long>(c.amount),
                    addr(in->sender).c_str());
      }
      if (coins.empty()) {
        std::printf("ignored a payment parcel from %s (invalid or not for us)\n",
                    addr(in->sender).c_str());
      } else {
        (void)sess.send_receipt(*in);
      }
    } else if (in->frame.type == tier::app::AppType::delivery_receipt) {
      const std::string acked = tier::client::to_hex(in->frame.payload);
      wallet.store.mark_delivered(acked);
      std::printf("receipt from %s for %s\n", addr(in->sender).c_str(),
                  acked.c_str());
    } else {
      std::printf("ignored frame type %u from %s\n",
                  static_cast<unsigned>(in->frame.type), addr(in->sender).c_str());
    }
    std::fflush(stdout);
    (void)sess.ack(in->mail_id);
  }
  return 0;
}

int cmd_wallet_resend(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet resend <label>
  if (args.size() != 3) {
    return usage();
  }
  auto w = wallet_for(ring, args[2]);
  if (!w) {
    return 1;
  }
  const auto pending = w->store.pending_outgoing();
  if (pending.empty()) {
    std::printf("nothing to resend\n");
    return 0;
  }
  const auto id = unlock(ring, args[2]);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  int failed = 0;
  for (const auto& p : pending) {
    const auto to = tier::client::parse_pubkey_hex(p.to_user);
    const auto msg_id = parse_msg_id(p.msg_id);
    if (!to || !msg_id) {
      std::fprintf(stderr, "tier: skipping malformed parcel %s\n", p.msg_id.c_str());
      ++failed;
      continue;
    }
    if (deliver_parcel(*session, *to, *msg_id, p.parcel)) {
      w->store.mark_delivered(p.msg_id);
      std::printf("resent %s to %s\n", p.msg_id.c_str(), addr(*to).c_str());
    } else {
      std::printf("still pending %s (recipient unknown to tierd)\n",
                  p.msg_id.c_str());
      ++failed;
    }
  }
  return failed == 0 ? 0 : 1;
}

// The wallet DB for this network, opened WITHOUT the genesis binding: defining
// a multisig happens before the genesis that declares it exists. The binding
// is recorded later, the first time a command opens the wallet with genesis.
std::optional<tier::cli::WalletStore> unbound_wallet_store() {
  const std::string home = tier::client::tier_home();
  if (!tier::client::ensure_private_dir(home + "/wallet")) {
    std::fprintf(stderr, "tier: cannot create %s/wallet\n", home.c_str());
    return std::nullopt;
  }
  const std::string path =
      tier::client::wallet_db_path(home, tier::client::network_name());
  auto store = tier::cli::WalletStore::open(path);
  if (!store) {
    std::fprintf(stderr, "tier: cannot open wallet %s\n", path.c_str());
  }
  return store;
}

int cmd_multisig_approve(const Keyring& ring, const std::vector<std::string>& args);
int cmd_multisig_set_config(const Keyring& ring,
                            const std::vector<std::string>& args);
int cmd_multisig_send(const Keyring& ring, const std::vector<std::string>& args);

int cmd_wallet_multisig(const Keyring& ring, const std::vector<std::string>& args) {
  namespace ms = tier::modules::multisig;
  // wallet multisig ls
  if (args.size() == 3 && args[2] == "ls") {
    auto store = unbound_wallet_store();
    if (!store) {
      return 1;
    }
    const auto all = store->multisigs();
    std::printf("%zu multisig(s)\n", all.size());
    for (const auto& m : all) {
      std::printf("  %s  mda=%s  %u-of-%zu\n", m.label.c_str(), m.mda.c_str(),
                  static_cast<unsigned>(m.threshold), m.members.size());
    }
    return 0;
  }
  if (args.size() >= 3 && args[2] == "approve") {
    return cmd_multisig_approve(ring, args);
  }
  if (args.size() >= 3 && args[2] == "set-config") {
    return cmd_multisig_set_config(ring, args);
  }
  if (args.size() >= 3 && args[2] == "send") {
    return cmd_multisig_send(ring, args);
  }
  // wallet multisig create <label> --threshold <n> --member <x> [--member <y>...]
  if (args.size() < 7 || args[2] != "create") {
    return usage();
  }
  const std::string& label = args[3];
  if (!Keyring::valid_label(label)) {
    std::fputs("tier: multisig label must be 1-32 chars of a-z, 0-9, '_' or '-'\n",
               stderr);
    return 2;
  }
  std::uint64_t threshold = 0;
  std::vector<std::string> members;
  std::set<std::string> seen;
  for (std::size_t i = 4; i < args.size(); i += 2) {
    if (i + 1 >= args.size()) {
      return usage();
    }
    const std::string& v = args[i + 1];
    if (args[i] == "--threshold") {
      const auto t = parse_u64(v);
      if (!t) {
        return usage();
      }
      threshold = *t;
    } else if (args[i] == "--member") {
      std::optional<tier::crypto::Ed25519PublicKey> pk =
          tier::client::parse_pubkey(v);
      if (!pk) {
        if (const auto e = ring.find(v)) {
          pk = e->pubkey;
        }
      }
      if (!pk) {
        std::fprintf(stderr,
                     "tier: member '%s' is neither a tier address nor a "
                     "wallet identity\n",
                     v.c_str());
        return 2;
      }
      const std::string h = hex(*pk);
      if (!seen.insert(h).second) {
        std::fprintf(stderr, "tier: member %s listed twice\n", h.c_str());
        return 2;
      }
      members.push_back(h);
    } else {
      return usage();
    }
  }
  if (members.empty() || members.size() > ms::kMaxMembers || threshold == 0 ||
      threshold > members.size()) {
    std::fputs("tier: need 1..64 --member and --threshold in 1..members\n",
               stderr);
    return 2;
  }
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  if (store->multisig(label)) {
    std::fprintf(stderr, "tier: multisig '%s' already exists\n", label.c_str());
    return 2;
  }
  std::array<std::uint8_t, 32> salt{};
  tier::crypto::random_bytes(salt);
  const auto mda = tier::codec::compute_module_address(
      ms::kType, tier::crypto::ByteSpan(salt.data(), salt.size()));

  tier::cli::WalletMultisig inst;
  inst.label = label;
  inst.salt = tier::client::to_hex(salt);
  inst.threshold = static_cast<std::uint16_t>(threshold);
  inst.members = members;
  inst.mda = tier::client::to_hex(mda);
  if (!store->add_multisig(inst)) {
    std::fputs("tier: could not record the multisig\n", stderr);
    return 1;
  }
  std::printf("multisig '%s' created\n", label.c_str());
  std::printf("  MDA (owner id): %s\n", inst.mda.c_str());
  std::printf("  threshold: %u of %zu\n", static_cast<unsigned>(threshold),
              members.size());
  std::printf("\n  genesis modules[] entry:\n");
  std::printf("    { \"type\": %u, \"salt\": \"%s\", \"threshold\": %u,\n",
              static_cast<unsigned>(ms::kType), inst.salt.c_str(),
              static_cast<unsigned>(threshold));
  std::printf("      \"members\": [");
  for (std::size_t i = 0; i < members.size(); ++i) {
    std::printf("%s\"%s\"", i == 0 ? "" : ", ", members[i].c_str());
  }
  std::printf("] }\n");
  std::printf("  a coin owned by it: { \"module\": <index>, \"asset\": 0, "
              "\"amount\": <n> }\n");
  return 0;
}

// The member set an approval is signed against: a locally created instance
// (--multisig <name>) or, by default, the multisig declared in genesis.
std::optional<std::vector<tier::crypto::Ed25519PublicKey>> multisig_members(
    const std::string& ms_name) {
  std::string err;
  if (!ms_name.empty()) {
    auto store = unbound_wallet_store();
    if (!store) {
      return std::nullopt;
    }
    const auto inst = store->multisig(ms_name);
    if (!inst) {
      std::fprintf(stderr, "tier: no local multisig '%s'\n", ms_name.c_str());
      return std::nullopt;
    }
    std::vector<tier::crypto::Ed25519PublicKey> out;
    for (const auto& m : inst->members) {
      const auto pk = tier::client::parse_pubkey_hex(m);
      if (!pk) {
        std::fprintf(stderr, "tier: multisig '%s' has a corrupt member\n",
                     ms_name.c_str());
        return std::nullopt;
      }
      out.push_back(*pk);
    }
    return out;
  }
  const auto genesis = tier::client::load_genesis(tier::client::network_name(), err);
  if (!genesis) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return std::nullopt;
  }
  const auto mod = tier::client::genesis_multisig(*genesis, err);
  if (!mod) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return std::nullopt;
  }
  return mod->members;
}

// Send a shard frame through tierd as `id` and report the outcome.
int submit_shard_frame(const tier::crypto::NodeIdentity& id,
                       const std::vector<std::uint8_t>& frame, const char* what) {
  auto session = open_session(id);
  if (!session) {
    return 1;
  }
  const auto r = session->submit_shard(frame);
  if (!r) {
    std::fputs("tier: tierd did not answer the submit\n", stderr);
    return 1;
  }
  const std::string detail(r->detail.begin(), r->detail.end());
  if (!r->ok) {
    std::fprintf(stderr, "tier: %s not submitted: %s\n", what, detail.c_str());
    return 1;
  }
  std::printf("%s %s\n", what, detail.c_str());
  std::printf("  (takes effect once the shard folds >= threshold approvals)\n");
  return 0;
}

int cmd_multisig_approve(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig approve <signer> <tx-hash> [--multisig <name>]
  if (args.size() != 5 && args.size() != 7) {
    return usage();
  }
  std::string ms_name;
  if (args.size() == 7) {
    if (args[5] != "--multisig") {
      return usage();
    }
    ms_name = args[6];
  }
  const auto tx = tier::client::parse_pubkey_hex(args[4]);  // any 32-byte hex
  if (!tx) {
    std::fputs("tier: <tx-hash> must be 64 hex characters\n", stderr);
    return 2;
  }
  tier::crypto::Digest256 tx_hash{};
  std::copy(tx->begin(), tx->end(), tx_hash.begin());
  const auto members = multisig_members(ms_name);
  if (!members) {
    return 1;
  }
  const auto id = unlock(ring, args[3]);
  if (!id) {
    return 1;
  }
  std::string err;
  const auto frame = tier::client::multisig_approve_frame(*members, *id, tx_hash, err);
  if (!frame) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  return submit_shard_frame(*id, *frame, "approval");
}

int cmd_multisig_set_config(const Keyring& ring,
                            const std::vector<std::string>& args) {
  // wallet multisig set-config <signer> --threshold <n> --member <x>...
  //     [--epoch <n>] [--multisig <name>]
  if (args.size() < 8) {
    return usage();
  }
  std::uint64_t threshold = 0;
  std::uint64_t epoch = 0;
  std::string ms_name;
  std::vector<tier::crypto::Ed25519PublicKey> new_members;
  std::set<std::string> seen;
  for (std::size_t i = 4; i < args.size(); i += 2) {
    if (i + 1 >= args.size()) {
      return usage();
    }
    const std::string& v = args[i + 1];
    if (args[i] == "--threshold" || args[i] == "--epoch") {
      const auto n = parse_u64(v);
      if (!n) {
        return usage();
      }
      (args[i] == "--threshold" ? threshold : epoch) = *n;
    } else if (args[i] == "--multisig") {
      ms_name = v;
    } else if (args[i] == "--member") {
      std::optional<tier::crypto::Ed25519PublicKey> pk =
          tier::client::parse_pubkey(v);
      if (!pk) {
        if (const auto e = ring.find(v)) {
          pk = e->pubkey;
        }
      }
      if (!pk) {
        std::fprintf(stderr,
                     "tier: member '%s' is neither a tier address nor a "
                     "wallet identity\n",
                     v.c_str());
        return 2;
      }
      if (!seen.insert(hex(*pk)).second) {
        std::fprintf(stderr, "tier: member %s listed twice\n", hex(*pk).c_str());
        return 2;
      }
      new_members.push_back(*pk);
    } else {
      return usage();
    }
  }
  if (threshold > 0xffff) {
    return usage();
  }
  const auto members = multisig_members(ms_name);
  if (!members) {
    return 1;
  }
  const auto id = unlock(ring, args[3]);
  if (!id) {
    return 1;
  }
  std::string err;
  const auto frame = tier::client::multisig_set_config_frame(
      *members, *id, epoch, static_cast<std::uint16_t>(threshold), new_members,
      err);
  if (!frame) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  return submit_shard_frame(*id, *frame, "set-config approval");
}

int cmd_multisig_send(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig send <label> --coin <i> --to <address> --amount <n>
  //     [--fee <n>] [--submit]
  if (args.size() < 10) {
    return usage();
  }
  std::optional<std::uint64_t> coin;
  std::optional<std::uint64_t> amount;
  std::uint64_t fee = 0;
  std::optional<tier::crypto::Ed25519PublicKey> to;
  bool submit = false;
  for (std::size_t i = 4; i < args.size(); ++i) {
    if (args[i] == "--submit") {
      submit = true;
      continue;
    }
    if (i + 1 >= args.size()) {
      return usage();
    }
    const std::string& v = args[++i];
    if (args[i - 1] == "--coin") {
      coin = parse_u64(v);
    } else if (args[i - 1] == "--amount") {
      amount = parse_u64(v);
    } else if (args[i - 1] == "--fee") {
      const auto f = parse_u64(v);
      if (!f) {
        return usage();
      }
      fee = *f;
    } else if (args[i - 1] == "--to") {
      to = tier::client::parse_pubkey(v);
    } else {
      return usage();
    }
  }
  if (!coin || !amount || !to) {
    std::fputs("tier: need --coin <index>, --to <address> and --amount <n>\n",
               stderr);
    return 2;
  }
  // Bind past the optional checks: this function is long enough that
  // clang-tidy's optional-access analysis would lose track of them.
  const std::uint64_t coin_index = *coin;
  const std::uint64_t amount_n = *amount;
  const tier::crypto::Ed25519PublicKey to_key = *to;
  if (!ring.find(args[3])) {
    std::fprintf(stderr, "tier: no wallet identity '%s'\n", args[3].c_str());
    return 1;
  }
  std::string err;
  const auto genesis_opt =
      tier::client::load_genesis(tier::client::network_name(), err);
  if (!genesis_opt) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  const tier::ledger::GenesisFile& genesis = *genesis_opt;
  const auto transfer_opt = tier::client::plan_module_spend(
      genesis, coin_index, tier::client::owner_id_of(to_key), amount_n, fee, err);
  if (!transfer_opt) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  const tier::ledger::Transfer& transfer = *transfer_opt;
  const auto tx_hash = tier::ledger::transfer_hash(transfer);
  const std::string tx_hex = tier::client::to_hex(tx_hash);
  std::printf("spend of module coin %llu: %llu to %s\n  tx hash: %s\n",
              static_cast<unsigned long long>(coin_index),
              static_cast<unsigned long long>(amount_n), hex(to_key).c_str(),
              tx_hex.c_str());
  if (!submit) {
    std::printf("  members approve with: tier wallet multisig approve <signer> %s\n"
                "  then commit with the same command plus --submit\n",
                tx_hex.c_str());
    return 0;
  }
  const auto id = unlock(ring, args[3]);
  if (!id) {
    return 1;
  }
  auto session_opt = open_session(*id);
  if (!session_opt) {
    return 1;
  }
  Session& session = *session_opt;
  const auto outcome_opt =
      session.submit_transfer(tier::ledger::encode_transfer_submit(transfer));
  if (!outcome_opt) {
    std::fputs("tier: tierd did not answer the submit\n", stderr);
    return 1;
  }
  const Session::SubmitOutcome* const outcome = &*outcome_opt;
  if (!outcome->ok) {
    const std::string why(outcome->detail.begin(), outcome->detail.end());
    std::fprintf(stderr,
                 "tier: not committed: %s\n  (are >= threshold approvals "
                 "folded on the shard?)\n",
                 why.c_str());
    return 1;
  }
  const auto commit = tier::client::verify_parcel(
      genesis,
      tier::crypto::ByteSpan(outcome->detail.data(), outcome->detail.size()));
  if (!commit || tier::ledger::transfer_hash(commit->transfer) != tx_hash) {
    std::fputs("tier: tierd returned a commit that does not verify\n", stderr);
    return 1;
  }
  std::printf("committed tx %s\n", tx_hex.c_str());
  // Deliver the parcel to the recipient, and keep it queued in our wallet DB
  // so `tier wallet resend <label>` can retry.
  auto w = wallet_for(ring, args[3]);
  tier::client::Wallet* const wallet = w ? &*w : nullptr;
  const auto msg_id = tier::client::new_msg_id();
  if (wallet != nullptr) {
    tier::cli::OutgoingParcel op;
    op.msg_id = tier::client::to_hex(msg_id);
    op.to_user = hex(to_key);
    op.parcel = outcome->detail;
    op.ts = static_cast<std::int64_t>(std::time(nullptr));
    wallet->store.add_outgoing(op);
  }
  const bool delivered = deliver_parcel(session, to_key, msg_id, outcome->detail);
  if (delivered && wallet != nullptr) {
    wallet->store.mark_delivered(tier::client::to_hex(msg_id));
  }
  std::printf("  parcel %s\n",
              delivered ? "handed to tierd for the recipient"
                        : "pending (recipient unknown to tierd; run "
                          "`tier wallet resend` later)");
  return 0;
}

#ifdef TIER_WITH_TUI
// tier messenger <label> [--db <path>]
// The interactive messenger. The identity is unlocked once here and its seed
// stays in memory while the UI runs (messages are signed constantly); history
// and contacts live in ~/.tier/messenger/<network>.db.
int cmd_messenger(const Keyring& ring, const std::vector<std::string>& args) {
  if (args.size() != 2 && args.size() != 4) {
    return usage();
  }
  const std::string& label = args[1];
  const std::string network = tier::client::network_name();
  const std::string home = tier::client::tier_home();
  std::string db_path = home + "/messenger/" + network + ".db";
  if (args.size() == 4) {
    if (args[2] != "--db") {
      return usage();
    }
    db_path = args[3];
  } else if (!tier::client::ensure_private_dir(home + "/messenger")) {
    std::fprintf(stderr, "tier: cannot create %s/messenger\n", home.c_str());
    return 1;
  }
  auto id = unlock(ring, label);
  if (!id) {
    return 1;
  }
  auto store = tier::messenger::Store::open(db_path);
  if (!store) {
    std::fprintf(stderr, "tier: cannot open %s\n", db_path.c_str());
    return 1;
  }
  tier::core::PeerId account{};
  const auto& pub = id->public_key();
  std::copy(pub.begin(), pub.end(), account.begin());
  // The UI shows our own alias from the store; seed it with the label.
  const std::string self_hex = hex(pub);
  if (const auto a = store->account_alias(self_hex); !a || a->empty()) {
    store->set_account_alias(self_hex, label);
  }
  tier::client::SessionTransport transport(tier::client::client_socket_path(),
                                           std::move(*id), network);
  return tier::messenger::run_ui(transport, *store, account);
}
#endif

int cmd_wallet(const std::vector<std::string>& args) {
  const Keyring wring(
      tier::client::wallet_keystore_dir(tier::client::tier_home()));
  if (args[1] == "id") {
    return cmd_id(wring, std::vector<std::string>(args.begin() + 1, args.end()));
  }
  if (args[1] == "balance" || args[1] == "list") {
    return cmd_wallet_view(wring, args);
  }
  if (args[1] == "pay") {
    return cmd_wallet_pay(wring, args);
  }
  if (args[1] == "receive") {
    return cmd_wallet_receive(wring, args);
  }
  if (args[1] == "resend") {
    return cmd_wallet_resend(wring, args);
  }
  if (args[1] == "multisig") {
    return cmd_wallet_multisig(wring, args);
  }
  return usage();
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
  if (args[0] == "wallet" && args.size() >= 2) {
    return cmd_wallet(args);
  }
#ifdef TIER_WITH_TUI
  if (args[0] == "messenger") {
    return cmd_messenger(ring, args);
  }
#endif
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
