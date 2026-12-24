// `tier` - the user-side client. It holds the user's identity (encrypted at
// rest in ~/.tier), signs and seals everything itself, and reaches the network
// only through the local tierd's gateway socket. tierd never sees a private key
// or a plaintext message.
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <array>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "keyring.hpp"
#include "paths.hpp"
#include "session.hpp"
#include "tier/app/registry.hpp"
#include "tier/core/version.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/random.hpp"
#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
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
      "  wallet consolidate <label> [--fee <n>]\n"
      "                             merge up to 16 smallest coins into one\n"
      "  wallet retry <label>       send unconfirmed spends again (each exactly as\n"
      "                             it was: a spend that missed quorum keeps its\n"
      "                             coins reserved until it commits)\n"
      "  wallet abandon <label> <tx-hash> [--yes]\n"
      "                             give up an unconfirmed spend, free its coins\n"
      "                             (unsafe if any validator voted for it)\n"
      "  wallet multisig create <label> --threshold <n> --member <label|address>...\n"
      "                             define a multisig (offline; no genesis needed)\n"
      "                             and print its genesis modules[] entry\n"
      "  wallet multisig add <label> <multisig-address>\n"
      "                             track an existing multisig by its address\n"
      "  wallet multisig ls         multisigs this wallet tracks, with addresses\n"
      "  wallet multisig show <multisig>\n"
      "                             live signers, balance, open proposals\n"
      "  wallet multisig balance <multisig>\n"
      "                             spendable, change on its way back, owed\n"
      "  wallet multisig proposals <multisig> [--all] [--from <id>]\n"
      "                             open (or all) proposals, 100 per page\n"
      "  wallet multisig proposal <multisig> <id> [--outputs]\n"
      "                             one proposal, its payments or signer set\n"
      "  wallet multisig propose <signer> <multisig> <address> <amount> [--memo <text>]\n"
      "  wallet multisig propose <signer> <multisig> --csv <file> [--memo <text>]\n"
      "                             propose a payment, or a payout list (one\n"
      "                             \"<address>,<amount>\" per line, any length);\n"
      "                             the proposer's approval is included\n"
      "  wallet multisig approve|reject <signer> <multisig> <id> [--yes]\n"
      "                             vote; at the threshold the shard pays it out\n"
      "                             (or fails it if the funds are short); with too\n"
      "                             many against it is rejected\n"
      "  wallet multisig withdraw <signer> <multisig> <id>\n"
      "                             withdraw your own open proposal\n"
      "  wallet multisig deliver <label> <multisig> <id>\n"
      "                             send an executed payout's parcels to its\n"
      "                             recipients (votes do it when they can)\n"
      "  wallet multisig set-config <signer> <multisig> --threshold <n>\n"
      "                    --member <label|address>...\n"
      "                             propose a new signer set (address unchanged;\n"
      "                             open proposals of the old set become stale)\n"
      "  (<multisig> is a label from `ls` - \"foundation\" is the genesis one - or\n"
      "   its address; `wallet pay` to a multisig address funds it)\n"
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

std::optional<tier::crypto::Digest256> digest_from_hex(const std::string& s) {
  const auto b = tier::client::parse_pubkey_hex(s);  // any 32-byte hex
  if (!b) {
    return std::nullopt;
  }
  tier::crypto::Digest256 d{};
  std::copy(b->begin(), b->end(), d.begin());
  return d;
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

// Hand a committed parcel to each distinct key in `to` (except `self`),
// queueing it in the wallet DB so `tier wallet resend` can retry.
struct Delivery {
  std::size_t sent = 0;    // handed to tierd
  std::size_t wanted = 0;  // distinct keys other than self
};
Delivery deliver_to_all(Session& session, tier::client::Wallet& w,
                        const std::vector<tier::crypto::Ed25519PublicKey>& to,
                        const tier::crypto::Ed25519PublicKey& self,
                        const std::vector<std::uint8_t>& parcel) {
  Delivery d;
  std::set<tier::crypto::Ed25519PublicKey> done;
  for (const auto& k : to) {
    if (k == self || !done.insert(k).second) {
      continue;
    }
    ++d.wanted;
    const auto msg_id = tier::client::new_msg_id();
    tier::cli::OutgoingParcel op;
    op.msg_id = tier::client::to_hex(msg_id);
    op.to_user = hex(k);
    op.parcel = parcel;
    op.ts = static_cast<std::int64_t>(std::time(nullptr));
    w.store.add_outgoing(op);
    if (deliver_parcel(session, k, msg_id, parcel)) {
      w.store.mark_delivered(op.msg_id);
      ++d.sent;
    }
  }
  return d;
}

// ---- Our own spends: kept until they commit ----
//
// A spend that missed quorum may still hold locks on some validators, and a
// DIFFERENT spend of the same coin could then split the committee and freeze
// the coin for good (payments-v0-design.md 6.4). So a spend is recorded as
// pending - its coins reserved - BEFORE it is sent, and only that same
// transfer is ever sent again, until it commits.

// Send pending spend `p` (again). On commit: take the parcel in (our coins
// spent, change recorded, the pending entry dropped) and hand it to its
// recipients. nullopt if it did not commit; it stays pending.
std::optional<std::vector<std::uint8_t>> send_pending(
    Session& session, tier::client::Wallet& w, const tier::cli::PendingSpend& p,
    const tier::crypto::Ed25519PublicKey& self, const std::string& retry_hint) {
  const auto t = tier::ledger::decode_transfer_submit(
      tier::crypto::ByteSpan(p.transfer.data(), p.transfer.size()));
  if (!t) {
    std::fprintf(stderr,
                 "tier: unconfirmed spend %s is unreadable; `tier wallet "
                 "abandon` it\n",
                 p.tx_hash.c_str());
    return std::nullopt;
  }
  const auto tx_hash = tier::ledger::transfer_hash(*t);
  const auto outcome = session.submit_transfer(p.transfer);
  if (!outcome || !outcome->ok) {
    const std::string why =
        outcome ? std::string(outcome->detail.begin(), outcome->detail.end())
                : std::string("tierd did not answer the submit");
    std::fprintf(stderr,
                 "tier: not committed: %s\n"
                 "  spend %s is kept and its coins stay reserved; send the same\n"
                 "  one again with `%s` (a different spend of these coins could\n"
                 "  freeze them)\n",
                 why.c_str(), p.tx_hash.c_str(), retry_hint.c_str());
    return std::nullopt;
  }
  const auto commit = tier::client::verify_parcel(
      w.genesis,
      tier::crypto::ByteSpan(outcome->detail.data(), outcome->detail.size()));
  if (!commit || tier::ledger::transfer_hash(commit->transfer) != tx_hash) {
    std::fputs("tier: tierd returned a commit that does not verify for this "
               "transfer; the spend stays pending\n",
               stderr);
    return std::nullopt;
  }
  (void)tier::client::ingest_parcel(w, outcome->detail);
  w.store.drop_pending(p.tx_hash);
  std::vector<tier::crypto::Ed25519PublicKey> to;
  for (const auto& r : p.recipients) {
    if (const auto k = tier::client::parse_pubkey_hex(r)) {
      to.push_back(*k);
    }
  }
  const Delivery d = deliver_to_all(session, w, to, self, outcome->detail);
  std::printf("committed tx %s\n  parcel handed to tierd for %zu of %zu "
              "recipient(s)%s\n",
              tier::client::to_hex(tx_hash).c_str(), d.sent, d.wanted,
              d.sent < d.wanted ? "; run `tier wallet resend` for the rest" : "");
  return outcome->detail;
}

// Record spend `t` of coins owned by `owner_hex` (our key's owner id, or a
// multisig's MDA) as pending, its coins reserved, then send it.
std::optional<std::vector<std::uint8_t>> submit_new_spend(
    Session& session, tier::client::Wallet& w, const tier::ledger::Transfer& t,
    const std::string& owner_hex,
    const std::vector<tier::crypto::Ed25519PublicKey>& recipients,
    const tier::crypto::Ed25519PublicKey& self, const std::string& retry_hint) {
  tier::cli::PendingSpend p;
  p.tx_hash = tier::client::to_hex(tier::ledger::transfer_hash(t));
  p.owner_id = owner_hex;
  p.transfer = tier::ledger::encode_transfer_submit(t);
  for (const auto& r : recipients) {
    p.recipients.push_back(hex(r));
  }
  p.ts = static_cast<std::int64_t>(std::time(nullptr));
  std::vector<std::string> coin_ids;
  coin_ids.reserve(t.body.inputs.size());
  for (const auto& in : t.body.inputs) {
    coin_ids.push_back(tier::client::to_hex(in.coin_id));
  }
  if (!w.store.reserve_spend(p, coin_ids)) {
    std::fputs("tier: a coin of this spend is already spent or in another "
               "unconfirmed spend (`tier wallet balance` lists them)\n",
               stderr);
    return std::nullopt;
  }
  return send_pending(session, w, p, self, retry_hint);
}

// Before a new spend: send our unconfirmed ones again (each only as itself).
void resend_pending_spends(Session& session, tier::client::Wallet& w,
                           const std::string& owner_hex,
                           const tier::crypto::Ed25519PublicKey& self,
                           const std::string& retry_hint) {
  for (const auto& p : w.store.pending_spends(owner_hex)) {
    std::printf("sending unconfirmed spend %s again\n", p.tx_hash.c_str());
    (void)send_pending(session, w, p, self, retry_hint);
  }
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
    const auto pending = w->store.pending_spends(w->owner_hex);
    if (!pending.empty()) {
      std::uint64_t held = 0;
      for (const auto& c : w->store.coins()) {
        if (c.owner_id == w->owner_hex && c.status == 1 && c.asset_id == 0) {
          held += c.amount;
        }
      }
      std::printf("in %zu unconfirmed spend(s): %llu (asset 0); `tier wallet "
                  "retry %s` sends them again\n",
                  pending.size(), static_cast<unsigned long long>(held),
                  args[2].c_str());
    }
    return 0;
  }
  for (const auto& c : w->store.coins()) {
    if (c.owner_id != w->owner_hex) {
      continue;
    }
    const std::string state =
        c.status == 0   ? std::string("spendable")
        : c.status == 1 ? "in unconfirmed spend " + c.spent_tx.substr(0, 16)
        : c.status == 2 ? std::string("spent")
                        : std::string("?");
    std::printf("%s  asset=%u amount=%llu %s %s\n", c.coin_id.c_str(),
                c.asset_id, static_cast<unsigned long long>(c.amount),
                c.source == 0 ? "genesis" : "tx", state.c_str());
  }
  return 0;
}

// Pay into a multisig (owner kind 3 = its MDA).
int pay_to_multisig(const Keyring& ring, const std::string& label,
                    const tier::crypto::Digest256& mda, std::uint64_t amount,
                    std::uint64_t fee) {
  auto w = wallet_for(ring, label);
  if (!w) {
    return 1;
  }
  const auto id = unlock(ring, label);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  // Check the multisig is live first: paying a module address nobody runs
  // would lock the coins forever. The shard takes the payment in by itself
  // (the validators report the commit), so no parcel goes to its signers.
  const auto st_reply = session->query_module(mda, tier::modules::multisig::query_config());
  const auto st = st_reply && st_reply->ok
                      ? tier::modules::multisig::decode_config_view(tier::crypto::ByteSpan(
                            st_reply->state.data(), st_reply->state.size()))
                      : std::nullopt;
  if (!st) {
    const std::string why =
        st_reply ? std::string(st_reply->state.begin(), st_reply->state.end())
                 : std::string("tierd did not answer");
    std::fprintf(stderr,
                 "tier: %s is not a live multisig of this network (%s); not "
                 "paying\n",
                 tier::client::module_address_of(mda).c_str(), why.c_str());
    return 1;
  }
  const std::string retry_hint = "tier wallet retry " + label;
  resend_pending_spends(*session, *w, w->owner_hex, id->public_key(), retry_hint);
  std::string err;
  const auto spend = tier::client::plan_payment_to(
      *w, *id, tier::ledger::Owner{tier::codec::kOwnerKindModule, mda}, amount,
      fee, err);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  if (!submit_new_spend(*session, *w, spend->transfer, w->owner_hex, {},
                        id->public_key(), retry_hint)) {
    return 1;
  }
  std::printf("  paid %llu into multisig %s\n",
              static_cast<unsigned long long>(amount),
              tier::client::module_address_of(mda).c_str());
  return 0;
}

int cmd_wallet_pay(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet pay <label> <address> <amount> [--fee <n>]
  if (args.size() != 5 && args.size() != 7) {
    return usage();
  }
  const auto to = tier::client::parse_recipient(args[3]);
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
    std::fputs("tier: <address> must be a valid tier (person or multisig) "
               "address and <amount> a whole number\n",
               stderr);
    return 2;
  }
  if (to->module) {
    return pay_to_multisig(ring, args[2], to->mda, *amount, fee);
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
  if (!session) {
    return 1;
  }
  const std::string retry_hint = "tier wallet retry " + args[2];
  resend_pending_spends(*session, *w, w->owner_hex, id->public_key(), retry_hint);
  std::string err;
  const auto spend = tier::client::plan_payment(
      *w, *id, tier::client::owner_id_of(to->key), *amount, fee, err);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  return submit_new_spend(*session, *w, spend->transfer, w->owner_hex, {to->key},
                          id->public_key(), retry_hint)
             ? 0
             : 1;
}

int cmd_wallet_consolidate(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet consolidate <label> [--fee <n>]
  if (args.size() != 3 && args.size() != 5) {
    return usage();
  }
  std::uint64_t fee = 0;
  if (args.size() == 5) {
    const auto f = args[3] == "--fee" ? parse_u64(args[4]) : std::nullopt;
    if (!f) {
      return usage();
    }
    fee = *f;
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
  if (!session) {
    return 1;
  }
  const std::string retry_hint = "tier wallet retry " + args[2];
  resend_pending_spends(*session, *w, w->owner_hex, id->public_key(), retry_hint);
  std::string err;
  const auto spend = tier::client::plan_consolidation(*w, *id, fee, err);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  std::printf("merging %zu coins into one\n", spend->coins.size());
  return submit_new_spend(*session, *w, spend->transfer, w->owner_hex, {},
                          id->public_key(), retry_hint)
             ? 0
             : 1;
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
                    static_cast<unsigned long long>(c.amount), addr(in->sender).c_str());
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

// ---- tier wallet multisig ----
//
// A multisig is named by a local label (created, added, or "foundation" - the
// genesis instance) or by its address. Its whole state - signers, proposals,
// balances - lives in its shard and is read from the committee's replicas
// through tierd (Session::query_module), never from a local copy. Members act
// with signed requests; the shard executes approved proposals on its own (the
// validators submit the transfers), so nobody has to stay online for a payout.

namespace ms = tier::modules::multisig;

int cmd_multisig_create(const Keyring& ring, const std::vector<std::string>& args) {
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
    std::fprintf(stderr, "tier: need 1..%zu --member and --threshold in 1..members\n",
                 ms::kMaxMembers);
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
  std::printf("  address: %s\n", tier::client::module_address_of(mda).c_str());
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

struct MultisigRef {
  tier::crypto::Digest256 mda{};
  std::string label;  // empty if the wallet does not track it
};

// Track the genesis multisig (quietly: no genesis yet is fine).
void track_genesis_multisig(tier::cli::WalletStore& store) {
  std::string err;
  if (const auto g =
          tier::client::load_genesis(tier::client::network_name(), err)) {
    tier::client::register_genesis_multisig(store, *g);
  }
}

std::optional<MultisigRef> resolve_multisig(const std::string& name) {
  auto store = unbound_wallet_store();
  if (!store) {
    return std::nullopt;
  }
  track_genesis_multisig(*store);
  MultisigRef ref;
  if (const auto mda = tier::client::parse_module_address(name)) {
    ref.mda = *mda;
    if (const auto m = store->multisig_by_mda(tier::client::to_hex(*mda))) {
      ref.label = m->label;
    }
    return ref;
  }
  const auto m = store->multisig(name);
  const auto mda = m ? digest_from_hex(m->mda) : std::nullopt;
  if (!m || !mda) {
    std::fprintf(stderr,
                 "tier: no multisig '%s' (see `tier wallet multisig ls`, or "
                 "give its address)\n",
                 name.c_str());
    return std::nullopt;
  }
  ref.mda = *mda;
  ref.label = m->label;
  return ref;
}

std::string display_name(const MultisigRef& r) {
  return r.label.empty() ? tier::client::module_address_of(r.mda) : r.label;
}

// Ask the multisig a query through `session`, or anonymously when null.
// Prints why and returns nullopt when there is no answer.
std::optional<std::vector<std::uint8_t>> ask_multisig(Session* session,
                                                      const tier::crypto::Digest256& mda,
                                                      const std::vector<std::uint8_t>& q) {
  std::optional<Session::ModuleStateOutcome> r;
  if (session != nullptr) {
    r = session->query_module(mda, q);
  } else {
    std::string err;
    r = tier::client::query_module_anonymous(tier::client::client_socket_path(), mda, q,
                                             err);
    if (!r) {
      std::fprintf(stderr, "tier: %s\n", err.c_str());
      return std::nullopt;
    }
  }
  if (!r) {
    std::fputs("tier: tierd did not answer the multisig query\n", stderr);
    return std::nullopt;
  }
  if (!r->ok) {
    std::fprintf(stderr, "tier: cannot read the multisig: %s\n",
                 std::string(r->state.begin(), r->state.end()).c_str());
    return std::nullopt;
  }
  return std::move(r->state);
}

template <class T, class Decode>
std::optional<T> read_multisig(Session* session, const tier::crypto::Digest256& mda,
                               const std::vector<std::uint8_t>& q, Decode decode) {
  const auto bytes = ask_multisig(session, mda, q);
  if (!bytes) {
    return std::nullopt;
  }
  auto v = decode(tier::crypto::ByteSpan(bytes->data(), bytes->size()));
  if (!v) {
    std::fputs("tier: the committee's answer about the multisig does not decode\n",
               stderr);
  }
  return v;
}

std::optional<ms::ConfigView> multisig_config(Session* session,
                                              const tier::crypto::Digest256& mda) {
  auto c = read_multisig<ms::ConfigView>(session, mda, ms::query_config(),
                                         ms::decode_config_view);
  if (!c && session == nullptr) {
    std::fprintf(stderr, "tier: %s is not a live multisig of this network\n",
                 tier::client::module_address_of(mda).c_str());
  }
  return c;
}

std::optional<ms::ProposalView> multisig_proposal(Session* session,
                                                  const tier::crypto::Digest256& mda,
                                                  std::uint64_t id) {
  const auto p = read_multisig<std::optional<ms::ProposalView>>(
      session, mda, ms::query_proposal(id), ms::decode_proposal_view);
  if (!p) {
    return std::nullopt;
  }
  if (!*p) {
    std::fprintf(stderr, "tier: no proposal %llu (ended proposals are pruned in time)\n",
                 static_cast<unsigned long long>(id));
    return std::nullopt;
  }
  return *p;
}

// Every output of spend proposal `id`, read page by page.
std::optional<std::vector<ms::PayOutput>> multisig_outputs(Session* session,
                                                           const tier::crypto::Digest256& mda,
                                                           std::uint64_t id,
                                                           std::uint32_t count) {
  std::vector<ms::PayOutput> all;
  all.reserve(count);
  while (all.size() < count) {
    const auto page = read_multisig<std::vector<ms::PayOutput>>(
        session, mda,
        ms::query_outputs(id, static_cast<std::uint32_t>(all.size()),
                          static_cast<std::uint16_t>(ms::kMaxOutputsPerRequest)),
        ms::decode_outputs_view);
    if (!page || page->empty()) {
      std::fputs("tier: could not read all outputs of the proposal\n", stderr);
      return std::nullopt;
    }
    all.insert(all.end(), page->begin(), page->end());
  }
  return all;
}

// "<address> (<label>)" for our own keys, else the address.
std::string who(const std::vector<tier::client::KeyEntry>& keys,
                const tier::crypto::Ed25519PublicKey& k) {
  for (const auto& e : keys) {
    if (e.pubkey == k) {
      return addr(k) + " (" + e.label + ")";
    }
  }
  return addr(k);
}

std::string recipient_of(const ms::PayOutput& o, const std::vector<tier::client::KeyEntry>& keys) {
  if (o.owner.kind == tier::codec::kOwnerKindModule) {
    return "multisig " + tier::client::module_address_of(o.owner.id);
  }
  return o.hint ? who(keys, *o.hint) : std::string("?");
}

void print_proposal_line(const ms::ProposalView& p, const ms::ConfigView& c) {
  std::printf("  #%-6llu %-9s %-6s", static_cast<unsigned long long>(p.id),
              ms::status_name(p.status), p.kind == ms::kKindSpend ? "spend" : "config");
  if (p.kind == ms::kKindSpend) {
    std::printf(" %llu (asset %u) to %u recipient(s)", static_cast<unsigned long long>(p.total),
                p.asset_id, p.outputs);
  }
  std::printf("  yes %zu no %zu of %u", p.yes.size(), p.no.size(),
              static_cast<unsigned>(c.signers.threshold));
  if (p.status == ms::Status::executing) {
    std::printf("  paid %u/%u", p.cursor, p.outputs);
  }
  if (p.status == ms::Status::failed && p.fail == ms::FailReason::insufficient_funds) {
    std::printf("  (not enough funds when approved)");
  }
  std::printf("\n");
}

void print_signers(const ms::SignerConfig& s, const std::vector<tier::client::KeyEntry>& keys,
                   const char* indent) {
  std::printf("%s%u of %zu\n", indent, static_cast<unsigned>(s.threshold), s.members.size());
  for (std::size_t i = 0; i < s.members.size(); ++i) {
    std::printf("%s  [%zu] %s\n", indent, i, who(keys, s.members[i]).c_str());
  }
}

bool confirm(const char* question) {
  FILE* tty = std::fopen("/dev/tty", "r+");
  if (tty == nullptr) {
    std::fputs("tier: no terminal to confirm on; pass --yes\n", stderr);
    return false;
  }
  std::fprintf(tty, "%s [y/N] ", question);
  std::fflush(tty);
  std::array<char, 16> buf{};
  const bool yes = std::fgets(buf.data(), static_cast<int>(buf.size()), tty) != nullptr &&
                   (buf[0] == 'y' || buf[0] == 'Y');
  std::fclose(tty);
  return yes;
}

// A member acting on a multisig: its unlocked identity, a session, the live
// config and its position in the signer set. Kept in place (the session refers
// to the identity).
struct Acting {
  explicit Acting(tier::crypto::NodeIdentity i) : id(std::move(i)) {}
  Acting(const Acting&) = delete;
  Acting& operator=(const Acting&) = delete;
  Acting(Acting&&) = delete;
  Acting& operator=(Acting&&) = delete;
  ~Acting() = default;

  tier::crypto::NodeIdentity id;
  std::unique_ptr<Session> session;
  ms::ConfigView cfg;
  std::uint16_t member = 0;
};

std::unique_ptr<Acting> act_as(const Keyring& ring, const std::string& signer,
                             const MultisigRef& ref) {
  const auto entry = ring.find(signer);
  if (!entry) {
    std::fprintf(stderr, "tier: no wallet identity '%s' (see `tier wallet id ls`)\n",
                 signer.c_str());
    return nullptr;
  }
  auto cfg = multisig_config(nullptr, ref.mda);
  if (!cfg) {
    return nullptr;
  }
  const auto me = tier::client::member_index(cfg->signers.members, entry->pubkey);
  if (!me) {
    std::fprintf(stderr, "tier: '%s' is not a signer of %s\n", signer.c_str(),
                 display_name(ref).c_str());
    return nullptr;
  }
  auto id = unlock(ring, signer);
  if (!id) {
    return nullptr;
  }
  auto a = std::make_unique<Acting>(std::move(*id));
  try {
    a->session = std::make_unique<Session>(tier::client::client_socket_path(), a->id,
                                           tier::client::network_name());
  } catch (const std::exception& e) {
    std::fprintf(stderr, "tier: %s\n", e.what());
    return nullptr;
  }
  a->cfg = std::move(*cfg);
  a->member = *me;
  return a;
}

std::optional<ms::MemberView> member_state(Acting& a, const tier::crypto::Digest256& mda) {
  return read_multisig<ms::MemberView>(&*a.session, mda,
                                       ms::query_member(a.cfg.epoch, a.member),
                                       ms::decode_member_view);
}

bool nonce_used(const ms::MemberView& m, std::uint64_t nonce) {
  if (nonce < m.nonce_floor) {
    return true;
  }
  const std::uint64_t off = nonce - m.nonce_floor;
  return off < 64 && ((m.nonce_bits >> off) & 1U) != 0;
}

// Send signed requests `bodies` (op, body) with consecutive nonces from the
// member's lowest unused one, at most half the nonce window in flight, and
// wait until the shard took each. Returns how many took effect, in order (a
// refused request stops the run: the ones after it are not sent).
std::size_t send_requests(Acting& a, const MultisigRef& ref,
                          const std::vector<std::pair<std::uint8_t, std::vector<std::uint8_t>>>& reqs) {
  auto m = member_state(a, ref.mda);
  if (!m) {
    return 0;
  }
  std::uint64_t next = m->nonce_floor;
  std::size_t done = 0;
  constexpr std::size_t kBatch = ms::kNonceWindow / 2;
  while (done < reqs.size()) {
    const std::size_t end = std::min(reqs.size(), done + kBatch);
    const std::uint64_t first = next;
    for (std::size_t i = done; i < end; ++i) {
      const auto& [op, body] = reqs[i];
      const auto req = tier::client::multisig_request(ref.mda, a.cfg.epoch, a.member, next++,
                                                      op, body, a.id);
      const auto r = a.session->submit_shard(tier::client::shard_submit_frame(req));
      if (!r || !r->ok) {
        const std::string why = r ? std::string(r->detail.begin(), r->detail.end())
                                  : std::string("tierd did not answer");
        std::fprintf(stderr, "tier: request not delivered: %s\n", why.c_str());
        return done;
      }
    }
    // Wait for the shard to order them (a refused one never uses its nonce).
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    std::size_t taken = 0;
    while (std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      m = member_state(a, ref.mda);
      if (!m) {
        continue;
      }
      taken = 0;
      while (done + taken < end && nonce_used(*m, first + taken)) {
        ++taken;
      }
      if (done + taken == end) {
        break;
      }
    }
    done += taken;
    if (done < end) {
      std::fprintf(stderr,
                   "tier: the shard did not take request %zu of %zu (refused - e.g. the\n"
                   "  proposal changed or ended - or not ordered yet); check with\n"
                   "  `tier wallet multisig proposals %s`\n",
                   done + 1, reqs.size(), display_name(ref).c_str());
      return done;
    }
  }
  return done;
}

std::optional<std::uint64_t> parse_id(const std::string& s) {
  const auto v = s.empty() ? std::nullopt : parse_u64(s[0] == '#' ? s.substr(1) : s);
  if (!v || *v == 0) {
    std::fputs("tier: <id> must be a proposal number (see `tier wallet multisig "
               "proposals`)\n",
               stderr);
    return std::nullopt;
  }
  return v;
}

// Deliver the committed transfers of executed spend proposal `p` to its key
// recipients (bare commits: body + certificate), from `self`'s wallet, which
// queues what tierd did not take for `tier wallet resend`.
int deliver_payout(Session& session, tier::client::Wallet& w,
                   const tier::crypto::Ed25519PublicKey& self, const MultisigRef& ref,
                   const ms::ProposalView& p) {
  const auto outs = multisig_outputs(&session, ref.mda, p.id, p.outputs);
  if (!outs) {
    return 1;
  }
  std::map<tier::crypto::Digest256, tier::crypto::Ed25519PublicKey> hint_of;
  for (const auto& o : *outs) {
    if (o.hint) {
      hint_of.emplace(o.owner.id, *o.hint);
    }
  }
  std::size_t sent = 0;
  std::size_t wanted = 0;
  std::uint32_t from = 0;
  while (from < p.paid) {
    const auto page = read_multisig<std::vector<ms::ParentView>>(
        &session, ref.mda, ms::query_paid(p.id, from, 64), ms::decode_paid_view);
    if (!page || page->empty()) {
      std::fputs("tier: could not read the committed transfers\n", stderr);
      return 1;
    }
    for (const auto& t : *page) {
      const auto body =
          tier::codec::decode_transfer_body(tier::crypto::ByteSpan(t.body.data(), t.body.size()));
      const auto cert = tier::codec::decode_certificate(
          tier::crypto::ByteSpan(t.certificate.data(), t.certificate.size()));
      if (!body || !cert) {
        continue;
      }
      const tier::codec::TransferBody& tb = *body;
      const tier::codec::Certificate& tc = *cert;
      std::vector<tier::crypto::Ed25519PublicKey> to;
      for (const auto& o : tb.outputs) {
        if (const auto it = hint_of.find(o.owner.id); it != hint_of.end()) {
          to.push_back(it->second);
        }
      }
      const auto parcel = tier::client::encode_bare_commit(tb, tc);
      const Delivery d = deliver_to_all(session, w, to, self, parcel);
      sent += d.sent;
      wanted += d.wanted;
    }
    from += static_cast<std::uint32_t>(page->size());
  }
  std::printf("delivered %zu of %zu parcel(s) of proposal #%llu%s\n", sent, wanted,
              static_cast<unsigned long long>(p.id),
              sent < wanted ? "; `tier wallet resend` retries the rest" : "");
  return 0;
}

// After a vote: report where the proposal stands; once executed, deliver.
int after_vote(Acting& a, const Keyring& ring, const std::string& signer,
               const MultisigRef& ref, std::uint64_t id) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  std::optional<ms::ProposalView> p;
  for (;;) {
    p = multisig_proposal(&*a.session, ref.mda, id);
    if (!p || p->status != ms::Status::executing ||
        std::chrono::steady_clock::now() >= deadline) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }
  if (!p) {
    return 1;
  }
  print_proposal_line(*p, a.cfg);
  if (p->status == ms::Status::executed && p->kind == ms::kKindSpend) {
    auto w = wallet_for(ring, signer);
    return w ? deliver_payout(*a.session, *w, a.id.public_key(), ref, *p) : 1;
  }
  if (p->status == ms::Status::executing) {
    std::printf("still executing (the validators submit its transfers); deliver the\n"
                "parcels once it is done: tier wallet multisig deliver <label> %s %llu\n",
                display_name(ref).c_str(), static_cast<unsigned long long>(id));
  } else if (p->status == ms::Status::active) {
    std::printf("other signers run: tier wallet multisig approve <signer> %s %llu\n",
                display_name(ref).c_str(), static_cast<unsigned long long>(id));
  }
  return 0;
}

int cmd_multisig_ls() {
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  track_genesis_multisig(*store);
  const auto all = store->multisigs();
  std::printf("%zu multisig(s)\n", all.size());
  for (const auto& m : all) {
    const auto mda = digest_from_hex(m.mda);
    std::printf("  %-16s %s\n", m.label.c_str(),
                mda ? tier::client::module_address_of(*mda).c_str() : m.mda.c_str());
  }
  return 0;
}

int cmd_multisig_add(const std::vector<std::string>& args) {
  // wallet multisig add <label> <multisig-address>
  if (args.size() != 5) {
    return usage();
  }
  const std::string& label = args[3];
  if (!Keyring::valid_label(label)) {
    std::fputs("tier: multisig label must be 1-32 chars of a-z, 0-9, '_' or '-'\n",
               stderr);
    return 2;
  }
  const auto mda = tier::client::parse_module_address(args[4]);
  if (!mda) {
    std::fputs("tier: not a multisig address (a person's address or a typo?)\n", stderr);
    return 2;
  }
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  const std::string mda_hex = tier::client::to_hex(*mda);
  if (const auto m = store->multisig_by_mda(mda_hex)) {
    std::fprintf(stderr, "tier: already tracked as '%s'\n", m->label.c_str());
    return 2;
  }
  tier::cli::WalletMultisig m;
  m.label = label;
  m.mda = mda_hex;  // signers/threshold always come from the live state
  if (!store->add_multisig(m)) {
    std::fprintf(stderr, "tier: multisig '%s' already exists\n", label.c_str());
    return 2;
  }
  std::printf("tracking multisig '%s' %s\n", label.c_str(),
              tier::client::module_address_of(*mda).c_str());
  return 0;
}

void print_assets(const std::vector<ms::AssetView>& assets, const char* indent) {
  if (assets.empty()) {
    std::printf("%sno funds\n", indent);
  }
  for (const auto& a : assets) {
    std::printf("%sasset %u: %llu spendable", indent, a.asset_id,
                static_cast<unsigned long long>(a.free));
    if (a.change > 0) {
      std::printf(", %llu on its way back (change)",
                  static_cast<unsigned long long>(a.change));
    }
    if (a.reserved > 0) {
      std::printf(", %llu owed to approved proposals",
                  static_cast<unsigned long long>(a.reserved));
    }
    std::printf("\n");
  }
}

int cmd_multisig_balance(const std::vector<std::string>& args) {
  // wallet multisig balance <multisig>
  if (args.size() != 4) {
    return usage();
  }
  const auto ref_opt = resolve_multisig(args[3]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const auto assets = read_multisig<std::vector<ms::AssetView>>(
      nullptr, ref.mda, ms::query_assets(), ms::decode_assets_view);
  if (!assets) {
    return 1;
  }
  std::printf("multisig %s  %s\n", display_name(ref).c_str(),
              tier::client::module_address_of(ref.mda).c_str());
  print_assets(*assets, "  ");
  return 0;
}

int cmd_multisig_show(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig show <multisig>
  if (args.size() != 4) {
    return usage();
  }
  const auto ref_opt = resolve_multisig(args[3]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const auto cfg = multisig_config(nullptr, ref.mda);
  const auto assets = read_multisig<std::vector<ms::AssetView>>(
      nullptr, ref.mda, ms::query_assets(), ms::decode_assets_view);
  const auto open = read_multisig<std::vector<ms::ProposalView>>(
      nullptr, ref.mda, ms::query_proposals(1, 200, true), ms::decode_proposals_view);
  if (!cfg || !assets || !open) {
    return 1;
  }
  const auto keys = ring.list();
  std::printf("multisig %s\n  address: %s\n", display_name(ref).c_str(),
              tier::client::module_address_of(ref.mda).c_str());
  std::printf("  signers (config epoch %llu): ", static_cast<unsigned long long>(cfg->epoch));
  print_signers(cfg->signers, keys, "");
  print_assets(*assets, "  ");
  std::printf("  proposals so far: %llu\n",
              static_cast<unsigned long long>(cfg->next_id - 1));
  std::printf("  open proposals%s: %zu\n", open->size() >= 200 ? " (first 200)" : "",
              open->size());
  for (const auto& p : *open) {
    print_proposal_line(p, *cfg);
  }
  return 0;
}

int cmd_multisig_proposals(const std::vector<std::string>& args) {
  // wallet multisig proposals <multisig> [--all] [--from <id>]
  if (args.size() < 4) {
    return usage();
  }
  bool all = false;
  std::uint64_t from = 1;
  for (std::size_t i = 4; i < args.size(); ++i) {
    if (args[i] == "--all") {
      all = true;
    } else if (args[i] == "--from" && i + 1 < args.size()) {
      const auto v = parse_u64(args[++i]);
      if (!v) {
        return usage();
      }
      from = *v;
    } else {
      return usage();
    }
  }
  const auto ref_opt = resolve_multisig(args[3]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const auto cfg_opt = multisig_config(nullptr, ref.mda);
  const auto list_opt = read_multisig<std::vector<ms::ProposalView>>(
      nullptr, ref.mda, ms::query_proposals(from, 100, !all), ms::decode_proposals_view);
  if (!cfg_opt || !list_opt) {
    return 1;
  }
  const ms::ConfigView& cfg = *cfg_opt;
  const std::vector<ms::ProposalView>& list = *list_opt;
  std::printf("%zu %sproposal(s) from #%llu\n", list.size(), all ? "" : "open ",
              static_cast<unsigned long long>(from));
  for (const auto& p : list) {
    print_proposal_line(p, cfg);
  }
  if (list.size() >= 100) {
    const std::uint64_t next = list.back().id + 1;
    std::printf("more: --from %llu\n", static_cast<unsigned long long>(next));
  }
  return 0;
}

int cmd_multisig_proposal(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig proposal <multisig> <id> [--outputs]
  if (args.size() != 5 && !(args.size() == 6 && args[5] == "--outputs")) {
    return usage();
  }
  const bool every = args.size() == 6;
  const auto ref_opt = resolve_multisig(args[3]);
  const auto id_opt = parse_id(args[4]);
  if (!ref_opt || !id_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const std::uint64_t id = *id_opt;
  const auto cfg_opt = multisig_config(nullptr, ref.mda);
  if (!cfg_opt) {
    return 1;
  }
  const auto p_opt = multisig_proposal(nullptr, ref.mda, id);
  if (!p_opt) {
    return 1;
  }
  const ms::ProposalView* p = &*p_opt;
  const auto keys = ring.list();
  print_proposal_line(*p, *cfg_opt);
  std::printf("  created by [%u] (config epoch %llu), content %s\n",
              static_cast<unsigned>(p->creator), static_cast<unsigned long long>(p->epoch),
              tier::client::to_hex(p->digest).c_str());
  if (p->kind == ms::kKindConfig) {
    if (p->config) {
      std::printf("  new signer set: ");
      print_signers(*p->config, keys, "  ");
    }
    return 0;
  }
  const std::uint32_t shown = every ? p->outputs : std::min<std::uint32_t>(p->outputs, 20);
  const auto outs = multisig_outputs(nullptr, ref.mda, p->id, shown);
  if (!outs) {
    return 1;
  }
  for (const auto& o : *outs) {
    std::printf("    %llu to %s\n", static_cast<unsigned long long>(o.amount),
                recipient_of(o, keys).c_str());
  }
  if (shown < p->outputs) {
    std::printf("    ... %u more (--outputs lists all)\n", p->outputs - shown);
  }
  return 0;
}

int cmd_multisig_propose(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig propose|send <signer> <multisig> <address> <amount> [--memo <text>]
  // wallet multisig propose <signer> <multisig> --csv <file> [--memo <text>]
  if (args.size() < 7) {
    return usage();
  }
  const std::string& signer = args[3];
  std::vector<ms::PayOutput> outs;
  if (args[5] == "--csv") {
    std::ifstream f(args[6]);
    if (!f) {
      std::fprintf(stderr, "tier: cannot read %s\n", args[6].c_str());
      return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    std::string err;
    auto list = tier::client::parse_payouts(text, err);
    if (!list) {
      std::fprintf(stderr, "tier: %s: %s\n", args[6].c_str(), err.c_str());
      return 2;
    }
    outs = std::move(*list);
  } else {
    const auto amount = parse_u64(args[6]);
    const auto o = amount ? tier::client::payout_to(args[5], *amount) : std::nullopt;
    if (!o) {
      std::fputs("tier: <address> must be a tier address (person or multisig) and <amount> a "
                 "positive whole number\n",
                 stderr);
      return 2;
    }
    outs.push_back(*o);
  }
  tier::crypto::Digest256 memo{};
  if (args.size() > 7) {
    if (args.size() != 9 || args[7] != "--memo") {
      return usage();
    }
    memo = tier::crypto::sha256(tier::crypto::ByteSpan(
        reinterpret_cast<const std::uint8_t*>(args[8].data()), args[8].size()));
  }
  std::uint64_t total = 0;
  for (const auto& o : outs) {
    if (o.amount > std::numeric_limits<std::uint64_t>::max() - total) {
      std::fputs("tier: the payout total overflows\n", stderr);
      return 2;
    }
    total += o.amount;
  }
  const auto ref_opt = resolve_multisig(args[4]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  auto a = act_as(ring, signer, ref);
  if (!a) {
    return 1;
  }
  // One request carries at most kMaxOutputsPerRequest outputs: a longer list is
  // created as a draft, appended to, and opened for votes at the end.
  const std::size_t per = ms::kMaxOutputsPerRequest;
  const bool one = outs.size() <= per;
  std::vector<ms::PayOutput> first(outs.begin(),
                                   outs.begin() + static_cast<std::ptrdiff_t>(std::min(per, outs.size())));
  ms::CreateSpend cs;
  cs.memo_hash = memo;
  cs.outputs = first;
  cs.open = one;
  const std::uint64_t before = a->cfg.next_id;
  if (send_requests(*a, ref, {{ms::kOpCreate, ms::encode_create_spend(cs)}}) != 1) {
    return 1;
  }
  // Find the proposal we just created: ours, its first chunk's content.
  const tier::crypto::Digest256 want = ms::spend_digest(first);
  std::uint64_t id = 0;  // 0: not found
  const auto list = read_multisig<std::vector<ms::ProposalView>>(
      &*a->session, ref.mda, ms::query_proposals(before, 200, false), ms::decode_proposals_view);
  if (list) {
    for (const auto& p : *list) {
      if (p.creator == a->member && p.epoch == a->cfg.epoch && p.digest == want &&
          p.outputs == first.size() && p.id > id) {
        id = p.id;
      }
    }
  }
  if (id == 0) {
    std::fputs("tier: the proposal was created but could not be found; see\n"
               "  `tier wallet multisig proposals`\n",
               stderr);
    return 1;
  }
  if (!one) {
    std::vector<std::pair<std::uint8_t, std::vector<std::uint8_t>>> reqs;
    for (std::size_t at = per; at < outs.size(); at += per) {
      const std::vector<ms::PayOutput> chunk(
          outs.begin() + static_cast<std::ptrdiff_t>(at),
          outs.begin() + static_cast<std::ptrdiff_t>(std::min(outs.size(), at + per)));
      reqs.emplace_back(ms::kOpAppend, ms::encode_append(id, chunk));
    }
    reqs.emplace_back(ms::kOpOpen, ms::encode_open(id));
    std::printf("proposal #%llu: adding %zu payments in %zu requests\n",
                static_cast<unsigned long long>(id), outs.size(), reqs.size());
    if (send_requests(*a, ref, reqs) != reqs.size()) {
      std::fprintf(stderr,
                   "tier: proposal #%llu stays a draft; withdraw it with\n"
                   "  tier wallet multisig withdraw %s %s %llu\n",
                   static_cast<unsigned long long>(id), signer.c_str(),
                   display_name(ref).c_str(), static_cast<unsigned long long>(id));
      return 1;
    }
  }
  std::printf("proposal #%llu: %llu to %zu recipient(s), approved by %s\n",
              static_cast<unsigned long long>(id), static_cast<unsigned long long>(total),
              outs.size(), signer.c_str());
  return after_vote(*a, ring, signer, ref, id);
}

int cmd_multisig_vote(const Keyring& ring, const std::vector<std::string>& args, bool approve) {
  // wallet multisig approve|reject <signer> <multisig> <id> [--yes]
  if (args.size() != 6 && !(args.size() == 7 && args[6] == "--yes")) {
    return usage();
  }
  const bool yes = args.size() == 7;
  const std::string& signer = args[3];
  const auto ref_opt = resolve_multisig(args[4]);
  const auto id_opt = parse_id(args[5]);
  if (!ref_opt || !id_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const std::uint64_t id = *id_opt;
  auto a = act_as(ring, signer, ref);
  if (!a) {
    return 1;
  }
  const auto p = multisig_proposal(&*a->session, ref.mda, id);
  if (!p) {
    return 1;
  }
  if (p->status != ms::Status::active) {
    print_proposal_line(*p, a->cfg);
    std::fprintf(stderr, "tier: proposal #%llu is not open for votes\n",
                 static_cast<unsigned long long>(id));
    return 1;
  }
  if (std::find(p->yes.begin(), p->yes.end(), a->member) != p->yes.end() ||
      std::find(p->no.begin(), p->no.end(), a->member) != p->no.end()) {
    std::printf("'%s' already voted on #%llu\n", signer.c_str(),
                static_cast<unsigned long long>(id));
    return 0;
  }
  const auto keys = ring.list();
  print_proposal_line(*p, a->cfg);
  // The vote binds the content we show: recompute it from what we read.
  if (p->kind == ms::kKindConfig) {
    if (!p->config || ms::config_digest(*p->config) != p->digest) {
      std::fputs("tier: the proposal's signer set does not match its content hash\n", stderr);
      return 1;
    }
    std::printf("  new signer set: ");
    print_signers(*p->config, keys, "  ");
  } else {
    const auto outs = multisig_outputs(&*a->session, ref.mda, p->id, p->outputs);
    if (!outs) {
      return 1;
    }
    if (ms::spend_digest(*outs) != p->digest) {
      std::fputs("tier: the proposal's outputs do not match its content hash\n", stderr);
      return 1;
    }
    std::uint64_t shown = 0;
    for (const auto& o : *outs) {
      if (shown++ == 20) {
        std::printf("    ... %zu more (see `proposal --outputs`)\n", outs->size() - 20);
        break;
      }
      std::printf("    %llu to %s\n", static_cast<unsigned long long>(o.amount),
                  recipient_of(o, keys).c_str());
    }
  }
  if (!yes && !confirm(approve ? "approve this proposal?" : "reject this proposal?")) {
    std::fputs("tier: no vote sent\n", stderr);
    return 1;
  }
  if (send_requests(*a, ref, {{ms::kOpVote, ms::encode_vote(id, approve, p->digest)}}) != 1) {
    return 1;
  }
  return after_vote(*a, ring, signer, ref, id);
}

int cmd_multisig_withdraw(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig withdraw <signer> <multisig> <id>
  if (args.size() != 6) {
    return usage();
  }
  const auto ref_opt = resolve_multisig(args[4]);
  const auto id_opt = parse_id(args[5]);
  if (!ref_opt || !id_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const std::uint64_t id = *id_opt;
  auto a = act_as(ring, args[3], ref);
  if (!a) {
    return 1;
  }
  const auto p = multisig_proposal(&*a->session, ref.mda, id);
  if (!p) {
    return 1;
  }
  if (p->creator != a->member || p->epoch != a->cfg.epoch || !ms::is_open(p->status)) {
    std::fputs("tier: only the creator withdraws, and only an open proposal\n", stderr);
    return 1;
  }
  if (send_requests(*a, ref, {{ms::kOpWithdraw, ms::encode_withdraw(id)}}) != 1) {
    return 1;
  }
  std::printf("proposal #%llu withdrawn\n", static_cast<unsigned long long>(id));
  return 0;
}

int cmd_multisig_set_config(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig set-config <signer> <multisig> --threshold <n> --member <x>...
  if (args.size() < 9) {
    return usage();
  }
  const std::string& signer = args[3];
  ms::SignerConfig next;
  std::set<std::string> seen;
  for (std::size_t i = 5; i < args.size(); i += 2) {
    if (i + 1 >= args.size()) {
      return usage();
    }
    const std::string& v = args[i + 1];
    if (args[i] == "--threshold") {
      const auto n = parse_u64(v);
      if (!n || *n > 0xffff) {
        return usage();
      }
      next.threshold = static_cast<std::uint16_t>(*n);
    } else if (args[i] == "--member") {
      std::optional<tier::crypto::Ed25519PublicKey> pk = tier::client::parse_pubkey(v);
      if (!pk) {
        if (const auto e = ring.find(v)) {
          pk = e->pubkey;
        }
      }
      if (!pk) {
        std::fprintf(stderr,
                     "tier: member '%s' is neither a tier address nor a wallet identity\n",
                     v.c_str());
        return 2;
      }
      if (!seen.insert(hex(*pk)).second) {
        std::fprintf(stderr, "tier: member %s listed twice\n", addr(*pk).c_str());
        return 2;
      }
      next.members.push_back(*pk);
    } else {
      return usage();
    }
  }
  if (next.members.empty() || next.members.size() > ms::kMaxMembers || next.threshold == 0 ||
      next.threshold > next.members.size()) {
    std::fprintf(stderr, "tier: need 1..%zu --member and --threshold in 1..members\n",
                 ms::kMaxMembers);
    return 2;
  }
  const auto ref_opt = resolve_multisig(args[4]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  auto a = act_as(ring, signer, ref);
  if (!a) {
    return 1;
  }
  const std::uint64_t before = a->cfg.next_id;
  if (send_requests(*a, ref, {{ms::kOpCreate, ms::encode_create_config(next, true)}}) != 1) {
    return 1;
  }
  const auto list = read_multisig<std::vector<ms::ProposalView>>(
      &*a->session, ref.mda, ms::query_proposals(before, 200, false), ms::decode_proposals_view);
  std::uint64_t id = 0;  // 0: not found
  if (list) {
    for (const auto& p : *list) {
      if (p.kind == ms::kKindConfig && p.creator == a->member &&
          p.digest == ms::config_digest(next)) {
        id = p.id;
      }
    }
  }
  std::printf("signer change proposed%s: ", id != 0 ? "" : " (number not found yet)");
  print_signers(next, ring.list(), "  ");
  if (id == 0) {
    return 0;
  }
  std::printf("  proposal #%llu; the address stays the same\n",
              static_cast<unsigned long long>(id));
  return after_vote(*a, ring, signer, ref, id);
}

int cmd_multisig_deliver(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig deliver <label> <multisig> <id>
  if (args.size() != 6) {
    return usage();
  }
  const auto ref_opt = resolve_multisig(args[4]);
  const auto id_opt = parse_id(args[5]);
  auto w = wallet_for(ring, args[3]);
  if (!ref_opt || !id_opt || !w) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  const std::uint64_t id = *id_opt;
  const auto me = unlock(ring, args[3]);
  if (!me) {
    return 1;
  }
  auto session = open_session(*me);
  if (!session) {
    return 1;
  }
  const auto p = multisig_proposal(&*session, ref.mda, id);
  if (!p) {
    return 1;
  }
  if (p->kind != ms::kKindSpend || p->paid == 0) {
    std::fprintf(stderr, "tier: proposal #%llu has no committed payments yet (%s)\n",
                 static_cast<unsigned long long>(id), ms::status_name(p->status));
    return 1;
  }
  return deliver_payout(*session, *w, me->public_key(), ref, *p);
}

int cmd_wallet_multisig(const Keyring& ring, const std::vector<std::string>& args) {
  if (args.size() < 3) {
    return usage();
  }
  const std::string& sub = args[2];
  if (sub == "ls" && args.size() == 3) {
    return cmd_multisig_ls();
  }
  if (sub == "add") {
    return cmd_multisig_add(args);
  }
  if (sub == "show") {
    return cmd_multisig_show(ring, args);
  }
  if (sub == "balance") {
    return cmd_multisig_balance(args);
  }
  if (sub == "proposals") {
    return cmd_multisig_proposals(args);
  }
  if (sub == "proposal") {
    return cmd_multisig_proposal(ring, args);
  }
  if (sub == "propose" || sub == "send") {
    return cmd_multisig_propose(ring, args);
  }
  if (sub == "approve") {
    return cmd_multisig_vote(ring, args, true);
  }
  if (sub == "reject") {
    return cmd_multisig_vote(ring, args, false);
  }
  if (sub == "withdraw") {
    return cmd_multisig_withdraw(ring, args);
  }
  if (sub == "set-config") {
    return cmd_multisig_set_config(ring, args);
  }
  if (sub == "deliver") {
    return cmd_multisig_deliver(ring, args);
  }
  if (sub == "create") {
    return cmd_multisig_create(ring, args);
  }
  return usage();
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

// wallet retry <label>: send this wallet's unconfirmed spends again - the
// identity's own and those of the multisigs it tracks - each only as itself.
int cmd_wallet_retry(const Keyring& ring, const std::vector<std::string>& args) {
  if (args.size() != 3) {
    return usage();
  }
  auto w = wallet_for(ring, args[2]);
  if (!w) {
    return 1;
  }
  auto todo = w->store.pending_spends(w->owner_hex);
  for (const auto& m : w->store.multisigs()) {
    const auto more = w->store.pending_spends(m.mda);
    todo.insert(todo.end(), more.begin(), more.end());
  }
  if (todo.empty()) {
    std::printf("no unconfirmed spends\n");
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
  const std::string retry_hint = "tier wallet retry " + args[2];
  Session& sess = *session;
  tier::client::Wallet& wallet = *w;
  const tier::crypto::Ed25519PublicKey self = id->public_key();
  int failed = 0;
  for (const auto& p : todo) {
    std::printf("sending spend %s again\n", p.tx_hash.c_str());
    if (!send_pending(sess, wallet, p, self, retry_hint)) {
      ++failed;
    }
  }
  return failed == 0 ? 0 : 1;
}

// wallet abandon <label> <tx-hash> [--yes]: give up on an unconfirmed spend
// and free its coins. Dangerous (see send_pending); asks first.
int cmd_wallet_abandon(const Keyring& ring, const std::vector<std::string>& args) {
  const bool yes = args.size() == 5 && args[4] == "--yes";
  if (args.size() != 4 && !yes) {
    return usage();
  }
  auto w = wallet_for(ring, args[2]);
  if (!w) {
    return 1;
  }
  const auto digest = digest_from_hex(args[3]);
  const std::string tx_hex = digest ? tier::client::to_hex(*digest) : args[3];
  const auto p = w->store.pending_spend(tx_hex);
  if (!p || (p->owner_id != w->owner_hex && !w->store.multisig_by_mda(p->owner_id))) {
    std::fprintf(stderr, "tier: no unconfirmed spend %s of '%s'\n", tx_hex.c_str(),
                 args[2].c_str());
    return 1;
  }
  std::printf(
      "Abandoning spend %s frees its coins for another spend.\n"
      "If any validator voted for it, a different spend of those coins can split\n"
      "the committee and freeze them for good. Abandon it only if it never\n"
      "reached a validator, or its coins are spent elsewhere already.\n",
      tx_hex.c_str());
  if (!yes && !confirm("abandon it?")) {
    std::fputs("tier: kept\n", stderr);
    return 1;
  }
  (void)w->store.abandon_pending(tx_hex);
  std::printf("abandoned; its coins are spendable again\n");
  return 0;
}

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
  if (args[1] == "retry") {
    return cmd_wallet_retry(wring, args);
  }
  if (args[1] == "consolidate") {
    return cmd_wallet_consolidate(wring, args);
  }
  if (args[1] == "abandon") {
    return cmd_wallet_abandon(wring, args);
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
