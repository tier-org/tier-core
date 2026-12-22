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
#include "tier/crypto/random.hpp"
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
      "                             live signers, threshold, open proposals, balance\n"
      "  wallet multisig balance <multisig> [--coins]\n"
      "                             what it holds, as this wallet has seen it\n"
      "  wallet multisig send <signer> <multisig> <address> <amount> [--fee <n>]\n"
      "                             propose a spend (a coin is picked), approve it;\n"
      "                             it is submitted once enough signers approved\n"
      "  wallet multisig approve <signer> <multisig> <hash> [--yes]\n"
      "                             show a proposal, approve it; the approval that\n"
      "                             reaches the threshold submits the spend\n"
      "  wallet multisig submit <signer> <multisig> <tx-hash>\n"
      "                             submit an authorized spend (if the auto submit\n"
      "                             did not get through)\n"
      "  wallet multisig settle <signer> <multisig>\n"
      "                             report committed spends to the shard so it\n"
      "                             drops them (multisig commands and `receive`\n"
      "                             do this on their own)\n"
      "  wallet multisig set-config <signer> <multisig> --threshold <n>\n"
      "                    --member <label|address>...\n"
      "                             propose a new signer set (address unchanged)\n"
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

// Pay into a multisig (owner kind 3 = its MDA). The parcel goes to every live
// signer, so their wallets record the coin.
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
  // Read the signer set first: paying a module address nobody runs would lock
  // the coins forever.
  const auto st_reply = session->query_module(mda);
  const auto st = st_reply && st_reply->ok
                      ? tier::modules::multisig::decode_state(tier::crypto::ByteSpan(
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
  if (!submit_new_spend(*session, *w, spend->transfer, w->owner_hex, st->members,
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

// Defined with the multisig commands below.
void settle_committed(Session& session, tier::client::Wallet& w,
                      const tier::crypto::Digest256& mda,
                      const tier::crypto::NodeIdentity& id);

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
        if (c.owner_id == wallet.owner_hex) {
          std::printf("received coin %s amount=%llu from %s\n",
                      c.coin_id.c_str(),
                      static_cast<unsigned long long>(c.amount),
                      addr(in->sender).c_str());
        } else {
          const auto mda = digest_from_hex(c.owner_id);
          std::printf("multisig %s: coin %s amount=%llu (parcel from %s)\n",
                      mda ? tier::client::module_address_of(*mda).c_str()
                          : c.owner_id.c_str(),
                      c.coin_id.c_str(),
                      static_cast<unsigned long long>(c.amount),
                      addr(in->sender).c_str());
        }
      }
      if (coins.empty()) {
        std::printf("ignored a payment parcel from %s (invalid or not for us)\n",
                    addr(in->sender).c_str());
      } else {
        (void)sess.send_receipt(*in);
      }
      // A multisig spend we sign may have committed: report it to the shard.
      std::set<std::string> mdas;
      for (const auto& c : coins) {
        if (c.owner_id != wallet.owner_hex) {
          mdas.insert(c.owner_id);
        }
      }
      for (const auto& m : mdas) {
        if (const auto mda = digest_from_hex(m)) {
          settle_committed(sess, wallet, *mda, *id);
        }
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
// genesis instance) or by its address. Everything about its live
// configuration (signers, threshold, config epoch, open proposals) comes from
// the committee's shard replicas through tierd (Session::query_module), never
// from a local copy, so it stays right across signer rotations.

namespace ms = tier::modules::multisig;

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

std::optional<ms::MultisigState> decode_live(
    const std::optional<Session::ModuleStateOutcome>& r) {
  if (!r) {
    return std::nullopt;
  }
  if (!r->ok) {
    const std::string why(r->state.begin(), r->state.end());
    std::fprintf(stderr, "tier: cannot read the multisig state: %s\n",
                 why.c_str());
    return std::nullopt;
  }
  auto st = ms::decode_state(tier::crypto::ByteSpan(r->state.data(), r->state.size()));
  if (!st) {
    std::fputs("tier: the committee returned a multisig state that does not "
               "decode\n",
               stderr);
  }
  return st;
}

// The live state, read without unlocking any identity.
std::optional<ms::MultisigState> live_state(const tier::crypto::Digest256& mda) {
  std::string err;
  const auto r = tier::client::query_module_anonymous(
      tier::client::client_socket_path(), mda, err);
  if (!r) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return std::nullopt;
  }
  return decode_live(r);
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

std::optional<std::uint16_t> index_in(
    const std::vector<tier::crypto::Ed25519PublicKey>& members,
    const tier::crypto::Ed25519PublicKey& k) {
  for (std::size_t i = 0; i < members.size(); ++i) {
    if (members[i] == k) {
      return static_cast<std::uint16_t>(i);
    }
  }
  return std::nullopt;
}

// A spend proposal's payload, checked: the body hashes to `digest` and only
// hints that match an output owner are kept.
struct SpendView {
  tier::codec::TransferBody body;
  std::vector<tier::crypto::Ed25519PublicKey> hints;  // verified
  bool unnamed_recipient = false;  // a key output without a matching hint
};

std::optional<SpendView> view_spend(const std::vector<std::uint8_t>& payload,
                                    const tier::crypto::Digest256& digest) {
  const auto sp =
      ms::decode_spend_payload(tier::crypto::ByteSpan(payload.data(), payload.size()));
  if (!sp || tier::codec::tagged_hash(tier::codec::kTransferDomain, sp->body) !=
                 digest) {
    return std::nullopt;
  }
  auto body = tier::codec::decode_transfer_body(sp->body);
  if (!body) {
    return std::nullopt;
  }
  SpendView v;
  v.body = std::move(*body);
  for (const auto& out : v.body.outputs) {
    if (out.owner.kind != 1) {
      continue;
    }
    bool named = false;
    for (const auto& h : sp->hints) {
      if (tier::client::owner_id_of(h) == out.owner.id) {
        v.hints.push_back(h);
        named = true;
        break;
      }
    }
    v.unnamed_recipient = v.unnamed_recipient || !named;
  }
  return v;
}

void print_spend(const SpendView& v, const tier::crypto::Digest256& mda,
                 const std::vector<tier::client::KeyEntry>& keys, const char* indent) {
  for (const auto& out : v.body.outputs) {
    std::string to;
    if (out.owner.kind == tier::codec::kOwnerKindModule) {
      to = out.owner.id == mda
               ? std::string("change back to this multisig")
               : "to multisig " + tier::client::module_address_of(out.owner.id);
    } else {
      to = "to an UNNAMED key (owner id " + tier::client::to_hex(out.owner.id) +
           ")";
      for (const auto& h : v.hints) {
        if (tier::client::owner_id_of(h) == out.owner.id) {
          to = "to " + who(keys, h);
        }
      }
    }
    std::printf("%s%llu (asset %u) %s\n", indent,
                static_cast<unsigned long long>(out.amount), out.asset_id,
                to.c_str());
  }
  std::printf("%sfee %llu\n", indent, static_cast<unsigned long long>(v.body.fee));
}

void print_set_config(const std::vector<std::uint8_t>& payload,
                      const std::vector<tier::client::KeyEntry>& keys, const char* indent) {
  const auto c =
      ms::decode_set_config_payload(tier::crypto::ByteSpan(payload.data(), payload.size()));
  if (!c) {
    std::printf("%s(undecodable set-config)\n", indent);
    return;
  }
  std::printf("%snew signer set: %u of %zu (applies to config epoch %llu)\n",
              indent, static_cast<unsigned>(c->threshold), c->members.size(),
              static_cast<unsigned long long>(c->epoch));
  for (std::size_t i = 0; i < c->members.size(); ++i) {
    std::printf("%s  [%zu] %s\n", indent, i, who(keys, c->members[i]).c_str());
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


// Who must learn of a committed transfer: the named key recipients, the
// signers of any multisig it pays, and the signers of `own` (its change and
// the spent coin).
std::vector<tier::crypto::Ed25519PublicKey> parcel_recipients(
    Session& session, const tier::codec::TransferBody& body,
    const std::vector<tier::crypto::Ed25519PublicKey>& hints,
    const std::optional<tier::crypto::Digest256>& own,
    const std::vector<tier::crypto::Ed25519PublicKey>& own_members) {
  std::vector<tier::crypto::Ed25519PublicKey> out = own_members;
  std::set<tier::crypto::Digest256> modules;
  for (const auto& o : body.outputs) {
    if (o.owner.kind == 1) {
      for (const auto& h : hints) {
        if (tier::client::owner_id_of(h) == o.owner.id) {
          out.push_back(h);
        }
      }
    } else if (o.owner.kind == tier::codec::kOwnerKindModule &&
               (!own || o.owner.id != *own) && modules.insert(o.owner.id).second) {
      const auto st = decode_live(session.query_module(o.owner.id));
      if (st) {
        out.insert(out.end(), st->members.begin(), st->members.end());
      } else {
        std::fprintf(stderr,
                     "tier: could not reach the signers of %s; they will not "
                     "get the parcel now\n",
                     tier::client::module_address_of(o.owner.id).c_str());
      }
    }
  }
  return out;
}

// Submit an authorized multisig spend, take in the commit, and deliver it. It
// is kept as a pending spend of the multisig's coins until it commits, so the
// wallet never offers those coins for another spend meanwhile.
int submit_module_spend(Session& session, tier::client::Wallet& w,
                        const MultisigRef& ref, const SpendView& v,
                        const tier::crypto::Ed25519PublicKey& self,
                        const std::vector<tier::crypto::Ed25519PublicKey>& members) {
  std::string err;
  const auto t = tier::client::module_transfer_from_body(w, v.body, err);
  if (!t) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  const std::string tx_hex = tier::client::to_hex(tier::ledger::transfer_hash(*t));
  const auto to = parcel_recipients(session, v.body, v.hints, ref.mda, members);
  const std::string retry_hint =
      "tier wallet multisig submit <signer> " + display_name(ref) + " " + tx_hex;
  if (const auto p = w.store.pending_spend(tx_hex)) {
    return send_pending(session, w, *p, self, retry_hint) ? 0 : 1;
  }
  return submit_new_spend(session, w, *t, tier::client::to_hex(ref.mda), to, self,
                          retry_hint)
             ? 0
             : 1;
}

// Report to the multisig shard the authorized spends this wallet knows
// committed (their input coins are spent here, by them), that `id` has not
// reported yet. Once signers at the threshold reported a spend, the shard
// drops it: the multisig state holds only spends in flight, whatever the
// number of transactions. Best effort; quiet when there is nothing to do.
void settle_committed(Session& session, tier::client::Wallet& w,
                      const tier::crypto::Digest256& mda,
                      const tier::crypto::NodeIdentity& id) {
  const auto st_opt = decode_live(session.query_module(mda));
  if (!st_opt) {
    return;
  }
  const ms::MultisigState& st = *st_opt;
  const auto me_opt = index_in(st.members, id.public_key());
  if (!me_opt) {
    return;  // not a signer: not ours to report
  }
  const std::uint16_t me = *me_opt;
  std::vector<tier::crypto::Digest256> done;
  for (const auto& h : st.authorized) {
    bool reported = false;
    for (const auto& s : st.spends) {
      if (s.tx == h) {
        reported = std::find(s.settled_by.begin(), s.settled_by.end(), me) !=
                   s.settled_by.end();
        break;
      }
    }
    if (reported) {
      continue;
    }
    const std::string hx = tier::client::to_hex(h);
    const auto payload = w.store.module_tx(hx);
    const auto ins =
        payload ? ms::spend_payload_inputs(
                      tier::crypto::ByteSpan(payload->data(), payload->size()))
                : std::nullopt;
    if (!ins || ins->empty()) {
      continue;  // body unknown here: cannot tell it committed
    }
    const bool committed =
        std::all_of(ins->begin(), ins->end(), [&](const tier::crypto::Digest256& c) {
          const auto coin = w.store.coin(tier::client::to_hex(c));
          return coin && coin->status == 2 && coin->spent_tx == hx;
        });
    if (committed) {
      done.push_back(h);
    }
  }
  for (std::size_t at = 0; at < done.size(); at += ms::kMaxSettleBatch) {
    const std::size_t end = std::min(done.size(), at + ms::kMaxSettleBatch);
    const std::vector<tier::crypto::Digest256> batch(
        done.begin() + static_cast<std::ptrdiff_t>(at),
        done.begin() + static_cast<std::ptrdiff_t>(end));
    std::string err;
    const auto frame = tier::client::multisig_settle_frame(
        st.members, id, st.config_epoch, batch, err);
    if (!frame) {
      std::fprintf(stderr, "tier: settle report not built: %s\n", err.c_str());
      return;
    }
    const auto r = session.submit_shard(*frame);
    if (!r || !r->ok) {
      std::fprintf(stderr,
                   "tier: settle report for %zu committed multisig spend(s) not "
                   "accepted; it is sent again with the next multisig command\n",
                   batch.size());
      return;
    }
    std::printf("reported %zu committed multisig spend(s) to the shard\n",
                batch.size());
  }
}

// After our approval: wait until the shard shows it. If the spend is now
// authorized, submit it; otherwise report how many approvals it has.
int after_spend_approval(Session& session, tier::client::Wallet& w,
                         const MultisigRef& ref, const tier::crypto::Digest256& tx,
                         const SpendView& v,
                         const tier::crypto::Ed25519PublicKey& self) {
  const std::string tx_hex = tier::client::to_hex(tx);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  while (std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::seconds(1));
    const auto st_opt = decode_live(session.query_module(ref.mda));
    if (!st_opt) {
      continue;
    }
    const ms::MultisigState& st = *st_opt;
    if (std::find(st.authorized.begin(), st.authorized.end(), tx) !=
        st.authorized.end()) {
      std::printf("authorized by the multisig; submitting\n");
      return submit_module_spend(session, w, ref, v, self, st.members);
    }
    const auto me_opt = index_in(st.members, self);
    if (!me_opt) {
      continue;
    }
    const std::uint16_t me = *me_opt;
    for (const auto& p : st.pending) {
      if (p.op == ms::kOpSpend && p.digest == tx &&
          std::find(p.approvers.begin(), p.approvers.end(), me) !=
              p.approvers.end()) {
        std::printf("approvals: %zu of %u; other signers run:\n"
                    "  tier wallet multisig approve <signer> %s %s\n",
                    p.approvers.size(), static_cast<unsigned>(st.threshold),
                    display_name(ref).c_str(), tx_hex.c_str());
        return 0;
      }
    }
  }
  std::printf("approval sent, not yet visible in the multisig state; check with\n"
              "  tier wallet multisig show %s\n",
              display_name(ref).c_str());
  return 0;
}

// A wallet view for reading multisig coins without an identity.
std::optional<tier::client::Wallet> wallet_any() {
  std::string err;
  const std::string network = tier::client::network_name();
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
                                     network, std::move(*genesis),
                                     tier::crypto::Ed25519PublicKey{}, err);
  if (!w) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
  }
  return w;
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

// wallet multisig balance <multisig> [--coins]
// What the multisig holds as this wallet has seen it: genesis coins plus the
// parcels it took in. The network has no balance query (coins are named by
// parcels, not looked up by owner), so `wallet receive` keeps it current.
int cmd_multisig_balance(const std::vector<std::string>& args) {
  const bool with_coins = args.size() == 5 && args[4] == "--coins";
  if (args.size() != 4 && !with_coins) {
    return usage();
  }
  const auto ref = resolve_multisig(args[3]);
  if (!ref) {
    return 1;
  }
  auto w = wallet_any();
  if (!w) {
    return 1;
  }
  const std::string owner = tier::client::to_hex(ref->mda);
  struct Sum {
    std::uint64_t amount = 0;
    std::size_t coins = 0;
  };
  std::map<std::uint32_t, Sum> by_asset;
  for (const auto& c : w->store.spendable(owner)) {
    Sum& s = by_asset[c.asset_id];
    s.amount += c.amount;
    ++s.coins;
  }
  std::printf("multisig %s  %s\n", display_name(*ref).c_str(),
              tier::client::module_address_of(ref->mda).c_str());
  if (by_asset.empty()) {
    std::printf("no spendable coins\n");
  }
  for (const auto& [asset, s] : by_asset) {
    std::printf("asset %u: %llu in %zu coin(s)\n", asset,
                static_cast<unsigned long long>(s.amount), s.coins);
  }
  if (with_coins) {
    for (const auto& c : w->store.coins()) {
      if (c.owner_id != owner) {
        continue;
      }
      std::printf("%s  asset=%u amount=%llu %s %s\n", c.coin_id.c_str(),
                  c.asset_id, static_cast<unsigned long long>(c.amount),
                  c.source == 0 ? "genesis" : "tx",
                  c.status == 0 ? "spendable" : (c.status == 2 ? "spent" : "?"));
    }
  }
  std::printf("(as seen by this wallet; a signer's `tier wallet receive <signer>` "
              "takes in new payments)\n");
  return 0;
}

int cmd_multisig_show(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig show <multisig>
  if (args.size() != 4) {
    return usage();
  }
  const auto ref = resolve_multisig(args[3]);
  if (!ref) {
    return 1;
  }
  std::printf("multisig %s\n  address: %s\n", display_name(*ref).c_str(),
              tier::client::module_address_of(ref->mda).c_str());
  // Coins: what this wallet has seen (genesis + parcels it received).
  if (auto w = wallet_any()) {
    std::uint64_t total = 0;
    std::size_t n = 0;
    for (const auto& c : w->store.spendable(tier::client::to_hex(ref->mda))) {
      if (c.asset_id == 0) {
        total += c.amount;
        ++n;
      }
    }
    std::printf("  balance: %llu (asset 0) in %zu coin(s), as seen by this wallet\n",
                static_cast<unsigned long long>(total), n);
  }
  const auto st = live_state(ref->mda);
  if (!st) {
    return 1;
  }
  const auto keys = ring.list();
  std::printf("  signers: %u of %zu (config epoch %llu)\n",
              static_cast<unsigned>(st->threshold), st->members.size(),
              static_cast<unsigned long long>(st->config_epoch));
  for (std::size_t i = 0; i < st->members.size(); ++i) {
    std::printf("    [%zu] %s\n", i, who(keys, st->members[i]).c_str());
  }
  std::printf("  authorized spends so far: %zu\n", st->authorized.size());
  std::printf("  open proposals: %zu\n", st->pending.size());
  for (const auto& p : st->pending) {
    std::printf("  - %s %s  approvals %zu of %u:",
                p.op == ms::kOpSpend ? "spend" : "set-config",
                tier::client::to_hex(p.digest).c_str(), p.approvers.size(),
                static_cast<unsigned>(st->threshold));
    for (const auto a : p.approvers) {
      std::printf(" [%u]", static_cast<unsigned>(a));
    }
    std::printf("\n");
    if (p.op == ms::kOpSetConfig) {
      print_set_config(p.payload, keys, "      ");
    } else if (const auto v = view_spend(p.payload, p.digest)) {
      print_spend(*v, ref->mda, keys, "      ");
    } else {
      std::printf("      (no transfer details attached)\n");
    }
  }
  return 0;
}

// Coins of the multisig that an open proposal or an authorized spend already
// names (coin id hex -> who names it). A second spend of such a coin can never
// commit next to the first, and two of them could freeze it. `skip`: a
// proposal to leave out (the one being looked at).
std::map<std::string, std::string> module_coins_in_use(
    const ms::MultisigState& st, const tier::client::Wallet& w,
    const tier::crypto::Digest256* skip = nullptr) {
  std::map<std::string, std::string> used;
  const auto add = [&used](const std::vector<tier::crypto::Digest256>& ins,
                           const std::string& by) {
    for (const auto& c : ins) {
      used.emplace(tier::client::to_hex(c), by);
    }
  };
  for (const auto& p : st.pending) {
    if (p.op != ms::kOpSpend || (skip != nullptr && p.digest == *skip)) {
      continue;
    }
    if (const auto ins = ms::spend_payload_inputs(
            tier::crypto::ByteSpan(p.payload.data(), p.payload.size()))) {
      add(*ins, "open proposal " + tier::client::to_hex(p.digest));
    }
  }
  // Inputs of authorized spends: from the state (multisig modules that record
  // them) and from the bodies this wallet kept.
  add(ms::consumed_coins(st), "an authorized spend");
  for (const auto& h : st.authorized) {
    const std::string hx = tier::client::to_hex(h);
    if (const auto payload = w.store.module_tx(hx)) {
      if (const auto ins = ms::spend_payload_inputs(
              tier::crypto::ByteSpan(payload->data(), payload->size()))) {
        add(*ins, "authorized spend " + hx);
      }
    }
  }
  return used;
}

int cmd_multisig_send(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig send <signer> <multisig> <address> <amount> [--fee <n>]
  if (args.size() != 7 && args.size() != 9) {
    return usage();
  }
  const std::string& signer = args[3];
  const auto to = tier::client::parse_recipient(args[5]);
  const auto amount = parse_u64(args[6]);
  std::uint64_t fee = 0;
  if (args.size() == 9) {
    const auto f = args[7] == "--fee" ? parse_u64(args[8]) : std::nullopt;
    if (!f) {
      return usage();
    }
    fee = *f;
  }
  if (!to || !amount) {
    std::fputs("tier: <address> must be a tier address (person or multisig) and <amount> a "
               "whole number\n",
               stderr);
    return 2;
  }
  const tier::client::Recipient recipient = *to;
  const std::uint64_t amount_n = *amount;
  const auto ref_opt = resolve_multisig(args[4]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  auto w_opt = wallet_for(ring, signer);
  if (!w_opt) {
    return 1;
  }
  tier::client::Wallet& w = *w_opt;
  const auto entry = ring.find(signer);
  const auto st_opt = live_state(ref.mda);
  if (!entry || !st_opt) {
    return 1;
  }
  const ms::MultisigState& st = *st_opt;
  if (!index_in(st.members, entry->pubkey)) {
    std::fprintf(stderr, "tier: '%s' is not a signer of %s\n", signer.c_str(),
                 display_name(ref).c_str());
    return 2;
  }
  // Coins already named by an open proposal or an authorized spend are left
  // alone (coins of this wallet's unconfirmed spends are not offered either).
  std::set<std::string> busy;
  for (const auto& kv : module_coins_in_use(st, w)) {
    busy.insert(kv.first);
  }
  const tier::ledger::Owner owner =
      recipient.module
          ? tier::ledger::Owner{tier::codec::kOwnerKindModule, recipient.mda}
          : tier::ledger::Owner{1, tier::client::owner_id_of(recipient.key)};
  std::string err;
  const auto planned = tier::client::plan_multisig_spend(w, ref.mda, owner,
                                                         amount_n, fee, busy, err);
  if (!planned) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  const auto body = tier::codec::encode_transfer_body(planned->transfer.body);
  const auto tx = tier::ledger::transfer_hash(planned->transfer);
  std::vector<tier::crypto::Ed25519PublicKey> hints;
  if (!recipient.module) {
    hints.push_back(recipient.key);
  }
  const auto payload =
      ms::encode_spend_payload(tier::crypto::ByteSpan(body.data(), body.size()), hints);
  const auto view = view_spend(payload, tx);
  if (!view) {
    std::fputs("tier: internal error: the spend payload does not verify\n", stderr);
    return 1;
  }
  const std::string tx_hex = tier::client::to_hex(tx);
  std::printf("proposal %s from %s (%zu coin(s)):\n", tx_hex.c_str(),
              display_name(ref).c_str(), planned->coins.size());
  print_spend(*view, ref.mda, ring.list(), "  ");
  w.store.put_module_tx(tx_hex, tier::client::to_hex(ref.mda), payload,
                        static_cast<std::int64_t>(std::time(nullptr)));
  const auto id = unlock(ring, signer);
  if (!id) {
    return 1;
  }
  const auto frame =
      tier::client::multisig_approve_frame(st.members, *id, tx, err, payload);
  if (!frame) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  const auto r = session->submit_shard(*frame);
  if (!r || !r->ok) {
    const std::string why = r ? std::string(r->detail.begin(), r->detail.end())
                              : std::string("tierd did not answer");
    std::fprintf(stderr, "tier: proposal not submitted: %s\n", why.c_str());
    return 1;
  }
  const int rc = after_spend_approval(*session, w, ref, tx, *view, entry->pubkey);
  settle_committed(*session, w, ref.mda, *id);
  return rc;
}

int cmd_multisig_approve(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig approve <signer> <multisig> <hash> [--yes]
  if (args.size() != 6 && args.size() != 7) {
    return usage();
  }
  if (args.size() == 7 && args[6] != "--yes") {
    return usage();
  }
  const bool yes = args.size() == 7;
  const std::string& signer = args[3];
  const auto digest_opt = digest_from_hex(args[5]);
  if (!digest_opt) {
    std::fputs("tier: <hash> must be 64 hex characters (see `tier wallet "
               "multisig show`)\n",
               stderr);
    return 2;
  }
  const tier::crypto::Digest256 digest = *digest_opt;
  const auto ref_opt = resolve_multisig(args[4]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  auto w_opt = wallet_for(ring, signer);
  const auto entry = ring.find(signer);
  const auto st_opt = live_state(ref.mda);
  if (!w_opt || !entry || !st_opt) {
    return 1;
  }
  tier::client::Wallet& w = *w_opt;
  const ms::MultisigState& st = *st_opt;
  const auto me = index_in(st.members, entry->pubkey);
  if (!me) {
    std::fprintf(stderr, "tier: '%s' is not a signer of %s\n", signer.c_str(),
                 display_name(ref).c_str());
    return 2;
  }
  const std::string digest_hex = tier::client::to_hex(digest);
  if (std::find(st.authorized.begin(), st.authorized.end(), digest) !=
      st.authorized.end()) {
    std::fprintf(stderr,
                 "tier: %s is already authorized; submit it with\n"
                 "  tier wallet multisig submit <signer> %s %s\n",
                 digest_hex.c_str(), display_name(ref).c_str(), digest_hex.c_str());
    return 1;
  }
  const ms::Proposal* prop = nullptr;
  for (const auto& p : st.pending) {
    if (p.digest == digest) {
      prop = &p;
    }
  }
  if (prop == nullptr) {
    std::fprintf(stderr, "tier: no open proposal %s (see `tier wallet multisig show %s`)\n",
                 digest_hex.c_str(), display_name(ref).c_str());
    return 1;
  }
  if (std::find(prop->approvers.begin(), prop->approvers.end(), *me) !=
      prop->approvers.end()) {
    std::printf("already approved by %s (%zu of %u)\n", signer.c_str(),
                prop->approvers.size(), static_cast<unsigned>(st.threshold));
    return 0;
  }
  const auto keys = ring.list();
  std::string err;
  if (prop->op == ms::kOpSetConfig) {
    std::printf("set-config proposal %s for %s:\n", digest_hex.c_str(),
                display_name(ref).c_str());
    print_set_config(prop->payload, keys, "  ");
    if (!yes && !confirm("approve this signer change?")) {
      std::fputs("tier: not approved\n", stderr);
      return 1;
    }
    const auto id = unlock(ring, signer);
    if (!id) {
      return 1;
    }
    const auto frame = tier::client::multisig_set_config_payload_frame(
        st.members, *id, prop->payload, err);
    if (!frame) {
      std::fprintf(stderr, "tier: %s\n", err.c_str());
      return 2;
    }
    return submit_shard_frame(*id, *frame, "set-config approval");
  }
  const auto view = view_spend(prop->payload, digest);
  if (!view) {
    std::fputs("tier: the proposal carries no readable transfer details; "
               "refusing to approve it blind\n",
               stderr);
    return 1;
  }
  const SpendView& sv = *view;
  std::printf("spend proposal %s from %s:\n", digest_hex.c_str(),
              display_name(ref).c_str());
  print_spend(sv, ref.mda, keys, "  ");
  if (sv.unnamed_recipient) {
    std::printf("  WARNING: a recipient key is not named by the proposal; check "
                "the owner id with the proposer\n");
  }
  {
    const auto used = module_coins_in_use(st, w, &digest);
    for (const auto& in : sv.body.inputs) {
      const auto it = used.find(tier::client::to_hex(in.coin_id));
      if (it == used.end()) {
        continue;
      }
      if (it->second.rfind("open proposal", 0) == 0) {
        std::printf("  WARNING: coin %s is also spent by %s; only one of them\n"
                    "  can go through - the first to reach the threshold - and\n"
                    "  the other is dropped\n",
                    it->first.c_str(), it->second.c_str());
      } else {
        std::fprintf(stderr,
                     "tier: coin %s is already spent by %s; this proposal can "
                     "never commit, not approving it\n",
                     it->first.c_str(), it->second.c_str());
        return 1;
      }
    }
  }
  if (!yes && !confirm("approve this spend?")) {
    std::fputs("tier: not approved\n", stderr);
    return 1;
  }
  w.store.put_module_tx(digest_hex, tier::client::to_hex(ref.mda), prop->payload,
                        static_cast<std::int64_t>(std::time(nullptr)));
  const auto id = unlock(ring, signer);
  if (!id) {
    return 1;
  }
  // The body is already in the proposal; the approval itself needs no payload.
  const auto frame = tier::client::multisig_approve_frame(st.members, *id, digest, err);
  if (!frame) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  const auto r = session->submit_shard(*frame);
  if (!r || !r->ok) {
    const std::string why = r ? std::string(r->detail.begin(), r->detail.end())
                              : std::string("tierd did not answer");
    std::fprintf(stderr, "tier: approval not submitted: %s\n", why.c_str());
    return 1;
  }
  const int rc = after_spend_approval(*session, w, ref, digest, sv, entry->pubkey);
  settle_committed(*session, w, ref.mda, *id);
  return rc;
}

int cmd_multisig_submit(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig submit <signer> <multisig> <tx-hash>
  if (args.size() != 6) {
    return usage();
  }
  const std::string& signer = args[3];
  const auto tx_opt = digest_from_hex(args[5]);
  if (!tx_opt) {
    std::fputs("tier: <tx-hash> must be 64 hex characters\n", stderr);
    return 2;
  }
  const tier::crypto::Digest256 tx = *tx_opt;
  const auto ref_opt = resolve_multisig(args[4]);
  if (!ref_opt) {
    return 1;
  }
  const MultisigRef& ref = *ref_opt;
  auto w_opt = wallet_for(ring, signer);
  const auto entry = ring.find(signer);
  const auto st_opt = live_state(ref.mda);
  if (!w_opt || !entry || !st_opt) {
    return 1;
  }
  tier::client::Wallet& w = *w_opt;
  const ms::MultisigState& st = *st_opt;
  const std::string tx_hex = tier::client::to_hex(tx);
  if (std::find(st.authorized.begin(), st.authorized.end(), tx) ==
      st.authorized.end()) {
    std::fprintf(stderr,
                 "tier: %s is not authorized by the multisig (not yet, or it "
                 "committed and was settled); see `tier wallet multisig show %s`\n",
                 tx_hex.c_str(), display_name(ref).c_str());
    return 1;
  }
  const auto payload = w.store.module_tx(tx_hex);
  const auto view = payload ? view_spend(*payload, tx) : std::nullopt;
  if (!view) {
    std::fputs("tier: this wallet does not hold the transfer (only a signer "
               "that proposed or approved it does)\n",
               stderr);
    return 1;
  }
  const auto id = unlock(ring, signer);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  const int rc =
      submit_module_spend(*session, w, ref, *view, entry->pubkey, st.members);
  settle_committed(*session, w, ref.mda, *id);
  return rc;
}

int cmd_multisig_settle(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig settle <signer> <multisig>
  if (args.size() != 5) {
    return usage();
  }
  const auto ref_opt = resolve_multisig(args[4]);
  auto w_opt = wallet_for(ring, args[3]);
  if (!ref_opt || !w_opt) {
    return 1;
  }
  const auto id = unlock(ring, args[3]);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  settle_committed(*session, *w_opt, ref_opt->mda, *id);
  return 0;
}

int cmd_multisig_set_config(const Keyring& ring,
                            const std::vector<std::string>& args) {
  // wallet multisig set-config <signer> <multisig> --threshold <n> --member <x>...
  if (args.size() < 9) {
    return usage();
  }
  const std::string& signer = args[3];
  std::uint64_t threshold = 0;
  std::vector<tier::crypto::Ed25519PublicKey> new_members;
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
      threshold = *n;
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
        std::fprintf(stderr, "tier: member %s listed twice\n", addr(*pk).c_str());
        return 2;
      }
      new_members.push_back(*pk);
    } else {
      return usage();
    }
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  const auto st = live_state(ref->mda);
  if (!st) {
    return 1;
  }
  const auto id = unlock(ring, signer);
  if (!id) {
    return 1;
  }
  std::string err;
  const auto frame = tier::client::multisig_set_config_frame(
      st->members, *id, st->config_epoch, static_cast<std::uint16_t>(threshold),
      new_members, err);
  if (!frame) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  const auto payload = ms::encode_set_config_payload(
      st->config_epoch, static_cast<std::uint16_t>(threshold), new_members);
  const auto digest =
      ms::set_config_digest(tier::crypto::ByteSpan(payload.data(), payload.size()));
  std::printf("set-config proposal %s\n", tier::client::to_hex(digest).c_str());
  print_set_config(payload, ring.list(), "  ");
  const int rc = submit_shard_frame(*id, *frame, "set-config approval");
  if (rc == 0) {
    std::printf("  other signers run: tier wallet multisig approve <signer> %s %s\n"
                "  (the multisig address stays the same)\n",
                display_name(*ref).c_str(), tier::client::to_hex(digest).c_str());
  }
  return rc;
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
  if (sub == "send") {
    return cmd_multisig_send(ring, args);
  }
  if (sub == "approve") {
    return cmd_multisig_approve(ring, args);
  }
  if (sub == "submit") {
    return cmd_multisig_submit(ring, args);
  }
  if (sub == "settle") {
    return cmd_multisig_settle(ring, args);
  }
  if (sub == "set-config") {
    return cmd_multisig_set_config(ring, args);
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
