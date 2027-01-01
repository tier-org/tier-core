// `tier` - the user-side client. It holds the user's identity (encrypted at
// rest in ~/.tier), signs and seals everything itself, and reaches the network
// only through the local tierd's gateway socket. tierd never sees a private key
// or a plaintext message.
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <array>
#include <cctype>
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
#include "tier/core/address.hpp"
#include "tier/core/printable.hpp"
#include "tier/core/version.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/random.hpp"
#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/asset_name.hpp"
#include "tier/modules/assets/assets.hpp"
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
      "  messenger id new <label>   create an identity (asks for a passphrase)\n"
      "  messenger id import <label> <seed-file>\n"
      "                             store an existing 32-byte seed as an identity\n"
      "  messenger id ls            list identities\n"
      "  messenger id show <label>  print an identity's tier address (share it)\n"
      "  messenger send <label> <address> [--suite classical|hybrid|pq] <text...>\n"
      "                             send an end-to-end encrypted text message\n"
      "  messenger <label> [--db <path>]\n"
      "                             interactive messenger (TUI; ? for help)\n"
      "  messenger recv <label> [--follow] [--wait <seconds>]\n"
      "                             print received messages (and queued ones)\n"
      "  wallet id new|import|ls|show ...\n"
      "                             wallet identities (a separate keystore)\n"
      "  wallet balance <label>     spendable coins by asset\n"
      "  wallet list <label>        every coin the wallet knows, with status\n"
      "  wallet pay <label> <address> <amount> [--fee <n>] [--asset <asset>] [--keep]\n"
      "                             spend a coin through tierd, deliver the parcel\n"
      "                             (TIER unless --asset; the fee is BYTE, so\n"
      "                             another asset takes fee 0)\n"
      "                             (--keep: also with the recipient's keepers,\n"
      "                             where the coin is public: owner and amount)\n"
      "  wallet receive <label> [--follow] [--wait <seconds>]\n"
      "                             take in payments addressed to this identity\n"
      "                             (and kept with keepers) and multisig parcels\n"
      "  wallet resend <label>      re-deliver parcels that did not reach tierd\n"
      "  wallet consolidate <label> [--fee <n>]\n"
      "                             merge up to 16 smallest coins into one\n"
      "  wallet retry <label>       send unconfirmed spends again (each exactly as\n"
      "                             it was: a spend that missed quorum keeps its\n"
      "                             coins reserved until it commits)\n"
      "  wallet abandon <label> <tx-hash> [--yes]\n"
      "                             give up an unconfirmed spend, free its coins\n"
      "                             (unsafe if any validator voted for it); the\n"
      "                             signed spend stays in the wallet. Not for a\n"
      "                             multisig's spend (it only goes again as itself)\n"
      "  wallet multisig create <signer> <label> --threshold <n> --member <label|address>...\n"
      "                             register a multisig in the network; its address\n"
      "                             stays when the signers change\n"
      "  wallet multisig create <label> --genesis --threshold <n> --member ...\n"
      "                             define one offline for a genesis (prints the entry)\n"
      "  wallet multisig add <label> <multisig-address>\n"
      "                             track an existing multisig by its address\n"
      "  wallet multisig ls         multisigs this wallet tracks, with addresses\n"
      "  wallet multisig show <multisig>\n"
      "                             signers and executor (from the network), the\n"
      "                             proposals this wallet knows\n"
      "  wallet multisig proposal <multisig> <id>\n"
      "                             one proposal: payments or signer set, votes\n"
      "  wallet multisig sync|balance <signer> <multisig>\n"
      "                             fetch its coins and kept parcels from keepers\n"
      "                             (balance: then print its spendable total)\n"
      "  wallet multisig export <multisig> <id> --out <file>\n"
      "  wallet multisig export <multisig> --coins --out <file>\n"
      "                             write a proposal (with its chunks, votes and\n"
      "                             anchor), or the proofs of the multisig's\n"
      "                             spendable coins, to a text file to carry by hand\n"
      "  wallet multisig import <file>\n"
      "                             take in such a file (several may be joined with\n"
      "                             cat), each parcel checked as if from the network\n"
      "  wallet multisig propose <signer> <multisig> <address> <amount> [--asset <asset>]\n"
      "  wallet multisig propose <signer> <multisig> --csv <file>\n"
      "                             [--memo <text>] [--keep|--offline] - propose a\n"
      "                             payment or a payout list (\"<address>,<amount>\n"
      "                             [,<asset>]\" per line, up to 451200 lines), with your\n"
      "                             approval; it goes to the other signers (--keep: and\n"
      "                             to keepers). --offline (here and on approve, reject,\n"
      "                             withdraw): no network - the signer set saved the\n"
      "                             last time it was read online, parcels kept in this\n"
      "                             wallet to carry with export / import\n"
      "  wallet multisig approve|reject <signer> <multisig> <id> [--keep|--offline]\n"
      "                             vote; at the threshold a signer set / executor\n"
      "                             change or an asset op is applied, a payout\n"
      "                             is the executor's\n"
      "  wallet multisig withdraw <signer> <multisig> <id> [--keep|--offline]\n"
      "                             withdraw your own proposal\n"
      "  wallet multisig cancel <signer> <multisig> <id> [--keep]\n"
      "                             propose an empty payout in the same slot: once\n"
      "                             executed, the original can never be paid\n"
      "  wallet multisig execute <signer> <multisig> <id> [--keep]\n"
      "                             executor: pay out an approved payout (resumes)\n"
      "  wallet multisig run <signer> <multisig> [--every <seconds>] [--once] [--keep]\n"
      "                             stay on: take in parcels, apply signer set /\n"
      "                             executor changes at the threshold, and as the\n"
      "                             executor pay out approved payouts (default 10 s)\n"
      "  wallet multisig consolidate <signer> <multisig> [--asset <asset>]\n"
      "                             executor: merge up to 16 small coins into one\n"
      "  wallet multisig set-config <signer> <multisig> --threshold <n>\n"
      "                    --member <label|address>... [--keep]\n"
      "                             propose a new signer set (address unchanged)\n"
      "  wallet multisig executor claim|release <signer> <multisig>\n"
      "  wallet multisig executor assign <signer> <multisig> <member|none> [--keep]\n"
      "                             who submits the multisig's transfers (one at a\n"
      "                             time); assign needs the threshold\n"
      "  wallet coin export <label> <coin-id>\n"
      "                             print the commit that created the coin (hex), for\n"
      "                             an issuer's seizure (--commit)\n"
      "  wallet asset create <signer> <ticker> --decimals <n> [--name <text>]\n"
      "                    [--uri <uri>] [--metadata-hash <hex>] [--max-supply <n>]\n"
      "                    [--freezable] [--seizable] [--pausable]\n"
      "                    [--mint-authority <who>] [--freeze-authority <who>]\n"
      "                    [--update-authority <who>|none]\n"
      "                             create an asset (a token); authorities default\n"
      "                             to <signer> (freeze: only if freezable or pausable)\n"
      "  wallet asset show <asset>\n"
      "                             one asset: metadata, supply, authorities\n"
      "  wallet asset update <signer> <asset> [--ticker <t>] [--name <text>]\n"
      "                    [--uri <uri>] [--metadata-hash <hex|none>]\n"
      "                             change the metadata (update authority)\n"
      "  wallet asset mint <signer> <asset> <address> <amount>\n"
      "  wallet asset mint <signer> <asset> --csv <file>\n"
      "                             issue (\"<address>,<amount>\" per line, up to 16):\n"
      "                             recorded in the registry, then delivered\n"
      "  wallet asset deliver <signer> <asset> <nonce>\n"
      "                             send a recorded mint that was not delivered\n"
      "  wallet asset authority <signer> <asset> mint|freeze|update <who>\n"
      "  wallet asset authority <signer> <asset> mint|freeze|update none --yes\n"
      "                             hand an authority over, or renounce it for good\n"
      "  wallet asset freeze|thaw <signer> <asset> <address>\n"
      "  wallet asset pause|unpause <signer> <asset>\n"
      "                             (freeze authority)\n"
      "  wallet asset seize <signer> <asset> <coin-id>... --to <address>\n"
      "                    [--commit <file>]...\n"
      "                             take frozen owners' coins (up to 16) to <address>;\n"
      "                             a coin this wallet does not know needs the commit\n"
      "                             that created it (`wallet coin export`)\n"
      "  wallet asset burn <label> <asset> <amount>\n"
      "                             send to the burn address (nobody can spend it)\n"
      "  (<who> is a wallet identity, a tier address or a multisig; when an\n"
      "   authority is a multisig, its signer's command becomes a proposal the\n"
      "   other signers approve with `wallet multisig approve`, applied at the\n"
      "   threshold; amounts are in minimal units)\n"
      "  (<multisig> is a label from `ls` - \"foundation\" is the genesis one - or\n"
      "   its address; `wallet pay` to a multisig address funds it; proposals and\n"
      "   votes arrive with `wallet receive`)\n"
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

// args[0] is "id"; `app` ("messenger" or "wallet") names the keystore in hints.
int cmd_id(const Keyring& ring, const std::vector<std::string>& args, const char* app) {
  if (args.size() == 2 && args[1] == "ls") {
    const auto entries = ring.list();
    for (const auto& e : entries) {
      std::printf("%-20s %s\n", e.label.c_str(), addr(e.pubkey).c_str());
    }
    if (entries.empty()) {
      std::fprintf(stderr, "no identities yet; create one with `tier %s id new <label>`\n",
                   app);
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
  // messenger send <label> <address> [--suite s] <text...>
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
    case Session::SendStatus::kept:
      std::printf("kept %s for %s with keepers (offline now; it takes it on its next receive)\n",
                  tier::client::to_hex(frame.msg_id).c_str(), addr(*peer).c_str());
      return 0;
    case Session::SendStatus::no_route:
      std::fputs("tier: tierd has no route to the recipient, and keepers did not take it\n",
                 stderr);
      return 1;
    case Session::SendStatus::failed:
      break;
  }
  std::fputs("tier: send failed (connection to tierd lost?)\n", stderr);
  return 1;
}

int cmd_msg_recv(const Keyring& ring, const std::vector<std::string>& args) {
  // messenger recv <label> [--follow] [--wait <seconds>]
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
  const auto show = [&sess](const Session::Incoming& in) {
    const std::string from = addr(in.sender);
    const char* const kept = in.kept_id ? " [kept by keepers]" : "";
    if (in.frame.type == tier::app::AppType::text) {
      const std::string text(in.frame.payload.begin(), in.frame.payload.end());
      std::printf("msg %s from %s (%s)%s: %s\n", tier::client::to_hex(in.frame.msg_id).c_str(),
                  from.c_str(), suite_name(in.suite), kept,
                  tier::core::printable(text).c_str());
      (void)sess.send_receipt(in);
    } else if (in.frame.type == tier::app::AppType::delivery_receipt) {
      std::printf("receipt from %s for %s%s\n", from.c_str(),
                  tier::client::to_hex(in.frame.payload).c_str(), kept);
    } else {
      std::printf("frame type %u from %s (%zu bytes, ignored)\n",
                  static_cast<unsigned>(in.frame.type), from.c_str(), in.frame.payload.size());
    }
    std::fflush(stdout);
  };
  // Messages left with keepers while we were offline: shown, then deleted
  // there. Other frame types (a payment parcel) stay for `wallet receive`.
  {
    std::string err;
    std::vector<tier::crypto::Digest256> done;
    if (const auto kept = sess.fetch_kept(err, &done)) {
      for (const auto& in : *kept) {
        if ((in.frame.type == tier::app::AppType::text ||
             in.frame.type == tier::app::AppType::delivery_receipt) &&
            in.kept_id) {
          show(in);
          done.push_back(*in.kept_id);
        }
      }
    }
    (void)sess.ack_kept(done);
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
    show(*in);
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
  const auto st = session.send(to, tier::msg::Suite::hybrid, frame);
  return st == Session::SendStatus::sent || st == Session::SendStatus::kept;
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
  if (p.owner_id == w.owner_hex) {
    (void)tier::client::ingest_parcel(w, outcome->detail);
  } else if (const auto mda = digest_from_hex(p.owner_id)) {
    // A multisig's spend: its change goes to the multisig, and an executed
    // part of a payout is recorded as done (else it would be planned again).
    (void)tier::client::ingest_multisig_commit(w, *mda, outcome->detail);
  }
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
    // A module's marker is no coin of the wallet: the validators guard it.
    if (in.source != tier::codec::InputSource::marker) {
      coin_ids.push_back(tier::client::to_hex(in.coin_id));
    }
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

// An asset as the user names it: BYTE, TIER or its asset address.
std::string asset_text(const tier::codec::AssetId& a) { return tier::ledger::asset_name(a); }

std::optional<tier::codec::AssetId> parse_asset(const std::string& v) {
  const auto a = tier::ledger::parse_asset_name(v);
  if (!a) {
    std::fprintf(stderr, "tier: '%s' is not an asset (BYTE, TIER or an asset address)\n",
                 v.c_str());
  }
  return a;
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
    std::map<tier::codec::AssetId, std::uint64_t> by_asset;
    for (const auto& c : w->store.spendable(w->owner_hex)) {
      by_asset[c.asset_id] += c.amount;
    }
    if (by_asset.empty()) {
      std::printf("no spendable coins\n");
    }
    for (const auto& [asset, total] : by_asset) {
      std::printf("asset %s: %llu\n", asset_text(asset).c_str(),
                  static_cast<unsigned long long>(total));
    }
    const auto pending = w->store.pending_spends(w->owner_hex);
    if (!pending.empty()) {
      std::uint64_t held = 0;
      for (const auto& c : w->store.coins()) {
        if (c.owner_id == w->owner_hex && c.status == 1 && c.asset_id == tier::codec::kTierAsset) {
          held += c.amount;
        }
      }
      std::printf("in %zu unconfirmed spend(s): %llu TIER; `tier wallet "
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
    std::printf("%s  asset=%s amount=%llu %s %s\n", c.coin_id.c_str(),
                asset_text(c.asset_id).c_str(), static_cast<unsigned long long>(c.amount),
                c.source == 0 ? "genesis" : "tx", state.c_str());
  }
  return 0;
}

// Pay into a multisig (owner kind 3 = its MDA).
int pay_to_multisig(const Keyring& ring, const std::string& label,
                    const tier::crypto::Digest256& mda, std::uint64_t amount,
                    std::uint64_t fee, const tier::codec::AssetId& asset) {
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
  // Check the multisig is registered first: paying a module address nobody
  // controls would lock the coins forever. The keepers keep the payment for
  // the multisig by themselves (the validators see the commit), so no parcel
  // goes to its signers.
  const auto st_reply = session->query_module(tier::modules::multisig::registry_id(),
                                              tier::modules::multisig::query_config(mda));
  const auto st = st_reply && st_reply->ok
                      ? tier::modules::multisig::decode_config_view(tier::crypto::ByteSpan(
                            st_reply->state.data(), st_reply->state.size()))
                      : std::nullopt;
  if (!st || !*st) {
    const std::string why =
        !st_reply  ? std::string("tierd did not answer")
        : st && !*st ? std::string("not registered")
                     : std::string(st_reply->state.begin(), st_reply->state.end());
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
      fee, err, asset);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  if (!submit_new_spend(*session, *w, spend->transfer, w->owner_hex, {},
                        id->public_key(), retry_hint)) {
    return 1;
  }
  std::printf("  paid %llu %s into multisig %s\n",
              static_cast<unsigned long long>(amount), asset_text(asset).c_str(),
              tier::client::module_address_of(mda).c_str());
  return 0;
}

// Keep a committed payment with the recipient's keepers too, so it finds the
// coin even if the parcel never reaches it (paid storage; free for now).
void keep_payment(Session& session, const tier::crypto::Digest256& recipient_owner,
                  const tier::crypto::Digest256& payer, const std::vector<std::uint8_t>& parcel) {
  const auto commit =
      tier::client::decode_commit_any(tier::crypto::ByteSpan(parcel.data(), parcel.size()));
  if (!commit) {
    return;
  }
  tier::keeper::Record r;
  r.type = tier::keeper::RecordType::utxo;
  r.recipient = recipient_owner;
  r.payer = payer;
  r.data = tier::client::encode_bare_commit(commit->transfer.body, commit->cert);
  const auto res = session.keeper_put(tier::keeper::encode_record(r));
  std::printf("  keepers: %s\n", res ? res->text.c_str() : "tierd did not answer");
}

int cmd_wallet_pay(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet pay <label> <address> <amount> [--fee <n>] [--asset <asset>] [--keep]
  if (args.size() < 5) {
    return usage();
  }
  const auto to = tier::client::parse_recipient(args[3]);
  const auto amount = parse_u64(args[4]);
  std::uint64_t fee = 0;
  tier::codec::AssetId asset = tier::codec::kTierAsset;
  bool keep = false;
  for (std::size_t i = 5; i < args.size(); ++i) {
    if (args[i] == "--keep") {
      keep = true;
    } else if (args[i] == "--fee" && i + 1 < args.size()) {
      const auto f = parse_u64(args[++i]);
      if (!f) {
        return usage();
      }
      fee = *f;
    } else if (args[i] == "--asset" && i + 1 < args.size()) {
      const auto a = parse_asset(args[++i]);
      if (!a) {
        return 2;
      }
      asset = *a;
    } else {
      return usage();
    }
  }
  if (!to || !amount) {
    std::fputs("tier: <address> must be a valid tier (person or multisig) "
               "address and <amount> a whole number\n",
               stderr);
    return 2;
  }
  if (to->module) {
    return pay_to_multisig(ring, args[2], to->mda, *amount, fee, asset);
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
  const auto spend = tier::client::plan_payment_to(
      *w, *id,
      tier::ledger::Owner{tier::codec::kOwnerKindSingleKey, tier::client::owner_id_of(to->key)},
      *amount, fee, err, asset);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  const auto parcel = submit_new_spend(*session, *w, spend->transfer, w->owner_hex, {to->key},
                                       id->public_key(), retry_hint);
  if (!parcel) {
    return 1;
  }
  if (keep) {
    keep_payment(*session, tier::client::owner_id_of(to->key), w->owner_id, *parcel);
  }
  return 0;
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

// A multisig coordination parcel taken in (take_coordination).
enum class Took : std::uint8_t { kept, held, no };
Took take_coordination(Session* session, tier::client::Wallet& wallet,
                       const std::vector<std::uint8_t>& parcel, std::string& what,
                       std::set<std::string>& refreshed);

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
  // One incoming payment frame or receipt (delivered now, or kept by keepers
  // while we were offline). false: not a wallet frame (left for others).
  // Multisigs whose signer set was refreshed in this run (take_coordination).
  std::set<std::string> refreshed;
  // A parcel held back (its proposal not here yet) is not acknowledged: it
  // comes again, from the mailbox or the keepers, once the proposal is in.
  bool held = false;
  const auto take = [&sess, &wallet, &refreshed, &held](const Session::Incoming& in) {
    const char* const kept = in.kept_id ? " (kept by keepers)" : "";
    held = false;
    if (in.frame.type == tier::app::AppType::payment) {
      const auto coins = tier::client::ingest_parcel(wallet, in.frame.payload);
      for (const auto& c : coins) {
        std::printf("received coin %s amount=%llu from %s%s\n", c.coin_id.c_str(),
                    static_cast<unsigned long long>(c.amount), addr(in.sender).c_str(), kept);
      }
      // Multisig coordination: proposals, votes, a payout's committed part.
      std::string what;
      const Took took = take_coordination(&sess, wallet, in.frame.payload, what, refreshed);
      const bool coordination = took == Took::kept;
      held = took == Took::held && coins.empty();
      if (coordination) {
        std::printf("multisig: %s from %s%s\n", what.c_str(), addr(in.sender).c_str(), kept);
      }
      if (held) {
        std::printf("held a parcel from %s for later (its proposal is not here yet)\n",
                    addr(in.sender).c_str());
      } else if (coins.empty() && !coordination) {
        std::printf("ignored a parcel from %s (invalid, known, or not for us)\n",
                    addr(in.sender).c_str());
      } else {
        (void)sess.send_receipt(in);
      }
    } else if (in.frame.type == tier::app::AppType::delivery_receipt) {
      const std::string acked = tier::client::to_hex(in.frame.payload);
      wallet.store.mark_delivered(acked);
      std::printf("receipt from %s for %s\n", addr(in.sender).c_str(), acked.c_str());
    } else {
      return false;
    }
    std::fflush(stdout);
    return true;
  };
  // Kept for us with keepers: payments (a payer's --keep) and parcels sent
  // while we were offline (deleted there once taken).
  {
    std::string err;
    if (const auto records = sess.keeper_fetch(wallet.owner_id, err)) {
      for (const auto& bytes : *records) {
        const auto r = tier::keeper::decode_record(
            tier::crypto::ByteSpan(bytes.data(), bytes.size()));
        if (!r || r->type != tier::keeper::RecordType::utxo) {
          continue;
        }
        for (const auto& c : tier::client::ingest_parcel(wallet, r->data)) {
          std::printf("received coin %s amount=%llu (kept by keepers)\n", c.coin_id.c_str(),
                      static_cast<unsigned long long>(c.amount));
        }
      }
      std::vector<tier::crypto::Digest256> done;
      for (const auto& in : sess.open_kept(*records, &done)) {
        if (take(in) && !held && in.kept_id) {
          done.push_back(*in.kept_id);
        }
      }
      (void)sess.ack_kept(done);
    }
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
    if (!take(*in)) {
      std::printf("ignored frame type %u from %s\n", static_cast<unsigned>(in->frame.type),
                  addr(in->sender).c_str());
      std::fflush(stdout);
    }
    if (!held) {
      (void)sess.ack(in->mail_id);
    }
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

// The network id every module signature binds (tier::codec::network_bound),
// from the network's genesis; nullopt, with a message, when there is none.
std::optional<tier::crypto::Digest256> genesis_network_id() {
  std::string err;
  const auto g = tier::client::load_genesis(tier::client::network_name(), err);
  if (!g) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return std::nullopt;
  }
  return g->committee.network_id;
}

// ---- tier wallet multisig ----
//
// A multisig is named by a local label (created, added, or "foundation" - the
// genesis one) or by its address. The network keeps only its signer set and
// its executor (the registry); its coins are kept by keepers; proposals and
// votes are signed parcels the members send each other (and, with --keep, to
// keepers). The executor - one member at a time, chosen in the registry - pays
// approved payouts out. See docs-internal/multisig-v2-design.md.

namespace ms = tier::modules::multisig;

constexpr int kRegistryWaitMs = 20000;

struct MultisigRef {
  tier::crypto::Digest256 mda{};
  std::string label;  // empty if the wallet does not track it
};

// Track the genesis multisigs (quietly: no genesis yet is fine).
void track_genesis_multisig(tier::cli::WalletStore& store) {
  std::string err;
  if (const auto g = tier::client::load_genesis(tier::client::network_name(), err)) {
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
                 "tier: no multisig '%s' (see `tier wallet multisig ls`, or give its address)\n",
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

// The multisig's record in the registry, as more than a third of the committee
// reports it (through `session`, or anonymously when null). nullopt (printed)
// when there is no answer; an engaged empty optional when it is not registered.
std::optional<std::optional<ms::ConfigView>> registry_lookup(Session* session,
                                                             const tier::crypto::Digest256& mda) {
  const auto q = ms::query_config(mda);
  std::optional<Session::ModuleStateOutcome> r;
  std::string err;
  if (session != nullptr) {
    r = session->query_module(ms::registry_id(), q);
  } else {
    r = tier::client::query_module_anonymous(tier::client::client_socket_path(),
                                             ms::registry_id(), q, err);
  }
  if (!r) {
    std::fprintf(stderr, "tier: tierd did not answer the registry query%s%s\n",
                 err.empty() ? "" : ": ", err.c_str());
    return std::nullopt;
  }
  if (!r->ok) {
    std::fprintf(stderr, "tier: cannot read the multisig registry: %s\n",
                 std::string(r->state.begin(), r->state.end()).c_str());
    return std::nullopt;
  }
  auto v = ms::decode_config_view(tier::crypto::ByteSpan(r->state.data(), r->state.size()));
  if (!v) {
    std::fputs("tier: the committee's answer about the multisig does not decode\n", stderr);
  } else if (*v) {
    // Kept as the snapshot --offline acts on (the last answer seen).
    if (auto store = unbound_wallet_store()) {
      (void)store->put_ms_item(
          tier::cli::MultisigItem{tier::client::to_hex(mda), "R", "", "", r->state,
                                  static_cast<std::int64_t>(std::time(nullptr))},
          true);
    }
  }
  return v;
}

// Store a coordination parcel. One from a signer this wallet does not know
// for a multisig it knows gets that multisig's signer set refreshed from the
// registry (once per `refreshed`: a rotation not seen yet) and a second try;
// still refused then, it is not from a signer and is let go. One for a
// proposal not here yet is held: the caller leaves it unacknowledged, and it
// comes again (mailbox, keepers) until the proposal is in or it expires.
Took take_coordination(Session* session, tier::client::Wallet& wallet,
                       const std::vector<std::uint8_t>& parcel, std::string& what,
                       std::set<std::string>& refreshed) {
  tier::client::HeldParcel held;
  if (tier::client::store_coordination(wallet, parcel, &what, &held)) {
    return Took::kept;
  }
  if (!held.later) {
    return Took::no;
  }
  if (held.mda.empty()) {
    return Took::held;
  }
  // Only for a multisig this wallet has (added, or a registry answer kept):
  // a parcel does not bring in a multisig it is no part of.
  const bool known = wallet.store.multisig_by_mda(held.mda).has_value() ||
                     !wallet.store.ms_items(held.mda, "R").empty();
  const auto mda = digest_from_hex(held.mda);
  if (!known || !mda || !refreshed.insert(held.mda).second) {
    return Took::no;
  }
  (void)registry_lookup(session, *mda);
  tier::client::HeldParcel again;
  if (tier::client::store_coordination(wallet, parcel, &what, &again)) {
    return Took::kept;
  }
  return again.later && again.mda.empty() ? Took::held : Took::no;
}

// The last registry answer about `mda` this wallet saw (registry_lookup keeps
// it), and when; std::nullopt if there is none.
std::optional<std::pair<ms::ConfigView, std::int64_t>> config_snapshot(
    const tier::crypto::Digest256& mda) {
  auto store = unbound_wallet_store();
  if (!store) {
    return std::nullopt;
  }
  for (const auto& it : store->ms_items(tier::client::to_hex(mda), "R")) {
    auto v = ms::decode_config_view(tier::crypto::ByteSpan(it.data.data(), it.data.size()));
    if (v && *v && (*v)->mda == mda) {
      return std::make_pair(std::move(**v), it.ts);
    }
  }
  return std::nullopt;
}

std::optional<ms::ConfigView> registry_config(Session* session, const MultisigRef& ref) {
  auto v = registry_lookup(session, ref.mda);
  if (!v) {
    return std::nullopt;
  }
  if (!*v) {
    std::fprintf(stderr, "tier: %s is not a multisig of this network\n",
                 display_name(ref).c_str());
    return std::nullopt;
  }
  return std::move(*v);
}

std::string who(const std::vector<tier::client::KeyEntry>& keys,
                const tier::crypto::Ed25519PublicKey& k) {
  for (const auto& e : keys) {
    if (e.pubkey == k) {
      return addr(k) + " (" + e.label + ")";
    }
  }
  return addr(k);
}

std::string payee_of(const ms::Payment& p, const std::vector<tier::client::KeyEntry>& keys) {
  if (p.output.owner.kind == tier::codec::kOwnerKindModule) {
    return "multisig " + tier::client::module_address_of(p.output.owner.id);
  }
  return p.hint ? who(keys, *p.hint) : std::string("?");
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

// A signer key: a wallet identity label or a tier address.
std::optional<tier::crypto::Ed25519PublicKey> member_key(const Keyring& ring,
                                                         const std::string& v) {
  if (auto pk = tier::client::parse_pubkey(v)) {
    return pk;
  }
  if (const auto e = ring.find(v)) {
    return e->pubkey;
  }
  std::fprintf(stderr, "tier: member '%s' is neither a tier address nor a wallet identity\n",
               v.c_str());
  return std::nullopt;
}

// --threshold <n> --member <x>... from args[from..]; other flags are left to
// the caller in `rest`.
std::optional<ms::SignerConfig> parse_signer_set(const Keyring& ring,
                                                 const std::vector<std::string>& args,
                                                 std::size_t from,
                                                 std::vector<std::string>& rest) {
  ms::SignerConfig c;
  std::uint64_t threshold = 0;
  for (std::size_t i = from; i < args.size(); ++i) {
    if ((args[i] == "--threshold" || args[i] == "--member") && i + 1 < args.size()) {
      const std::string& v = args[++i];
      if (args[i - 1] == "--threshold") {
        const auto t = parse_u64(v);
        if (!t) {
          return std::nullopt;
        }
        threshold = *t;
      } else {
        const auto pk = member_key(ring, v);
        if (!pk) {
          return std::nullopt;
        }
        c.members.push_back(*pk);
      }
    } else {
      rest.push_back(args[i]);
    }
  }
  if (threshold == 0 || threshold > 0xffff) {
    std::fputs("tier: need --threshold in 1..members\n", stderr);
    return std::nullopt;
  }
  c.threshold = static_cast<std::uint16_t>(threshold);
  if (!ms::valid_config(c)) {
    std::fprintf(stderr,
                 "tier: need 1..%zu distinct --member and --threshold in 1..members\n",
                 ms::kMaxMembers);
    return std::nullopt;
  }
  return c;
}

// A member acting on a multisig: its unlocked identity, wallet, a session, the
// live registry record and its position in the signer set. Kept in place (the
// session refers to the identity).
struct Acting {
  explicit Acting(tier::crypto::NodeIdentity i, tier::client::Wallet w)
      : id(std::move(i)), wallet(std::move(w)) {}
  Acting(const Acting&) = delete;
  Acting& operator=(const Acting&) = delete;
  Acting(Acting&&) = delete;
  Acting& operator=(Acting&&) = delete;
  ~Acting() = default;

  tier::crypto::NodeIdentity id;
  tier::client::Wallet wallet;
  std::unique_ptr<Session> session;  // null when offline
  MultisigRef ref;
  ms::ConfigView cfg;
  std::uint16_t member = 0;
  std::string signer;  // the identity's label
  // --offline: no tierd, the signer set from the last registry snapshot;
  // parcels are only kept here (to carry with `export`).
  bool offline = false;
};

std::unique_ptr<Acting> act_as(const Keyring& ring, const std::string& signer,
                               const MultisigRef& ref, bool offline = false) {
  const auto entry = ring.find(signer);
  if (!entry) {
    std::fprintf(stderr, "tier: no wallet identity '%s' (see `tier wallet id ls`)\n",
                 signer.c_str());
    return nullptr;
  }
  std::optional<ms::ConfigView> cfg;
  if (offline) {
    auto snap = config_snapshot(ref.mda);
    if (!snap) {
      std::fprintf(stderr,
                   "tier: no saved signer set of %s to act on offline: run a multisig\n"
                   "command for it online once (e.g. `tier wallet multisig show %s`)\n",
                   display_name(ref).c_str(), display_name(ref).c_str());
      return nullptr;
    }
    std::array<char, 32> when{};
    const auto t = static_cast<std::time_t>(snap->second);
    std::tm tm{};
    (void)gmtime_r(&t, &tm);
    (void)std::strftime(when.data(), when.size(), "%Y-%m-%d %H:%M UTC", &tm);
    std::printf("offline: the signer set as of %s (epoch %llu); if it changed since,\n"
                "these signatures are stale\n",
                when.data(), static_cast<unsigned long long>(snap->first.epoch));
    cfg = std::move(snap->first);
  } else {
    cfg = registry_config(nullptr, ref);
  }
  if (!cfg) {
    return nullptr;
  }
  const auto me = tier::client::member_index(cfg->signers.members, entry->pubkey);
  if (!me) {
    std::fprintf(stderr, "tier: '%s' is not a signer of %s\n", signer.c_str(),
                 display_name(ref).c_str());
    return nullptr;
  }
  auto w = wallet_for(ring, signer);
  if (!w) {
    return nullptr;
  }
  auto id = unlock(ring, signer);
  if (!id) {
    return nullptr;
  }
  auto a = std::make_unique<Acting>(std::move(*id), std::move(*w));
  a->offline = offline;
  if (!offline) {
    try {
      a->session = std::make_unique<Session>(tier::client::client_socket_path(), a->id,
                                             tier::client::network_name());
    } catch (const std::exception& e) {
      std::fprintf(stderr, "tier: %s\n", e.what());
      return nullptr;
    }
  }
  a->ref = ref;
  a->cfg = std::move(*cfg);
  a->member = *me;
  a->signer = signer;
  // A multisig acted on is tracked from now on.
  const std::string mda_hex = tier::client::to_hex(ref.mda);
  if (!a->wallet.store.multisig_by_mda(mda_hex)) {
    tier::cli::WalletMultisig m;
    m.label = "ms-" + mda_hex.substr(0, 8);
    m.threshold = a->cfg.signers.threshold;
    for (const auto& k : a->cfg.signers.members) {
      m.members.push_back(hex(k));
    }
    m.mda = mda_hex;
    (void)a->wallet.store.add_multisig(m);
    a->ref.label = m.label;
  }
  return a;
}

std::string mda_hex(const Acting& a) { return tier::client::to_hex(a.ref.mda); }

// Module signatures are over the network-bound digest (tier::codec::network_bound).
ms::Signature sign_with(const tier::crypto::NodeIdentity& id,
                        const tier::crypto::Digest256& network_id,
                        const tier::crypto::Digest256& digest) {
  const auto d = tier::codec::network_bound(network_id, digest);
  const auto sig = id.signer().sign(tier::crypto::ByteSpan(d.data(), d.size()));
  ms::Signature out{};
  std::copy_n(sig.begin(), std::min(sig.size(), out.size()), out.begin());
  return out;
}

// Store coordination parcels locally and send them to every other member (as
// sealed parcels through tierd; queued for `wallet resend`), and with `keep`
// also to the multisig's keepers (for 30 days).
void share(Acting& a, const std::vector<std::vector<std::uint8_t>>& parcels, bool keep) {
  if (a.offline) {
    for (const auto& p : parcels) {
      (void)tier::client::store_coordination(a.wallet, p);
    }
    std::printf("  kept in this wallet only (offline); carry it to the others with\n"
                "  tier wallet multisig export %s <id> --out <file>\n",
                display_name(a.ref).c_str());
    return;
  }
  std::size_t sent = 0;
  std::size_t wanted = 0;
  for (const auto& p : parcels) {
    (void)tier::client::store_coordination(a.wallet, p);
    const Delivery d =
        deliver_to_all(*a.session, a.wallet, a.cfg.signers.members, a.id.public_key(), p);
    sent += d.sent;
    wanted += d.wanted;
  }
  std::printf("  sent to the other signers: %zu of %zu parcel deliveries%s\n", sent, wanted,
              sent < wanted ? " (`tier wallet resend` retries)" : "");
  if (!keep) {
    return;
  }
  const auto now = static_cast<std::uint64_t>(std::time(nullptr));
  std::size_t kept = 0;
  std::string why;
  for (const auto& p : parcels) {
    tier::keeper::Record r;
    r.type = tier::keeper::RecordType::proposal;
    r.recipient = a.ref.mda;
    r.expires = now + tier::keeper::kMaxTtl;
    r.payer = tier::client::owner_id_of(a.id.public_key());
    r.data = p;
    const auto res = a.session->keeper_put(tier::keeper::encode_record(r));
    if (res && res->ok) {
      ++kept;
    } else {
      why = res ? res->text : "tierd did not answer";
    }
  }
  std::printf("  kept with keepers: %zu of %zu%s%s\n", kept, parcels.size(),
              why.empty() ? "" : " - ", why.c_str());
}

// Fetch the multisig's keeper records: its coins, and parcels members kept.
bool sync_multisig(Acting& a, bool quiet = false) {
  std::string err;
  const auto records = a.session->keeper_fetch(a.ref.mda, err);
  if (!records) {
    std::fprintf(stderr, "tier: keepers: %s\n", err.c_str());
    return false;
  }
  const auto in = tier::client::ingest_multisig_records(a.wallet, a.ref.mda, *records);
  // Parcels are kept only from the multisig's signers and for a kept proposal
  // (store_coordination): the signer set first, fresh from the registry (a
  // rotation brings new signers), then proposals, then the rest.
  (void)registry_lookup(a.session.get(), a.ref.mda);
  const std::size_t parcels = tier::client::store_coordination_all(a.wallet, in.parcels);
  if (!quiet) {
    std::printf("synced %s: %zu spendable coin(s) (%zu new, %zu spent), %zu new parcel(s)\n",
                display_name(a.ref).c_str(), in.coins, in.added, in.gone, parcels);
  }
  return true;
}

// The proposal of this multisig whose subject starts with `id` (4+ hex chars).
std::optional<std::string> find_proposal(const tier::cli::WalletStore& store,
                                         const std::string& mda, const std::string& id,
                                         bool quiet = false) {
  if (id.size() < 4) {
    std::fputs("tier: give at least 4 hex characters of the proposal id\n", stderr);
    return std::nullopt;
  }
  std::vector<std::string> hits;
  for (const auto& it : store.ms_items(mda, "P")) {
    if (it.subject.compare(0, id.size(), id) == 0 &&
        std::find(hits.begin(), hits.end(), it.subject) == hits.end()) {
      hits.push_back(it.subject);
    }
  }
  if (hits.empty() && quiet) {
    return std::nullopt;
  }
  if (hits.size() != 1) {
    std::fprintf(stderr,
                 hits.empty() ? "tier: no proposal %s here (`sync` fetches kept ones)\n"
                              : "tier: proposal id %s is ambiguous; give more characters\n",
                 id.c_str());
    return std::nullopt;
  }
  return hits.front();
}

bool withdrawn(const tier::crypto::Digest256& network_id, const tier::cli::WalletStore& store,
               const ms::Proposal& p, const std::string& subject) {
  for (const auto& it : store.ms_items("", "W", subject)) {
    const auto x = ms::decode_withdraw(network_id, it.data);
    if (x && x->creator == p.creator) {
      return true;
    }
  }
  return false;
}

std::set<std::uint32_t> done_parts(const tier::cli::WalletStore& store, const std::string& mda,
                                   const std::string& subject) {
  std::set<std::uint32_t> out;
  for (const auto& it : store.ms_items(mda, "D", subject)) {
    out.insert(static_cast<std::uint32_t>(std::strtoul(it.key.c_str(), nullptr, 10)));
  }
  return out;
}

// Another payout of this multisig whose first part took `slot`, if the wallet
// knows one (from its own execution or the keepers' part records).
std::optional<std::string> slot_taken_by(const tier::crypto::Digest256& network_id,
                                         const tier::cli::WalletStore& store,
                                         const std::string& mda, std::uint64_t slot,
                                         const std::string& except) {
  for (const auto& it : store.ms_items(mda, "P")) {
    if (it.subject == except) {
      continue;
    }
    const auto q = ms::decode_proposal(network_id, it.data);
    if (q && q->kind == ms::kKindPay && q->slot == slot &&
        done_parts(store, mda, it.subject).count(0) != 0) {
      return it.subject;
    }
  }
  return std::nullopt;
}

const char* kind_name(std::uint8_t k) {
  switch (k) {
    case ms::kKindPay:
      return "payout";
    case ms::kKindRotate:
      return "signers";
    case ms::kKindAssign:
      return "executor";
    case ms::kKindAsset:
      return "asset";
    default:
      return "seize";
  }
}

// Send a registry request, then wait until the registry shows `done`.
bool submit_registry(Acting& a, const std::vector<std::uint8_t>& request,
                     const std::function<bool(const ms::ConfigView&)>& done) {
  const auto r = a.session->submit_shard(tier::client::shard_submit_frame(request));
  if (!r || !r->ok) {
    std::fprintf(stderr, "tier: the registry request did not reach the committee: %s\n",
                 r ? std::string(r->detail.begin(), r->detail.end()).c_str()
                   : "tierd did not answer");
    return false;
  }
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kRegistryWaitMs);
  while (std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    const auto v = registry_lookup(&*a.session, a.ref.mda);
    if (v && *v && done(**v)) {
      a.cfg = **v;
      return true;
    }
  }
  std::fputs("tier: the registry did not take the request (stale or not approved?)\n", stderr);
  return false;
}

// A rotate / assign proposal reached the threshold: submit it to the registry.
int apply_config_proposal(Acting& a, const ms::Proposal& p, const std::string& subject_hex) {
  const auto subject_opt = digest_from_hex(subject_hex);
  if (!subject_opt) {
    std::fputs("tier: bad proposal id\n", stderr);
    return 1;
  }
  const tier::crypto::Digest256 subject = *subject_opt;
  const auto approvals = tier::client::approvals_of(a.wallet.genesis.committee.network_id, a.wallet.store, a.cfg, subject);
  if (approvals.size() < a.cfg.signers.threshold) {
    std::printf("  %zu of %u approvals; waiting for more\n", approvals.size(),
                static_cast<unsigned>(a.cfg.signers.threshold));
    return 0;
  }
  if (p.epoch != a.cfg.epoch || (p.kind == ms::kKindAssign && p.lease != a.cfg.lease)) {
    std::fputs("tier: the registry moved on since this proposal; it is stale\n", stderr);
    return 1;
  }
  const std::uint64_t epoch = a.cfg.epoch;
  const std::uint64_t lease = a.cfg.lease;
  if (p.kind == ms::kKindRotate) {
    if (!submit_registry(a, ms::encode_rotate(p.mda, epoch, p.next, approvals),
                         [&](const ms::ConfigView& c) { return c.epoch > epoch; })) {
      return 1;
    }
    std::printf("signer set changed (epoch %llu); the address is the same\n",
                static_cast<unsigned long long>(a.cfg.epoch));
    return 0;
  }
  if (!submit_registry(a, ms::encode_assign(p.mda, epoch, lease, p.executor, approvals),
                       [&](const ms::ConfigView& c) { return c.lease > lease; })) {
    return 1;
  }
  std::printf("executor is now %s\n",
              a.cfg.executor ? std::to_string(*a.cfg.executor).c_str() : "nobody");
  return 0;
}

// ---- Assets: the registry ops and the transfers they lead to ----
//
// An asset (libs/modules/assets) lives in the registry shard. Its
// authority ops are signed by the authority's key, or approved by a threshold
// of a multisig's signers (an asset proposal, applied like a signer-set change).
// A mint is recorded there first, then delivered by a transfer anyone may send;
// a seizure is a transfer the freeze authority authorizes.

namespace assets = tier::modules::assets;

tier::crypto::ByteSpan span_of(const std::vector<std::uint8_t>& b) {
  return tier::crypto::ByteSpan(b.data(), b.size());
}

// Ask the registry shard (through `session`, or anonymously when null). nullopt
// (printed unless `quiet`) when there is no agreed answer.
std::optional<std::vector<std::uint8_t>> ask_registry(Session* session,
                                                      const std::vector<std::uint8_t>& q,
                                                      bool quiet = false) {
  std::optional<Session::ModuleStateOutcome> r;
  std::string err;
  if (session != nullptr) {
    r = session->query_module(ms::registry_id(), q);
  } else {
    r = tier::client::query_module_anonymous(tier::client::client_socket_path(),
                                             ms::registry_id(), q, err);
  }
  if (!r || !r->ok) {
    if (!quiet) {
      std::fprintf(stderr, "tier: cannot read the asset registry: %s\n",
                   !r ? ("tierd did not answer" + (err.empty() ? "" : ": " + err)).c_str()
                      : std::string(r->state.begin(), r->state.end()).c_str());
    }
    return std::nullopt;
  }
  return std::move(r->state);
}

std::optional<assets::Asset> asset_of(Session* session, const tier::codec::AssetId& asset,
                                             bool quiet = false) {
  const auto a = ask_registry(session, assets::query_asset(asset), quiet);
  if (!a) {
    return std::nullopt;
  }
  const auto v = assets::decode_asset_answer(span_of(*a));
  if (!v || !*v) {
    if (!quiet) {
      std::fprintf(stderr, v ? "tier: no asset %s in this network\n"
                             : "tier: the committee's answer about asset %s does not decode\n",
                   asset_text(asset).c_str());
    }
    return std::nullopt;
  }
  return *v;
}

std::optional<assets::MintRecord> mint_record_of(Session* session, const tier::codec::AssetId& asset,
                                              std::uint64_t nonce, bool quiet = false) {
  const auto a = ask_registry(session, assets::query_mint(assets::mint_marker(asset, nonce)), quiet);
  if (!a) {
    return std::nullopt;
  }
  const auto v = assets::decode_mint_answer(span_of(*a));
  if (!v || !*v) {
    if (!quiet) {
      std::fprintf(stderr, "tier: no mint record of asset %s at nonce %llu\n", asset_text(asset).c_str(),
                   static_cast<unsigned long long>(nonce));
    }
    return std::nullopt;
  }
  return *v;
}

std::optional<bool> frozen_in(Session* session, const tier::codec::AssetId& asset,
                              const tier::ledger::Owner& owner) {
  const auto a = ask_registry(session, assets::query_frozen(asset, owner));
  return a ? assets::decode_frozen_answer(span_of(*a)) : std::nullopt;
}

bool same_outputs(const std::vector<tier::codec::Output>& a,
                  const std::vector<tier::codec::Output>& b) {
  return std::equal(a.begin(), a.end(), b.begin(), b.end(),
                    [](const tier::codec::Output& x, const tier::codec::Output& y) {
                      return x.owner.kind == y.owner.kind && x.owner.id == y.owner.id &&
                             x.asset_id == y.asset_id && x.amount == y.amount;
                    });
}

std::string owner_text(const tier::ledger::Owner& o,
                       const std::vector<tier::client::KeyEntry>& keys) {
  if (o.kind == tier::codec::kOwnerKindModule) {
    return "multisig " + tier::client::module_address_of(o.id);
  }
  for (const auto& e : keys) {
    if (tier::client::owner_id_of(e.pubkey) == o.id) {
      return addr(e.pubkey) + " (" + e.label + ")";
    }
  }
  return "owner " + tier::client::to_hex(o.id).substr(0, 16);
}

std::string authority_text(const std::optional<assets::Authority>& a,
                           const std::vector<tier::client::KeyEntry>& keys) {
  if (!a) {
    return "none (renounced)";
  }
  if (a->kind == assets::kAuthorityKey) {
    return who(keys, a->id);
  }
  std::string label;
  if (auto store = unbound_wallet_store()) {
    if (const auto m = store->multisig_by_mda(tier::client::to_hex(a->id))) {
      label = " (" + m->label + ")";
    }
  }
  return "multisig " + tier::client::module_address_of(a->id) + label;
}

const char* which_name(std::uint8_t which) {
  return which == assets::kWhichMint ? "mint" : which == assets::kWhichFreeze ? "freeze" : "update";
}

// One line on what an asset / seize proposal asks for.
std::string describe_asset_proposal(const ms::Proposal& p,
                                    const std::vector<tier::client::KeyEntry>& keys) {
  if (p.kind == ms::kKindSeize) {
    const auto s = tier::client::decode_seize_payload(span_of(p.payload));
    if (!s || s->transfer.body.outputs.empty()) {
      return "?";
    }
    const auto& out = s->transfer.body.outputs.front();
    return "asset " + asset_text(s->asset_id) + ": seize " +
           std::to_string(s->transfer.body.inputs.size()) + " coin(s), " +
           std::to_string(out.amount) + " to " + owner_text(out.owner, keys);
  }
  const auto op = assets::decode_op_signed(span_of(p.payload));
  if (!op) {
    return "?";
  }
  std::string s = "asset " + asset_text(op->asset_id) + " (nonce " +
                  std::to_string(op->nonce) + "): ";
  switch (op->op) {
    case assets::kOpUpdateMeta:
      return s + "metadata -> ticker " + op->meta.ticker + ", name \"" + op->meta.name +
             "\", uri \"" + op->meta.uri + "\", hash " +
             (op->meta.metadata_hash == tier::crypto::Digest256{}
                  ? std::string("none")
                  : tier::client::to_hex(op->meta.metadata_hash));
    case assets::kOpMint: {
      std::uint64_t sum = 0;
      for (const auto& o : op->outputs) {
        sum += o.amount;
      }
      s += "mint " + std::to_string(sum) + " to " + std::to_string(op->outputs.size()) +
           " recipient(s):";
      for (const auto& o : op->outputs) {
        s += " " + std::to_string(o.amount) + " to " + owner_text(o.owner, keys) + ";";
      }
      return s;
    }
    case assets::kOpSetAuthority:
      return s + which_name(op->which) + " authority -> " + authority_text(op->next, keys);
    case assets::kOpFreeze:
      return s + "freeze " + owner_text(op->owner, keys);
    case assets::kOpThaw:
      return s + "thaw " + owner_text(op->owner, keys);
    case assets::kOpPause:
      return s + "pause";
    default:
      return s + "unpause";
  }
}

// An asset proposal whose op the asset has moved past (another op came first).
bool asset_proposal_stale(Session* session, const ms::Proposal& p) {
  if (p.kind != ms::kKindAsset) {
    return false;
  }
  const auto op = assets::decode_op_signed(span_of(p.payload));
  if (!op) {
    return false;
  }
  const auto inst = asset_of(session, op->asset_id, true);
  return inst && inst->nonce > op->nonce;
}

// A spend of coins that are not the wallet's (a mint delivery, a seizure):
// recorded as pending under `owner_hex` - only this same transfer is ever sent
// again - then sent.
std::optional<std::vector<std::uint8_t>> submit_foreign_spend(
    Session& session, tier::client::Wallet& w, const tier::ledger::Transfer& t,
    const std::string& owner_hex, const std::vector<tier::crypto::Ed25519PublicKey>& recipients,
    const tier::crypto::Ed25519PublicKey& self, const std::string& retry_hint) {
  tier::cli::PendingSpend p;
  p.tx_hash = tier::client::to_hex(tier::ledger::transfer_hash(t));
  p.owner_id = owner_hex;
  p.transfer = tier::ledger::encode_transfer_submit(t);
  for (const auto& r : recipients) {
    p.recipients.push_back(hex(r));
  }
  p.ts = static_cast<std::int64_t>(std::time(nullptr));
  if (!w.store.reserve_spend(p, {})) {
    std::fputs("tier: cannot record the spend in the wallet\n", stderr);
    return std::nullopt;
  }
  return send_pending(session, w, p, self, retry_hint);
}

// Coins a committed mint or seizure created for people: kept with their
// keepers (the registry shows owners and amounts anyway), so `wallet receive`
// finds them, and noted in this wallet with their proof (a later seizure).
void keep_for_owners(Session& session, tier::client::Wallet& w,
                     const std::vector<tier::codec::Output>& outputs,
                     const std::vector<std::uint8_t>& parcel) {
  std::set<tier::crypto::Digest256> done;
  for (const auto& o : outputs) {
    if (o.owner.kind != tier::codec::kOwnerKindSingleKey || !done.insert(o.owner.id).second) {
      continue;
    }
    keep_payment(session, o.owner.id, w.owner_id, parcel);
    (void)tier::client::ingest_parcel_for(w, parcel, o.owner);
  }
}

// Deliver mint `nonce` of `asset` (recorded in the registry): send its
// transfer, hand the parcel to `to` (keys known for its recipients), keep it
// for the rest.
int deliver_mint(Session& session, tier::client::Wallet& w,
                 const tier::crypto::Ed25519PublicKey& self, const tier::codec::AssetId& asset,
                 std::uint64_t nonce, const std::vector<tier::crypto::Ed25519PublicKey>& to,
                 const std::string& retry_hint) {
  const auto rec = mint_record_of(&session, asset, nonce);
  if (!rec) {
    return 1;
  }
  const auto t = tier::client::mint_transfer(w.genesis, nonce, *rec);
  std::printf("delivering mint %llu of asset %s: %zu output(s)\n",
              static_cast<unsigned long long>(nonce), asset_text(asset).c_str(), rec->outputs.size());
  const auto parcel = submit_foreign_spend(session, w, t, w.owner_hex, to, self, retry_hint);
  if (!parcel) {
    std::fprintf(stderr, "  the mint stays recorded; deliver it later with\n"
                         "  tier wallet asset deliver <signer> %s %llu\n",
                 asset_text(asset).c_str(), static_cast<unsigned long long>(nonce));
    return 1;
  }
  keep_for_owners(session, w, rec->outputs, *parcel);
  return 0;
}

// Send registry request `request` (authorized op `op`) and wait until the
// asset moved past the op's nonce; then check it was this op that applied and
// finish it (a mint is delivered).
int send_op(Session& session, tier::client::Wallet& w, const tier::crypto::Ed25519PublicKey& self,
            const assets::OpView& op, const std::vector<std::uint8_t>& request,
            const std::vector<tier::crypto::Ed25519PublicKey>& mint_to,
            const std::string& retry_hint) {
  const auto r = session.submit_shard(tier::client::shard_submit_frame(request));
  if (!r || !r->ok) {
    std::fprintf(stderr, "tier: the registry request did not reach the committee: %s\n",
                 r ? std::string(r->detail.begin(), r->detail.end()).c_str()
                   : "tierd did not answer");
    return 1;
  }
  std::printf("sent to the registry; waiting for it to apply (up to %d s)\n",
              kRegistryWaitMs / 1000);
  std::optional<assets::Asset> after;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(kRegistryWaitMs);
  while (std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    after = asset_of(&session, op.asset_id, true);
    if (after && after->nonce > op.nonce) {
      break;
    }
    after.reset();
  }
  if (!after) {
    std::fputs("tier: the registry did not take the request (refused by its rules, or\n"
               "  not authorized; `tier wallet asset show` the asset)\n",
               stderr);
    return 1;
  }
  const std::vector<tier::client::KeyEntry> no_keys;
  bool took = false;
  switch (op.op) {
    case assets::kOpUpdateMeta:
      took = after->meta == op.meta;
      break;
    case assets::kOpMint: {
      const auto rec = mint_record_of(&session, op.asset_id, op.nonce, true);
      took = rec && same_outputs(rec->outputs, op.outputs);
      break;
    }
    case assets::kOpSetAuthority: {
      const auto& field = op.which == assets::kWhichMint     ? after->mint_authority
                          : op.which == assets::kWhichFreeze ? after->freeze_authority
                                                          : after->update_authority;
      took = field == op.next;
      break;
    }
    case assets::kOpFreeze:
    case assets::kOpThaw:
      took = frozen_in(&session, op.asset_id, op.owner) == (op.op == assets::kOpFreeze);
      break;
    default:
      took = after->paused == (op.op == assets::kOpPause);
      break;
  }
  if (!took) {
    std::fprintf(stderr, "tier: another op of asset %s came first; this one was not applied\n",
                 asset_text(op.asset_id).c_str());
    return 1;
  }
  switch (op.op) {
    case assets::kOpUpdateMeta:
      std::printf("asset %s: metadata updated\n", asset_text(op.asset_id).c_str());
      return 0;
    case assets::kOpMint: {
      std::uint64_t sum = 0;
      for (const auto& o : op.outputs) {
        sum += o.amount;
      }
      std::printf("asset %s: mint of %llu recorded (minted in all: %llu)\n", asset_text(op.asset_id).c_str(),
                  static_cast<unsigned long long>(sum),
                  static_cast<unsigned long long>(after->minted));
      return deliver_mint(session, w, self, op.asset_id, op.nonce, mint_to, retry_hint);
    }
    case assets::kOpSetAuthority:
      std::printf("asset %s: %s authority is now %s\n", asset_text(op.asset_id).c_str(), which_name(op.which),
                  authority_text(op.next, no_keys).c_str());
      return 0;
    case assets::kOpFreeze:
    case assets::kOpThaw:
      std::printf("asset %s: %s %s\n", asset_text(op.asset_id).c_str(), owner_text(op.owner, no_keys).c_str(),
                  op.op == assets::kOpFreeze ? "frozen" : "thawed");
      return 0;
    default:
      std::printf("asset %s: %s\n", asset_text(op.asset_id).c_str(), op.op == assets::kOpPause ? "paused" : "unpaused");
      return 0;
  }
}

// Send authorized seizure `t` of `asset`; its coins go to the transfer's one
// output (`to`: that owner's key, when known, gets the parcel).
int send_seizure(Session& session, tier::client::Wallet& w,
                 const tier::crypto::Ed25519PublicKey& self, const tier::codec::AssetId& asset,
                 const tier::ledger::Transfer& t,
                 const std::vector<tier::crypto::Ed25519PublicKey>& to,
                 const std::string& retry_hint) {
  const auto parcel = submit_foreign_spend(session, w, t, w.owner_hex, to, self, retry_hint);
  if (!parcel) {
    return 1;
  }
  keep_for_owners(session, w, t.body.outputs, *parcel);
  std::printf("asset %s: seized %llu from %zu coin(s)\n", asset_text(asset).c_str(),
              static_cast<unsigned long long>(t.body.outputs.front().amount),
              t.body.inputs.size());
  return 0;
}

// An asset / seize proposal reached the threshold: send it with the approvals.
int apply_asset_proposal(Acting& a, const ms::Proposal& p, const std::string& subject_hex) {
  const auto subject = digest_from_hex(subject_hex);
  if (!subject) {
    std::fputs("tier: bad proposal id\n", stderr);
    return 1;
  }
  const auto approvals = tier::client::approvals_of(a.wallet.genesis.committee.network_id, a.wallet.store, a.cfg, *subject);
  if (approvals.size() < a.cfg.signers.threshold) {
    std::printf("  %zu of %u approvals; the other signers approve with\n"
                "  tier wallet multisig approve <signer> %s %s\n",
                approvals.size(), static_cast<unsigned>(a.cfg.signers.threshold),
                display_name(a.ref).c_str(), subject_hex.substr(0, 8).c_str());
    return 0;
  }
  if (p.epoch != a.cfg.epoch) {
    std::fputs("tier: the signer set changed since this proposal; it is stale\n", stderr);
    return 1;
  }
  const assets::Authority self{assets::kAuthorityMultisig, a.ref.mda};
  assets::AuthProof proof;
  proof.epoch = a.cfg.epoch;
  proof.approvals = approvals;
  const std::string hint = "tier wallet retry " + a.signer;
  if (p.kind == ms::kKindSeize) {
    auto s = tier::client::decode_seize_payload(span_of(p.payload));
    if (!s) {
      std::fputs("tier: the seizure in this proposal does not decode\n", stderr);
      return 1;
    }
    tier::client::add_seize_auth(s->transfer, s->asset_id, self, proof);
    return send_seizure(*a.session, a.wallet, a.id.public_key(), s->asset_id, s->transfer, {},
                        hint);
  }
  const auto op = assets::decode_op_signed(span_of(p.payload));
  if (!op) {
    std::fputs("tier: the op in this proposal does not decode\n", stderr);
    return 1;
  }
  if (asset_proposal_stale(a.session.get(), p)) {
    std::fprintf(stderr, "tier: asset %s moved on since this proposal (another op came\n"
                         "  first); it is stale - propose it again\n",
                 asset_text(op->asset_id).c_str());
    return 1;
  }
  return send_op(*a.session, a.wallet, a.id.public_key(), *op,
                 assets::with_proof(p.payload, self, proof), {}, hint);
}

// Any proposal but a payout reached the threshold: apply it.
int apply_nonpay_proposal(Acting& a, const ms::Proposal& p, const std::string& subject_hex) {
  if (p.kind == ms::kKindAsset || p.kind == ms::kKindSeize) {
    return apply_asset_proposal(a, p, subject_hex);
  }
  return apply_config_proposal(a, p, subject_hex);
}

// Pay out (the rest of) an approved payout. The executor only.
int execute_payout(Acting& a, const std::string& subject_hex, bool keep) {
  const auto full = tier::client::load_proposal(a.wallet.genesis.committee.network_id, a.wallet.store, mda_hex(a), subject_hex, &a.cfg.signers.members);
  if (!full || !full->complete) {
    std::fputs("tier: this wallet does not hold all of the payout's payments yet "
               "(`sync`, or ask the proposer to send it again)\n",
               stderr);
    return 1;
  }
  const ms::Proposal& p = full->proposal;
  const std::vector<ms::Payment>& payments = full->payments;
  if (withdrawn(a.wallet.genesis.committee.network_id, a.wallet.store, p, subject_hex)) {
    std::fputs("tier: the proposal was withdrawn\n", stderr);
    return 1;
  }
  if (p.epoch != a.cfg.epoch) {
    std::fputs("tier: the signer set changed since this proposal; it is stale\n", stderr);
    return 1;
  }
  const auto subject_opt = digest_from_hex(subject_hex);
  if (!subject_opt) {
    std::fputs("tier: bad proposal id\n", stderr);
    return 1;
  }
  const tier::crypto::Digest256 subject = *subject_opt;
  const auto approvals = tier::client::approvals_of(a.wallet.genesis.committee.network_id, a.wallet.store, a.cfg, subject);
  if (approvals.size() < a.cfg.signers.threshold) {
    std::fprintf(stderr, "tier: %zu of %u approvals - not approved yet\n", approvals.size(),
                 static_cast<unsigned>(a.cfg.signers.threshold));
    return 1;
  }
  if (!a.cfg.executor || *a.cfg.executor != a.member) {
    std::fprintf(stderr,
                 "tier: '%s' is not the executor; `tier wallet multisig executor claim %s %s`\n",
                 a.signer.c_str(), a.signer.c_str(), display_name(a.ref).c_str());
    return 1;
  }
  const std::string owner = mda_hex(a);
  const std::string hint = "tier wallet multisig execute " + a.signer + " " +
                           display_name(a.ref) + " " + subject_hex.substr(0, 8);
  // The slot is taken once for good: when another payout (a cancel, or a
  // rival proposal) has its first part executed in it, this one can never be
  // paid - and sending its first part would only lock coins in vain.
  if (done_parts(a.wallet.store, owner, subject_hex).count(0) == 0) {
    if (const auto rival = slot_taken_by(a.wallet.genesis.committee.network_id, a.wallet.store, owner, p.slot, subject_hex)) {
      std::fprintf(stderr, "tier: slot %llu is taken by payout %s; this one can no longer be paid\n",
                   static_cast<unsigned long long>(p.slot), rival->substr(0, 8).c_str());
      return 1;
    }
  }
  // Unconfirmed spends of the multisig go again, each only as itself. One that
  // commits now is taken in by send_pending; if it was a payout's first part,
  // the other members (and a later executor) need its anchor.
  for (const auto& pend : a.wallet.store.pending_spends(owner)) {
    std::printf("sending unconfirmed spend %s again\n", pend.tx_hash.c_str());
    const auto parcel = send_pending(*a.session, a.wallet, pend, a.id.public_key(), hint);
    if (!parcel) {
      continue;
    }
    const auto commit = tier::client::decode_commit_any(
        tier::crypto::ByteSpan(parcel->data(), parcel->size()));
    if (commit && tier::client::ingest_multisig_commit(a.wallet, a.ref.mda, *parcel) ==
                      std::optional<std::uint32_t>(0)) {
      share(a, {tier::client::encode_bare_commit(commit->transfer.body, commit->cert)}, keep);
    }
  }
  const auto parts = ms::split_parts(tier::client::outputs_of(payments), p.part_size);
  const tier::ledger::Owner self{tier::codec::kOwnerKindModule, a.ref.mda};
  std::size_t paid = 0;
  for (std::uint32_t i = 0; i < parts.size(); ++i) {
    if (done_parts(a.wallet.store, owner, subject_hex).count(i) != 0) {
      continue;
    }
    std::vector<std::uint8_t> anchor_body;
    if (i > 0) {
      const auto anchors = a.wallet.store.ms_items(owner, "A", subject_hex);
      const auto anchor =
          anchors.empty() ? std::nullopt
                          : tier::client::decode_commit_any(tier::crypto::ByteSpan(
                                anchors.front().data.data(), anchors.front().data.size()));
      if (!anchor) {
        std::fputs("tier: the payout's first part is not known here (`sync`)\n", stderr);
        return 1;
      }
      anchor_body = tier::codec::encode_transfer_body(anchor->transfer.body);
    }
    std::string err;
    const auto spend = tier::client::plan_multisig_part(a.wallet, a.cfg, p, payments, i,
                                                        approvals, anchor_body, a.id, err);
    if (!spend) {
      std::fprintf(stderr, "tier: part %u: %s\n", i, err.c_str());
      return 1;
    }
    const tier::ledger::Transfer& transfer = spend->transfer;
    std::vector<tier::crypto::Ed25519PublicKey> payees;
    const std::size_t first = std::size_t{i} * p.part_size;
    for (std::size_t j = first; j < first + parts[i].size(); ++j) {
      const auto& h = payments[j].hint;
      if (h) {
        payees.push_back(*h);
      }
    }
    std::printf("part %u of %zu: %zu payment(s)\n", i + 1, parts.size(), parts[i].size());
    const auto parcel = submit_new_spend(*a.session, a.wallet, transfer, owner, payees,
                                         a.id.public_key(), hint);
    if (!parcel) {
      return 1;
    }
    (void)tier::client::ingest_parcel_for(a.wallet, *parcel, self);
    const auto commit = tier::client::decode_commit_any(
        tier::crypto::ByteSpan(parcel->data(), parcel->size()));
    if (commit) {
      tier::client::note_executed_part(a.wallet, a.ref.mda, commit->transfer.body, commit->cert);
      if (i == 0) {
        // The other members (and a later executor) need the anchor.
        share(a, {tier::client::encode_bare_commit(commit->transfer.body, commit->cert)}, keep);
      }
    }
    paid += parts[i].size();
  }
  std::printf("payout %s done (%zu payment(s) in this run)\n", subject_hex.substr(0, 8).c_str(),
              paid);
  return 0;
}

int cmd_multisig_create(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig create <signer> <label> --threshold <n> --member <x>... [--genesis]
  // wallet multisig create <label> --genesis --threshold <n> --member <x>...
  if (args.size() < 5) {
    return usage();
  }
  // The registering form names a signer (any identity: it only carries the
  // request) before the label; the offline genesis form does not.
  const bool genesis = args[4].rfind("--", 0) == 0;
  const std::size_t label_at = genesis ? 3 : 4;
  const std::string& label = args[label_at];
  if (!Keyring::valid_label(label)) {
    std::fputs("tier: multisig label must be 1-32 chars of a-z, 0-9, '_' or '-'\n", stderr);
    return 2;
  }
  std::vector<std::string> rest;
  const auto signers = parse_signer_set(ring, args, label_at + 1, rest);
  if (!signers) {
    return 2;
  }
  if (genesis != (rest.size() == 1 && rest[0] == "--genesis") ||
      (!genesis && !rest.empty())) {
    return usage();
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
  tier::crypto::Digest256 salt_d{};
  std::copy(salt.begin(), salt.end(), salt_d.begin());
  const auto mda = genesis ? tier::codec::compute_module_address(
                                 ms::kType, tier::crypto::ByteSpan(salt.data(), salt.size()))
                           : ms::address_of(salt_d, *signers);
  tier::cli::WalletMultisig inst;
  inst.label = label;
  inst.salt = tier::client::to_hex(salt);
  inst.threshold = signers->threshold;
  for (const auto& k : signers->members) {
    inst.members.push_back(hex(k));
  }
  inst.mda = tier::client::to_hex(mda);

  if (!genesis) {
    // Register it: anyone may; the address commits to the salt and the
    // initial signers.
    const std::string& via = args[3];
    const auto id = unlock(ring, via);
    if (!id) {
      return 1;
    }
    auto session = open_session(*id);
    if (!session) {
      return 1;
    }
    Session* const sp = &*session;
    const auto r = sp->submit_shard(
        tier::client::shard_submit_frame(ms::encode_register(salt_d, *signers)));
    if (!r || !r->ok) {
      std::fprintf(stderr, "tier: the registration did not reach the committee: %s\n",
                   r ? std::string(r->detail.begin(), r->detail.end()).c_str()
                     : "tierd did not answer");
      return 1;
    }
    bool live = false;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kRegistryWaitMs);
    while (!live && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
      const auto v = registry_lookup(sp, mda);
      live = v && *v;
    }
    if (!live) {
      std::fputs("tier: the multisig did not appear in the registry\n", stderr);
      return 1;
    }
  }
  if (!store->add_multisig(inst)) {
    std::fputs("tier: could not record the multisig\n", stderr);
    return 1;
  }
  std::printf("multisig '%s' %s\n", label.c_str(), genesis ? "defined" : "registered");
  std::printf("  address: %s\n", tier::client::module_address_of(mda).c_str());
  std::printf("  MDA (owner id): %s\n", inst.mda.c_str());
  std::printf("  threshold: %u of %zu\n", static_cast<unsigned>(signers->threshold),
              signers->members.size());
  if (genesis) {
    std::printf("\n  genesis modules[] entry:\n");
    std::printf("    { \"type\": %u, \"salt\": \"%s\", \"threshold\": %u,\n",
                static_cast<unsigned>(ms::kType), inst.salt.c_str(),
                static_cast<unsigned>(signers->threshold));
    std::printf("      \"members\": [");
    for (std::size_t i = 0; i < inst.members.size(); ++i) {
      std::printf("%s\"%s\"", i == 0 ? "" : ", ", inst.members[i].c_str());
    }
    std::printf("] }\n");
    std::printf("  a coin owned by it: { \"module\": <index>, \"asset\": \"%s\", \"amount\": <n> }\n",
                tier::core::asset_address_from_id(tier::codec::kTierAsset).c_str());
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
    std::printf("  %-20s %s\n", m.label.c_str(),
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
    std::fputs("tier: multisig label must be 1-32 chars of a-z, 0-9, '_' or '-'\n", stderr);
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
  const std::string mda_h = tier::client::to_hex(*mda);
  if (const auto m = store->multisig_by_mda(mda_h)) {
    std::printf("already tracked as '%s'\n", m->label.c_str());
    return 0;
  }
  tier::cli::WalletMultisig m;
  m.label = label;
  m.mda = mda_h;
  if (!store->add_multisig(m)) {
    std::fprintf(stderr, "tier: multisig '%s' already exists\n", label.c_str());
    return 2;
  }
  std::printf("tracking multisig '%s' %s\n", label.c_str(),
              tier::client::module_address_of(*mda).c_str());
  return 0;
}

void print_proposal_line(const tier::crypto::Digest256& network_id,
                         const tier::cli::WalletStore& store, const std::string& mda,
                         const tier::cli::MultisigItem& it, const ms::ConfigView* cfg) {
  const auto full = tier::client::load_proposal(network_id, store, mda, it.subject,
                                                cfg != nullptr ? &cfg->signers.members : nullptr);
  if (!full) {
    return;
  }
  const ms::Proposal& p = full->proposal;
  std::set<std::uint16_t> yes_by;
  std::set<std::uint16_t> no_by;
  for (const auto& v : store.ms_items("", "V", it.subject)) {
    const auto vote = ms::decode_vote(v.data);
    if (vote && (cfg == nullptr || ms::vote_valid(network_id, *vote, cfg->signers))) {
      (vote->approve ? yes_by : no_by).insert(vote->member);
    }
  }
  const std::size_t yes = yes_by.size();
  const std::size_t no = no_by.size();
  std::printf("  %s  %-8s", it.subject.substr(0, 8).c_str(), kind_name(p.kind));
  if (p.kind == ms::kKindPay) {
    std::map<tier::codec::AssetId, std::uint64_t> total;
    for (const auto& x : full->payments) {
      total[x.output.asset_id] += x.output.amount;
    }
    std::printf(" %u payment(s)", p.payments);
    for (const auto& [asset, sum] : total) {
      std::printf(" %llu(asset %s)", static_cast<unsigned long long>(sum), asset_text(asset).c_str());
    }
    if (!full->complete) {
      std::printf(" [payments missing]");
    }
    const auto done = done_parts(store, mda, it.subject).size();
    if (done > 0) {
      std::printf(" paid %zu/%u parts", done, p.parts);
    }
  } else if (p.kind == ms::kKindRotate) {
    std::printf(" -> %u of %zu", static_cast<unsigned>(p.next.threshold), p.next.members.size());
  } else if (p.kind == ms::kKindAssign) {
    std::printf(" -> %s", p.executor ? std::to_string(*p.executor).c_str() : "nobody");
  } else {
    std::printf(" %s", describe_asset_proposal(p, {}).c_str());
  }
  std::printf("  yes %zu no %zu", yes, no);
  if (cfg != nullptr) {
    std::printf(" of %u", static_cast<unsigned>(cfg->signers.threshold));
    if (p.epoch != cfg->epoch) {
      std::printf(" [stale]");
    }
  }
  if (withdrawn(network_id, store, p, it.subject)) {
    std::printf(" [withdrawn]");
  }
  if (!p.memo.empty()) {
    std::printf("  \"%s\"", tier::core::printable(p.memo).c_str());
  }
  std::printf("\n");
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
  const auto cfg = registry_config(nullptr, ref);
  if (!cfg) {
    return 1;
  }
  const auto keys = ring.list();
  std::printf("multisig %s\n  address: %s\n  epoch: %llu\n", display_name(ref).c_str(),
              tier::client::module_address_of(ref.mda).c_str(),
              static_cast<unsigned long long>(cfg->epoch));
  std::printf("  signers: ");
  print_signers(cfg->signers, keys, "");
  std::printf("  executor: %s\n",
              cfg->executor ? ("[" + std::to_string(*cfg->executor) + "] " +
                               who(keys, cfg->signers.members[*cfg->executor]))
                                  .c_str()
                            : "none (a signer runs `executor claim`)");
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  const std::string mda = tier::client::to_hex(ref.mda);
  std::vector<tier::cli::MultisigItem> items;
  for (auto& it : store->ms_items(mda, "P")) {
    if (std::none_of(items.begin(), items.end(),
                     [&](const tier::cli::MultisigItem& x) { return x.subject == it.subject; })) {
      items.push_back(std::move(it));
    }
  }
  std::printf("  proposals known here: %zu\n", items.size());
  if (items.empty()) {
    return 0;
  }
  const auto net = genesis_network_id();
  if (!net) {
    return 1;
  }
  const tier::crypto::Digest256 network_id = *net;
  for (const auto& it : items) {
    print_proposal_line(network_id, *store, mda, it, &*cfg);
  }
  return 0;
}

int cmd_multisig_proposal(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig proposal <multisig> <id>
  if (args.size() != 5) {
    return usage();
  }
  const auto ref_opt = resolve_multisig(args[3]);
  if (!ref_opt) {
    return 1;
  }
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  const std::string mda = tier::client::to_hex(ref_opt->mda);
  const auto subject = find_proposal(*store, mda, args[4]);
  if (!subject) {
    return 1;
  }
  const auto cfg = registry_config(nullptr, *ref_opt);
  const auto net = genesis_network_id();
  if (!net) {
    return 1;
  }
  const auto full = tier::client::load_proposal(*net, *store, mda, *subject,
                                                cfg ? &cfg->signers.members : nullptr);
  if (!full) {
    return 1;
  }
  const auto keys = ring.list();
  const ms::Proposal& p = full->proposal;
  std::printf("proposal %s (%s) of %s\n  by %s, epoch %llu\n", subject->c_str(),
              kind_name(p.kind), display_name(*ref_opt).c_str(), who(keys, p.creator).c_str(),
              static_cast<unsigned long long>(p.epoch));
  if (!p.memo.empty()) {
    std::printf("  memo: %s\n", tier::core::printable(p.memo).c_str());
  }
  if (p.kind == ms::kKindPay) {
    std::printf("  %u payment(s) in %u part(s), slot %llu%s\n", p.payments, p.parts,
                static_cast<unsigned long long>(p.slot),
                full->complete ? "" : " - payments not all here yet");
    for (const auto& x : full->payments) {
      std::printf("    %llu (asset %s) to %s\n", static_cast<unsigned long long>(x.output.amount),
                  asset_text(x.output.asset_id).c_str(), payee_of(x, keys).c_str());
    }
  } else if (p.kind == ms::kKindRotate) {
    std::printf("  new signers: ");
    print_signers(p.next, keys, "  ");
  } else if (p.kind == ms::kKindAssign) {
    std::printf("  executor: %s\n", p.executor ? std::to_string(*p.executor).c_str() : "none");
  } else {
    std::printf("  %s\n", describe_asset_proposal(p, keys).c_str());
  }
  for (const auto& v : store->ms_items("", "V", *subject)) {
    const auto vote = ms::decode_vote(v.data);
    if (!vote) {
      continue;
    }
    const bool ok = cfg && ms::vote_valid(*net, *vote, cfg->signers);
    std::printf("  %s by signer %u%s\n", vote->approve ? "approve" : "reject",
                static_cast<unsigned>(vote->member), ok ? "" : " (not valid now)");
  }
  return 0;
}

int cmd_multisig_sync(const Keyring& ring, const std::vector<std::string>& args) {
  // wallet multisig sync|balance <signer> <multisig>
  if (args.size() != 5) {
    return usage();
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref);
  if (!a || !sync_multisig(*a)) {
    return 1;
  }
  if (args[2] == "balance") {
    std::map<tier::codec::AssetId, std::uint64_t> by_asset;
    std::uint64_t held = 0;
    for (const auto& c : a->wallet.store.coins()) {
      if (c.owner_id != mda_hex(*a)) {
        continue;
      }
      if (c.status == 0) {
        by_asset[c.asset_id] += c.amount;
      } else if (c.status == 1) {
        held += c.amount;
      }
    }
    if (by_asset.empty()) {
      std::printf("no spendable coins\n");
    }
    for (const auto& [asset, total] : by_asset) {
      std::printf("asset %s: %llu\n", asset_text(asset).c_str(), static_cast<unsigned long long>(total));
    }
    if (held > 0) {
      std::printf("in unconfirmed spends: %llu\n", static_cast<unsigned long long>(held));
    }
  }
  return 0;
}

std::optional<std::string> flag_value(std::vector<std::string>& rest, const std::string& flag) {
  for (std::size_t i = 0; i + 1 < rest.size(); ++i) {
    if (rest[i] == flag) {
      std::string v = rest[i + 1];
      rest.erase(rest.begin() + static_cast<std::ptrdiff_t>(i),
                 rest.begin() + static_cast<std::ptrdiff_t>(i) + 2);
      return v;
    }
  }
  return std::nullopt;
}

bool take_flag(std::vector<std::string>& rest, const std::string& flag) {
  const auto it = std::find(rest.begin(), rest.end(), flag);
  if (it == rest.end()) {
    return false;
  }
  rest.erase(it);
  return true;
}

int cmd_multisig_export(const std::vector<std::string>& args) {
  // wallet multisig export <multisig> <id> --out <file>
  // wallet multisig export <multisig> --coins --out <file>
  std::vector<std::string> rest(args.begin() + 3, args.end());
  const auto out_path = flag_value(rest, "--out");
  const bool coins = take_flag(rest, "--coins");
  if (!out_path || rest.empty() || rest.size() != (coins ? 1U : 2U)) {
    return usage();
  }
  const auto ref = resolve_multisig(rest[0]);
  if (!ref) {
    return 1;
  }
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  const std::string mda = tier::client::to_hex(ref->mda);
  std::vector<std::vector<std::uint8_t>> parcels;
  if (coins) {
    parcels = tier::client::export_coins(*store, mda);
    if (parcels.empty()) {
      std::fprintf(stderr,
                   "tier: this wallet holds no spendable coins of %s (`sync` fetches them); "
                   "nothing written\n",
                   display_name(*ref).c_str());
      return 1;
    }
  } else {
    const auto subject = find_proposal(*store, mda, rest[1]);
    if (!subject) {
      return 1;
    }
    parcels = tier::client::export_proposal(*store, mda, *subject);
  }
  std::ofstream f(*out_path, std::ios::binary | std::ios::trunc);
  f << tier::client::encode_exchange(tier::client::network_name(), parcels);
  f.close();
  if (!f) {
    std::fprintf(stderr, "tier: cannot write %s\n", out_path->c_str());
    return 1;
  }
  std::printf("wrote %zu parcel(s) to %s\n", parcels.size(), out_path->c_str());
  return 0;
}

int cmd_multisig_import(const std::vector<std::string>& args) {
  // wallet multisig import <file>
  if (args.size() != 4) {
    return usage();
  }
  std::ifstream f(args[3], std::ios::binary);
  if (!f) {
    std::fprintf(stderr, "tier: cannot read %s\n", args[3].c_str());
    return 1;
  }
  const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  const std::string network = tier::client::network_name();
  std::string err;
  const auto parcels = tier::client::decode_exchange(network, text, err);
  if (!parcels) {
    std::fprintf(stderr, "tier: %s: %s\n", args[3].c_str(), err.c_str());
    return 1;
  }
  auto genesis = tier::client::load_genesis(network, err);
  if (!genesis) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  auto store = unbound_wallet_store();
  if (!store) {
    return 1;
  }
  track_genesis_multisig(*store);
  tier::client::Wallet w{std::move(*genesis), std::move(*store), {}, {}};
  const std::size_t total = parcels->size();
  std::size_t stored = 0;
  for (std::size_t i = 0; i < total; ++i) {
    const auto r = tier::client::import_parcel(w, (*parcels)[i]);
    if (r.stored) {
      ++stored;
    }
    std::printf("[%zu/%zu] %s\n", i + 1, total, r.what.c_str());
  }
  std::printf("stored %zu of %zu\n", stored, total);
  return 0;
}

// Sign `p` as its creator and share it with our own approval (and its chunks).
int put_proposal(Acting& a, ms::Proposal p, const std::vector<ms::Payment>& payments, bool keep) {
  p.mda = a.ref.mda;
  p.epoch = a.cfg.epoch;
  p.creator = a.id.public_key();
  p.created = static_cast<std::uint64_t>(std::time(nullptr));
  if (p.memo.size() > ms::kMaxMemo) {
    std::fputs("tier: memo too long\n", stderr);
    return 2;
  }
  p.sig = sign_with(a.id, a.wallet.genesis.committee.network_id, ms::proposal_digest(p));
  const auto subject = ms::proposal_subject(p);
  std::vector<std::vector<std::uint8_t>> parcels;
  parcels.push_back(ms::encode_proposal(p));
  for (std::size_t at = 0, i = 0; at < payments.size(); at += ms::kChunkPayments, ++i) {
    ms::Chunk c;
    c.subject = subject;
    c.index = static_cast<std::uint32_t>(i);
    c.payments.assign(payments.begin() + static_cast<std::ptrdiff_t>(at),
                      payments.begin() + static_cast<std::ptrdiff_t>(
                                             std::min(payments.size(), at + ms::kChunkPayments)));
    c.creator = p.creator;
    c.sig = sign_with(a.id, a.wallet.genesis.committee.network_id, ms::chunk_digest(c));
    parcels.push_back(ms::encode_chunk(c));
  }
  ms::Vote v;
  v.subject = subject;
  v.member = a.member;
  v.approve = true;
  v.sig = sign_with(a.id, a.wallet.genesis.committee.network_id, subject);
  parcels.push_back(ms::encode_vote(v));
  const std::string id = tier::client::to_hex(subject);
  std::printf("proposal %s (%s), with your approval\n", id.substr(0, 8).c_str(),
              kind_name(p.kind));
  share(a, parcels, keep);
  if (a.offline) {
    std::printf("  other signers: tier wallet multisig approve <signer> %s %s [--offline]\n",
                display_name(a.ref).c_str(), id.substr(0, 8).c_str());
    return 0;
  }
  if (p.kind != ms::kKindPay) {
    return apply_nonpay_proposal(a, p, id);
  }
  if (a.cfg.signers.threshold <= 1 && a.cfg.executor == a.member) {
    (void)sync_multisig(a, true);
    return execute_payout(a, id, keep);
  }
  std::printf("  other signers: tier wallet multisig approve <signer> %s %s\n",
              display_name(a.ref).c_str(), id.substr(0, 8).c_str());
  return 0;
}

int cmd_multisig_propose(const Keyring& ring, const std::vector<std::string>& args) {
  // propose <signer> <multisig> <address> <amount> [--asset <asset>] | --csv <file>
  //   [--memo <text>] [--keep]
  if (args.size() < 6) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 5, args.end());
  const bool keep = take_flag(rest, "--keep");
  const bool offline = take_flag(rest, "--offline");
  if (keep && offline) {
    std::fputs("tier: --keep needs the network; drop it with --offline\n", stderr);
    return 2;
  }
  const auto memo = flag_value(rest, "--memo");
  const auto csv = flag_value(rest, "--csv");
  const auto asset = flag_value(rest, "--asset");
  std::vector<ms::Payment> payments;
  if (csv) {
    if (!rest.empty() || asset) {
      return usage();
    }
    std::ifstream in(*csv);
    if (!in) {
      std::fprintf(stderr, "tier: cannot read %s\n", csv->c_str());
      return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string err;
    auto list = tier::client::parse_payments(text, err);
    if (!list) {
      std::fprintf(stderr, "tier: %s: %s\n", csv->c_str(), err.c_str());
      return 2;
    }
    payments = std::move(*list);
  } else {
    if (rest.size() != 2) {
      return usage();
    }
    const auto amount = parse_u64(rest[1]);
    const auto asset_id =
        asset ? parse_asset(*asset) : std::optional<tier::codec::AssetId>(tier::codec::kTierAsset);
    if (!asset_id) {
      return 2;
    }
    const auto pay = amount ? tier::client::payment_to(rest[0], *amount, *asset_id) : std::nullopt;
    if (!pay) {
      std::fputs("tier: need a tier (person or multisig) address and a positive amount\n",
                 stderr);
      return 2;
    }
    payments.push_back(*pay);
  }
  static_assert(ms::kMaxPayments == 451200, "the propose help names kMaxPayments");
  if (payments.size() > ms::kMaxPayments) {
    std::fprintf(stderr, "tier: %zu payments; one proposal takes at most %llu\n",
                 payments.size(), static_cast<unsigned long long>(ms::kMaxPayments));
    return 2;
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref, offline);
  if (!a) {
    return 1;
  }
  ms::Proposal p;
  p.kind = ms::kKindPay;
  p.memo = memo.value_or("");
  std::array<std::uint8_t, 8> slot{};
  tier::crypto::random_bytes(slot);
  for (const auto b : slot) {
    p.slot = (p.slot << 8) | b;
  }
  p.part_size = tier::client::part_size_for(payments);
  p.payments = static_cast<std::uint32_t>(payments.size());
  const auto intent =
      ms::make_intent(a->ref.mda, p.slot,
                      ms::split_parts(tier::client::outputs_of(payments), p.part_size));
  p.root = intent.root;
  p.parts = intent.parts;
  return put_proposal(*a, std::move(p), payments, keep);
}

int cmd_multisig_cancel(const Keyring& ring, const std::vector<std::string>& args) {
  // cancel <signer> <multisig> <id> [--keep]: an empty payout in the same slot
  if (args.size() < 6) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 6, args.end());
  const bool keep = take_flag(rest, "--keep");
  if (!rest.empty()) {
    return usage();
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref);
  if (!a) {
    return 1;
  }
  const auto subject = find_proposal(a->wallet.store, mda_hex(*a), args[5]);
  const auto full = subject ? tier::client::load_proposal(a->wallet.genesis.committee.network_id, a->wallet.store, mda_hex(*a), *subject, &a->cfg.signers.members)
                            : std::nullopt;
  if (!subject || !full || full->proposal.kind != ms::kKindPay) {
    std::fputs("tier: only a payout can be cancelled\n", stderr);
    return 1;
  }
  ms::Proposal p;
  p.kind = ms::kKindPay;
  p.memo = "cancel " + subject->substr(0, 8);
  p.slot = full->proposal.slot;
  p.part_size = static_cast<std::uint32_t>(ms::kMaxPartOutputs);
  p.payments = 0;
  const auto intent = ms::make_intent(a->ref.mda, p.slot, ms::split_parts({}, p.part_size));
  p.root = intent.root;
  p.parts = intent.parts;
  std::printf("cancelling %s: an empty payout in its slot - once approved and executed, it\n"
              "can never be paid\n",
              subject->substr(0, 8).c_str());
  return put_proposal(*a, std::move(p), {}, keep);
}

int cmd_multisig_set_config(const Keyring& ring, const std::vector<std::string>& args) {
  // set-config <signer> <multisig> --threshold <n> --member <x>... [--keep]
  if (args.size() < 7) {
    return usage();
  }
  std::vector<std::string> rest;
  const auto next = parse_signer_set(ring, args, 5, rest);
  if (!next) {
    return 2;
  }
  const bool keep = take_flag(rest, "--keep");
  if (!rest.empty()) {
    return usage();
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref);
  if (!a) {
    return 1;
  }
  ms::Proposal p;
  p.kind = ms::kKindRotate;
  p.next = *next;
  return put_proposal(*a, std::move(p), {}, keep);
}

int cmd_multisig_vote(const Keyring& ring, const std::vector<std::string>& args, bool approve) {
  // approve|reject <signer> <multisig> <id> [--keep | --offline]
  if (args.size() < 6) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 6, args.end());
  const bool keep = take_flag(rest, "--keep");
  const bool offline = take_flag(rest, "--offline");
  if (!rest.empty()) {
    return usage();
  }
  if (keep && offline) {
    std::fputs("tier: --keep needs the network; drop it with --offline\n", stderr);
    return 2;
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref, offline);
  if (!a) {
    return 1;
  }
  auto subject = find_proposal(a->wallet.store, mda_hex(*a), args[5], true);
  if (!subject) {
    if (!offline) {
      (void)sync_multisig(*a, true);
    }
    subject = find_proposal(a->wallet.store, mda_hex(*a), args[5]);
    if (!subject) {
      return 1;
    }
  }
  const auto loaded = tier::client::load_proposal(a->wallet.genesis.committee.network_id, a->wallet.store, mda_hex(*a), *subject, &a->cfg.signers.members);
  const auto subj_opt = digest_from_hex(*subject);
  if (!loaded || !subj_opt) {
    return 1;
  }
  const tier::client::FullProposal& fp = *loaded;
  const std::string subject_hex = *subject;
  if (fp.proposal.epoch != a->cfg.epoch) {
    std::fputs("tier: the signer set changed since this proposal; it is stale\n", stderr);
    return 1;
  }
  if (approve && !fp.complete) {
    std::fputs("tier: not all of the payout's payments are here - not approving what you\n"
               "cannot see (`sync`, or ask the proposer to send it again)\n",
               stderr);
    return 1;
  }
  const tier::crypto::Digest256 subj = *subj_opt;
  ms::Vote v;
  v.subject = subj;
  v.member = a->member;
  v.approve = approve;
  v.sig = sign_with(a->id, a->wallet.genesis.committee.network_id, approve ? subj : ms::reject_digest(subj));
  std::printf("%s %s\n", approve ? "approved" : "rejected", subject_hex.substr(0, 8).c_str());
  share(*a, {ms::encode_vote(v)}, keep);
  if (!approve) {
    return 0;
  }
  const auto approvals = tier::client::approvals_of(a->wallet.genesis.committee.network_id, a->wallet.store, a->cfg, subj);
  if (offline) {
    // Nothing reaches the network offline: a signer set / executor change is
    // applied, and a payout executed, by a command run online.
    std::printf("  %zu of %u approvals here; online, %s\n", approvals.size(),
                static_cast<unsigned>(a->cfg.signers.threshold),
                fp.proposal.kind == ms::kKindPay ? "the executor runs `execute`"
                                                 : "an `approve` applies it at the threshold");
    return 0;
  }
  if (fp.proposal.kind != ms::kKindPay) {
    return apply_nonpay_proposal(*a, fp.proposal, subject_hex);
  }
  if (approvals.size() < a->cfg.signers.threshold) {
    std::printf("  %zu of %u approvals\n", approvals.size(),
                static_cast<unsigned>(a->cfg.signers.threshold));
    return 0;
  }
  if (a->cfg.executor == a->member) {
    (void)sync_multisig(*a, true);  // the multisig's coins as keepers hold them now
    return execute_payout(*a, subject_hex, keep);
  }
  std::printf("  approved by the threshold; the executor pays it out with\n"
              "  tier wallet multisig execute <signer> %s %s\n",
              display_name(a->ref).c_str(), subject_hex.substr(0, 8).c_str());
  return 0;
}

int cmd_multisig_withdraw(const Keyring& ring, const std::vector<std::string>& args) {
  // withdraw <signer> <multisig> <id> [--keep | --offline]
  if (args.size() < 6) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 6, args.end());
  const bool keep = take_flag(rest, "--keep");
  const bool offline = take_flag(rest, "--offline");
  if (!rest.empty()) {
    return usage();
  }
  if (keep && offline) {
    std::fputs("tier: --keep needs the network; drop it with --offline\n", stderr);
    return 2;
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref, offline);
  if (!a) {
    return 1;
  }
  const auto subject = find_proposal(a->wallet.store, mda_hex(*a), args[5]);
  const auto full = subject ? tier::client::load_proposal(a->wallet.genesis.committee.network_id, a->wallet.store, mda_hex(*a), *subject, &a->cfg.signers.members)
                            : std::nullopt;
  const auto subject_d = subject ? digest_from_hex(*subject) : std::nullopt;
  if (!full || !subject || !subject_d) {
    return 1;
  }
  if (full->proposal.creator != a->id.public_key()) {
    std::fputs("tier: only the proposer withdraws a proposal (others reject it)\n", stderr);
    return 1;
  }
  ms::Withdraw x;
  x.subject = *subject_d;
  x.creator = a->id.public_key();
  x.sig = sign_with(a->id, a->wallet.genesis.committee.network_id, ms::withdraw_digest(x.subject));
  std::printf("withdrawn %s (a payout the executor has started can only be cancelled)\n",
              subject->substr(0, 8).c_str());
  share(*a, {ms::encode_withdraw(x)}, keep);
  return 0;
}

int cmd_multisig_execute(const Keyring& ring, const std::vector<std::string>& args) {
  // execute <signer> <multisig> <id> [--keep]
  if (args.size() < 6) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 6, args.end());
  const bool keep = take_flag(rest, "--keep");
  if (!rest.empty()) {
    return usage();
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref);
  if (!a || !sync_multisig(*a)) {
    return 1;
  }
  const auto subject = find_proposal(a->wallet.store, mda_hex(*a), args[5]);
  const auto full = subject ? tier::client::load_proposal(a->wallet.genesis.committee.network_id, a->wallet.store, mda_hex(*a), *subject, &a->cfg.signers.members)
                            : std::nullopt;
  if (!full || !subject) {
    return 1;
  }
  if (full->proposal.kind != ms::kKindPay) {
    return apply_nonpay_proposal(*a, full->proposal, *subject);
  }
  return execute_payout(*a, *subject, keep);
}

int cmd_multisig_consolidate(const Keyring& ring, const std::vector<std::string>& args) {
  // consolidate <signer> <multisig> [--asset <asset>]
  if (args.size() < 5) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 5, args.end());
  const auto asset = flag_value(rest, "--asset");
  if (!rest.empty()) {
    return usage();
  }
  const auto asset_id =
      asset ? parse_asset(*asset) : std::optional<tier::codec::AssetId>(tier::codec::kTierAsset);
  if (!asset_id) {
    return 2;
  }
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref);
  if (!a || !sync_multisig(*a)) {
    return 1;
  }
  const std::string owner = mda_hex(*a);
  const std::string hint = "tier wallet multisig consolidate " + a->signer + " " +
                           display_name(a->ref);
  resend_pending_spends(*a->session, a->wallet, owner, a->id.public_key(), hint);
  std::string err;
  const auto spend = tier::client::plan_multisig_consolidation(
      a->wallet, a->cfg, *asset_id, a->id, err);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  std::printf("merging %zu coins of %s into one\n", spend->coins.size(),
              display_name(a->ref).c_str());
  const auto parcel =
      submit_new_spend(*a->session, a->wallet, spend->transfer, owner, {}, a->id.public_key(), hint);
  if (!parcel) {
    return 1;
  }
  (void)tier::client::ingest_parcel_for(a->wallet, *parcel,
                                        tier::ledger::Owner{tier::codec::kOwnerKindModule, a->ref.mda});
  return 0;
}

int cmd_multisig_executor(const Keyring& ring, const std::vector<std::string>& args) {
  // executor claim|release <signer> <multisig>
  // executor assign <signer> <multisig> <member|none> [--keep]
  if (args.size() < 6) {
    return usage();
  }
  const std::string& op = args[3];
  const auto ref = resolve_multisig(args[5]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[4], *ref);
  if (!a) {
    return 1;
  }
  const auto mda = a->ref.mda;
  const std::uint64_t epoch = a->cfg.epoch;
  const std::uint64_t lease = a->cfg.lease;
  if (op == "claim" && args.size() == 6) {
    if (a->cfg.executor) {
      std::fprintf(stderr,
                   "tier: signer %u is the executor; it releases, or the signers assign "
                   "another (`executor assign`)\n",
                   static_cast<unsigned>(a->cfg.executor.value_or(0)));
      return 1;
    }
    const auto sig = sign_with(a->id, a->wallet.genesis.committee.network_id, ms::claim_digest(mda, epoch, lease, a->member));
    const std::uint16_t me = a->member;
    if (!submit_registry(*a, ms::encode_claim(mda, epoch, lease, me, sig),
                         [me](const ms::ConfigView& c) { return c.executor == me; })) {
      return 1;
    }
    std::printf("'%s' is the executor of %s\n", a->signer.c_str(), display_name(a->ref).c_str());
    return 0;
  }
  if (op == "release" && args.size() == 6) {
    if (a->cfg.executor != a->member) {
      std::fputs("tier: not the executor\n", stderr);
      return 1;
    }
    const auto sig = sign_with(a->id, a->wallet.genesis.committee.network_id, ms::release_digest(mda, epoch, lease));
    if (!submit_registry(*a, ms::encode_release(mda, epoch, lease, sig),
                         [](const ms::ConfigView& c) { return !c.executor.has_value(); })) {
      return 1;
    }
    std::printf("released; %s has no executor now\n", display_name(a->ref).c_str());
    return 0;
  }
  if (op == "assign" && args.size() >= 7) {
    std::vector<std::string> rest(args.begin() + 7, args.end());
    const bool keep = take_flag(rest, "--keep");
    if (!rest.empty()) {
      return usage();
    }
    ms::Proposal p;
    p.kind = ms::kKindAssign;
    p.lease = lease;
    if (args[6] != "none") {
      const auto key = member_key(ring, args[6]);
      const auto idx = key ? tier::client::member_index(a->cfg.signers.members, *key)
                           : std::nullopt;
      if (!idx) {
        std::fputs("tier: the executor must be a signer\n", stderr);
        return 2;
      }
      p.executor = idx;
    }
    std::puts("note: assigning while the current executor is still paying out may leave a\n"
              "payout half done; the new executor finishes it (`execute`)");
    return put_proposal(*a, std::move(p), {}, keep);
  }
  return usage();
}

// Take in what the signers sent us: parcels delivered now and ones kept for
// us with keepers while we were offline. Returns how many were new.
std::size_t take_parcels(Acting& a) {
  std::size_t n = 0;
  std::set<std::string> refreshed;
  // true: taken (or not for us), so let it go; false: held back or not a
  // parcel, left where it is (it comes again once its proposal is in).
  const auto take = [&](const Session::Incoming& in) {
    if (in.frame.type != tier::app::AppType::payment) {
      return false;
    }
    std::string what;
    const Took took = take_coordination(a.session.get(), a.wallet, in.frame.payload, what,
                                        refreshed);
    const bool coins = !tier::client::ingest_parcel(a.wallet, in.frame.payload).empty();
    if (took == Took::kept) {
      std::printf("multisig: %s from %s\n", what.c_str(), addr(in.sender).c_str());
    }
    if (took == Took::kept || coins) {
      ++n;
      (void)a.session->send_receipt(in);
    }
    return took != Took::held || coins;
  };
  std::string err;
  std::vector<tier::crypto::Digest256> done;
  if (const auto kept = a.session->fetch_kept(err, &done)) {
    for (const auto& in : *kept) {
      if (take(in) && in.kept_id) {
        done.push_back(*in.kept_id);
      }
    }
  }
  (void)a.session->ack_kept(done);
  while (auto next = a.session->next(200)) {
    const Session::Incoming* const in = &*next;
    if (take(*in)) {
      (void)a.session->ack(in->mail_id);
    }
  }
  return n;
}

int cmd_multisig_run(const Keyring& ring, const std::vector<std::string>& args) {
  // run <signer> <multisig> [--every <seconds>] [--once] [--keep]
  if (args.size() < 5) {
    return usage();
  }
  std::vector<std::string> rest(args.begin() + 5, args.end());
  const bool keep = take_flag(rest, "--keep");
  const bool once = take_flag(rest, "--once");
  const auto every_s = flag_value(rest, "--every");
  const auto every = every_s ? parse_u64(*every_s) : std::optional<std::uint64_t>(10);
  if (!rest.empty() || !every || *every == 0 || *every > 86400) {
    return usage();
  }
  const std::uint64_t period = *every;
  const auto ref = resolve_multisig(args[4]);
  if (!ref) {
    return 1;
  }
  auto a = act_as(ring, args[3], *ref);
  if (!a || !a->session->subscribe()) {
    return 1;
  }
  Acting& act = *a;
  const std::string owner = mda_hex(act);
  // Proposals that failed: retried after a growing pause, not every round.
  struct Retry {
    std::chrono::steady_clock::time_point at;
    std::chrono::seconds wait{0};
  };
  std::map<std::string, Retry> retry;
  std::set<std::string> finished;  // paid out, applied, stale or slot taken
  std::printf("running for %s as '%s' (every %llus)\n", display_name(act.ref).c_str(),
              act.signer.c_str(), static_cast<unsigned long long>(period));
  std::fflush(stdout);
  for (;;) {
    (void)take_parcels(act);
    if (const auto cfg = registry_config(act.session.get(), act.ref)) {
      act.cfg = *cfg;
      const auto me = tier::client::member_index(act.cfg.signers.members, act.id.public_key());
      if (!me) {
        std::fprintf(stderr, "tier: '%s' is no longer a signer of %s\n", act.signer.c_str(),
                     display_name(act.ref).c_str());
        return 1;
      }
      act.member = *me;
    }
    (void)sync_multisig(act, true);
    std::set<std::string> subjects;
    for (const auto& it : act.wallet.store.ms_items(owner, "P")) {
      subjects.insert(it.subject);
    }
    const auto now = std::chrono::steady_clock::now();
    for (const auto& subject : subjects) {
      if (finished.count(subject) != 0) {
        continue;
      }
      if (const auto r = retry.find(subject); r != retry.end() && now < r->second.at) {
        continue;
      }
      const auto full = tier::client::load_proposal(act.wallet.genesis.committee.network_id, act.wallet.store, owner, subject, &act.cfg.signers.members);
      if (!full || !full->complete) {
        continue;
      }
      const ms::Proposal& p = full->proposal;
      if (p.epoch != act.cfg.epoch || withdrawn(act.wallet.genesis.committee.network_id, act.wallet.store, p, subject) ||
          (p.kind == ms::kKindAssign && p.lease != act.cfg.lease) ||
          asset_proposal_stale(act.session.get(), p)) {
        finished.insert(subject);
        continue;
      }
      const auto subject_d = digest_from_hex(subject);
      if (!subject_d ||
          tier::client::approvals_of(act.wallet.genesis.committee.network_id, act.wallet.store, act.cfg, *subject_d).size() <
              act.cfg.signers.threshold) {
        continue;
      }
      int rc = 0;
      if (p.kind != ms::kKindPay) {
        std::printf("applying %s %s\n", kind_name(p.kind), subject.substr(0, 8).c_str());
        rc = apply_nonpay_proposal(act, p, subject);
        if (rc == 0) {
          finished.insert(subject);
        }
      } else {
        if (act.cfg.executor != act.member) {
          continue;  // the executor pays; we only take part in the votes
        }
        if (done_parts(act.wallet.store, owner, subject).size() >= p.parts) {
          finished.insert(subject);
          continue;
        }
        if (done_parts(act.wallet.store, owner, subject).count(0) == 0 &&
            slot_taken_by(act.wallet.genesis.committee.network_id, act.wallet.store, owner, p.slot, subject)) {
          std::printf("payout %s: its slot is taken; it can no longer be paid\n",
                      subject.substr(0, 8).c_str());
          finished.insert(subject);
          continue;
        }
        std::printf("paying out %s\n", subject.substr(0, 8).c_str());
        rc = execute_payout(act, subject, keep);
        if (rc == 0) {
          finished.insert(subject);
        }
      }
      if (rc != 0) {
        auto& r = retry[subject];
        r.wait = std::min(std::chrono::seconds(3600),
                          r.wait.count() == 0 ? std::chrono::seconds(30) : r.wait * 2);
        r.at = std::chrono::steady_clock::now() + r.wait;
        std::printf("  %s: retrying in %llds\n", subject.substr(0, 8).c_str(),
                    static_cast<long long>(r.wait.count()));
      }
    }
    std::fflush(stdout);
    if (once) {
      return 0;
    }
    if (!act.session->connected()) {
      std::fputs("tier: lost connection to tierd\n", stderr);
      return 1;
    }
    std::this_thread::sleep_for(std::chrono::seconds(period));
  }
}

// ---- tier wallet asset ----

std::optional<tier::crypto::Digest256> parse_metadata_hash(const std::string& v) {
  if (v == "none") {
    return tier::crypto::Digest256{};
  }
  const auto d = digest_from_hex(v);
  if (!d) {
    std::fputs("tier: --metadata-hash takes 64 hex characters or none\n", stderr);
  }
  return d;
}

// An authority: a wallet identity, a tier address (its key), or a multisig
// (label or address).
std::optional<assets::Authority> parse_authority(const Keyring& ring, const std::string& v) {
  if (const auto r = tier::client::parse_recipient(v)) {
    return r->module ? assets::Authority{assets::kAuthorityMultisig, r->mda}
                     : assets::Authority{assets::kAuthorityKey, r->key};
  }
  if (const auto e = ring.find(v)) {
    return assets::Authority{assets::kAuthorityKey, e->pubkey};
  }
  if (auto store = unbound_wallet_store()) {
    track_genesis_multisig(*store);
    if (const auto m = store->multisig(v)) {
      if (const auto mda = digest_from_hex(m->mda)) {
        return assets::Authority{assets::kAuthorityMultisig, *mda};
      }
    }
  }
  std::fprintf(stderr,
               "tier: '%s' is neither a wallet identity, a tier address nor a multisig\n",
               v.c_str());
  return std::nullopt;
}

// A multisig authority must be registered: the registry refuses one that is not.
bool authority_live(const assets::Authority& a) {
  if (a.kind != assets::kAuthorityMultisig) {
    return true;
  }
  const auto v = registry_lookup(nullptr, a.id);
  if (v && !*v) {
    std::fprintf(stderr, "tier: %s is not a multisig of this network\n",
                 tier::client::module_address_of(a.id).c_str());
  }
  return v && *v;
}

// `signer` authorizes registry op `signed_bytes` as `authority` (its `role`
// authority of the asset): with its own key - signed and sent at once - or,
// when `authority` is a multisig it is a signer of, as an asset proposal
// to the other signers, applied once the threshold approves.
int authorize_op(const Keyring& ring, const std::string& signer, const tier::codec::AssetId& asset,
                 const std::optional<assets::Authority>& authority, const char* role,
                 const std::vector<std::uint8_t>& signed_bytes,
                 const std::vector<tier::crypto::Ed25519PublicKey>& mint_to) {
  if (!authority) {
    std::fprintf(stderr, "tier: asset %s has no %s authority (renounced)\n", asset_text(asset).c_str(), role);
    return 1;
  }
  const auto op = assets::decode_op_signed(span_of(signed_bytes));
  if (!op) {
    std::fputs("tier: the op does not encode (a bug)\n", stderr);
    return 1;
  }
  if (authority->kind == assets::kAuthorityMultisig) {
    MultisigRef ref;
    ref.mda = authority->id;
    if (auto store = unbound_wallet_store()) {
      if (const auto m = store->multisig_by_mda(tier::client::to_hex(ref.mda))) {
        ref.label = m->label;
      }
    }
    std::printf("the %s authority of asset %s is multisig %s: proposing\n", role, asset_text(asset).c_str(),
                display_name(ref).c_str());
    auto a = act_as(ring, signer, ref);
    if (!a) {
      return 1;
    }
    ms::Proposal p;
    p.kind = ms::kKindAsset;
    p.payload = signed_bytes;
    p.inner = assets::op_digest(span_of(signed_bytes));
    return put_proposal(*a, std::move(p), {}, false);
  }
  const auto entry = ring.find(signer);
  if (!entry) {
    std::fprintf(stderr, "tier: no wallet identity '%s' (see `tier wallet id ls`)\n",
                 signer.c_str());
    return 1;
  }
  if (entry->pubkey != authority->id) {
    std::fprintf(stderr, "tier: '%s' is not the %s authority of asset %s (that is %s)\n",
                 signer.c_str(), role, asset_text(asset).c_str(), authority_text(authority, ring.list()).c_str());
    return 1;
  }
  auto w = wallet_for(ring, signer);
  if (!w) {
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
  assets::AuthProof proof;
  proof.sig = sign_with(*id, w->genesis.committee.network_id,
                        assets::op_digest(span_of(signed_bytes)));
  return send_op(*session, *w, id->public_key(), *op,
                 assets::with_proof(signed_bytes, *authority, proof), mint_to,
                 "tier wallet retry " + signer);
}

int cmd_asset_create(const Keyring& ring, const std::vector<std::string>& args) {
  // create <signer> <ticker> --decimals <n> [--name <text>] [--uri <uri>]
  //   [--metadata-hash <hex>] [--max-supply <n>] [--freezable] [--seizable]
  //   [--pausable] [--mint-authority <who>] [--freeze-authority <who>]
  //   [--update-authority <who>|none]
  if (args.size() < 7) {
    return usage();
  }
  const std::string& signer = args[3];
  std::vector<std::string> rest(args.begin() + 5, args.end());
  const auto decimals = flag_value(rest, "--decimals");
  const auto name = flag_value(rest, "--name");
  const auto uri = flag_value(rest, "--uri");
  const auto mhash = flag_value(rest, "--metadata-hash");
  const auto max_supply = flag_value(rest, "--max-supply");
  const auto mint_who = flag_value(rest, "--mint-authority");
  const auto freeze_who = flag_value(rest, "--freeze-authority");
  const auto update_who = flag_value(rest, "--update-authority");
  const bool freezable = take_flag(rest, "--freezable");
  const bool seizable = take_flag(rest, "--seizable");
  const bool pausable = take_flag(rest, "--pausable");
  if (!rest.empty() || !decimals) {
    return usage();
  }
  const auto entry = ring.find(signer);
  if (!entry) {
    std::fprintf(stderr, "tier: no wallet identity '%s' (see `tier wallet id ls`)\n",
                 signer.c_str());
    return 1;
  }
  assets::CreateParams p;
  p.creator = entry->pubkey;
  tier::crypto::random_bytes(p.seed);
  const auto d = parse_u64(*decimals);
  if (!d || *d > assets::kMaxDecimals) {
    std::fprintf(stderr, "tier: --decimals takes 0..%u\n", static_cast<unsigned>(assets::kMaxDecimals));
    return 2;
  }
  p.decimals = static_cast<std::uint8_t>(*d);
  p.caps = static_cast<std::uint8_t>((freezable ? assets::kCapFreezable : 0) |
                                     (seizable ? assets::kCapSeizable : 0) |
                                     (pausable ? assets::kCapPausable : 0));
  if (max_supply) {
    const auto m = parse_u64(*max_supply);
    if (!m || *m == 0) {
      std::fputs("tier: --max-supply takes a positive whole number (minimal units)\n", stderr);
      return 2;
    }
    p.max_supply = m;
  }
  p.meta.ticker = args[4];
  p.meta.name = name.value_or("");
  p.meta.uri = uri.value_or("");
  if (mhash) {
    const auto h = parse_metadata_hash(*mhash);
    if (!h) {
      return 2;
    }
    p.meta.metadata_hash = *h;
  }
  const assets::Authority me{assets::kAuthorityKey, entry->pubkey};
  const auto pick = [&](const std::optional<std::string>& v, std::optional<assets::Authority> dflt,
                        bool may_be_none) -> std::optional<std::optional<assets::Authority>> {
    if (!v) {
      return dflt;
    }
    if (*v == "none") {
      if (!may_be_none) {
        std::fputs("tier: only --update-authority may be none at creation\n", stderr);
        return std::nullopt;
      }
      return std::optional<assets::Authority>{};
    }
    const auto a = parse_authority(ring, *v);
    if (!a || !authority_live(*a)) {
      return std::nullopt;
    }
    return std::optional<std::optional<assets::Authority>>{std::in_place, a};
  };
  const bool needs_freeze = freezable || pausable;
  if (freeze_who && !needs_freeze) {
    std::fputs("tier: a freeze authority needs --freezable or --pausable\n", stderr);
    return 2;
  }
  const auto mint_a = pick(mint_who, me, false);
  const auto freeze_a = pick(freeze_who, needs_freeze ? std::optional(me) : std::nullopt, false);
  const auto update_a = pick(update_who, me, true);
  if (!mint_a || !freeze_a || !update_a) {
    return 2;
  }
  p.mint_authority = *mint_a;
  p.freeze_authority = *freeze_a;
  p.update_authority = *update_a;
  if (!assets::valid_params(p)) {
    std::fprintf(stderr,
                 "tier: invalid asset: the ticker is 1..%zu printable ASCII characters\n"
                 "  without spaces, the name at most %zu bytes of UTF-8 without control\n"
                 "  characters, the uri at most %zu printable ASCII characters without\n"
                 "  spaces; --seizable needs --freezable\n",
                 assets::kMaxTicker, assets::kMaxName, assets::kMaxUri);
    return 2;
  }
  const auto id = unlock(ring, signer);
  if (!id) {
    return 1;
  }
  auto session = open_session(*id);
  if (!session) {
    return 1;
  }
  const auto net = genesis_network_id();
  if (!net) {
    return 1;
  }
  const auto signed_bytes = assets::create_signed(p);
  const auto sig = sign_with(*id, *net, assets::create_digest(span_of(signed_bytes)));
  const auto r = session->submit_shard(tier::client::shard_submit_frame(assets::encode_create(p, sig)));
  if (!r || !r->ok) {
    std::fprintf(stderr, "tier: the registry request did not reach the committee: %s\n",
                 r ? std::string(r->detail.begin(), r->detail.end()).c_str()
                   : "tierd did not answer");
    return 1;
  }
  std::printf("sent to the registry; waiting for it to apply (up to %d s)\n",
              kRegistryWaitMs / 1000);
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(kRegistryWaitMs);
  const auto asset = assets::compute_asset_id(p.creator, p.seed);
  while (std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    if (asset_of(&*session, asset, true)) {
      std::printf("asset %s created: %s\n", p.meta.ticker.c_str(), asset_text(asset).c_str());
      return 0;
    }
  }
  std::fputs("tier: the registry did not take the request\n", stderr);
  return 1;
}

int cmd_asset_show(const Keyring& ring, const std::vector<std::string>& args) {
  // show <asset>
  if (args.size() != 4) {
    return usage();
  }
  const auto asset = parse_asset(args[3]);
  if (!asset) {
    return 2;
  }
  const auto i = asset_of(nullptr, *asset);
  if (!i) {
    return 1;
  }
  const auto keys = ring.list();
  std::string caps;
  for (const auto& [bit, n] : {std::pair{assets::kCapFreezable, "freezable"},
                               std::pair{assets::kCapSeizable, "seizable"},
                               std::pair{assets::kCapPausable, "pausable"}}) {
    if ((i->caps & bit) != 0) {
      caps += caps.empty() ? n : std::string(", ") + n;
    }
  }
  std::printf("asset %s: %s\n", asset_text(i->asset_id).c_str(), i->meta.ticker.c_str());
  std::printf("  address: %s\n", tier::core::asset_address_from_id(i->asset_id).c_str());
  std::printf("  name: %s\n  uri: %s\n  metadata hash: %s\n", i->meta.name.c_str(),
              i->meta.uri.c_str(),
              i->meta.metadata_hash == tier::crypto::Digest256{}
                  ? "none"
                  : tier::client::to_hex(i->meta.metadata_hash).c_str());
  std::printf("  decimals: %u (amounts are in minimal units: 1 %s = 10^%u)\n",
              static_cast<unsigned>(i->decimals), i->meta.ticker.c_str(),
              static_cast<unsigned>(i->decimals));
  std::printf("  capabilities: %s\n", caps.empty() ? "none" : caps.c_str());
  std::printf("  max supply: %s\n  minted: %llu\n  paused: %s\n",
              i->max_supply ? std::to_string(*i->max_supply).c_str() : "no cap",
              static_cast<unsigned long long>(i->minted), i->paused ? "yes" : "no");
  std::printf("  creator: %s\n", who(keys, i->creator).c_str());
  std::printf("  mint authority: %s\n  freeze authority: %s\n  update authority: %s\n",
              authority_text(i->mint_authority, keys).c_str(),
              authority_text(i->freeze_authority, keys).c_str(),
              authority_text(i->update_authority, keys).c_str());
  std::printf("  nonce: %llu\n", static_cast<unsigned long long>(i->nonce));
  return 0;
}

int cmd_asset_update(const Keyring& ring, const std::vector<std::string>& args) {
  // update <signer> <asset> [--ticker <t>] [--name <text>] [--uri <uri>]
  //   [--metadata-hash <hex|none>]
  if (args.size() < 7) {
    return usage();
  }
  const auto asset = parse_asset(args[4]);
  if (!asset) {
    return 2;
  }
  std::vector<std::string> rest(args.begin() + 5, args.end());
  const auto ticker = flag_value(rest, "--ticker");
  const auto name = flag_value(rest, "--name");
  const auto uri = flag_value(rest, "--uri");
  const auto mhash = flag_value(rest, "--metadata-hash");
  if (!rest.empty()) {
    return usage();
  }
  const auto inst = asset_of(nullptr, *asset);
  if (!inst) {
    return 1;
  }
  assets::Metadata m = inst->meta;
  m.ticker = ticker.value_or(m.ticker);
  m.name = name.value_or(m.name);
  m.uri = uri.value_or(m.uri);
  if (mhash) {
    const auto h = parse_metadata_hash(*mhash);
    if (!h) {
      return 2;
    }
    m.metadata_hash = *h;
  }
  if (m == inst->meta) {
    std::fputs("tier: nothing changes\n", stderr);
    return 2;
  }
  return authorize_op(ring, args[3], *asset, inst->update_authority, "update",
                      assets::update_meta_signed(*asset, inst->nonce, m), {});
}

int cmd_asset_mint(const Keyring& ring, const std::vector<std::string>& args) {
  // mint <signer> <asset> <address> <amount> | --csv <file>
  if (args.size() != 7) {
    return usage();
  }
  const auto asset = parse_asset(args[4]);
  if (!asset) {
    return 2;
  }
  std::vector<ms::Payment> list;
  if (args[5] == "--csv") {
    std::ifstream in(args[6]);
    if (!in) {
      std::fprintf(stderr, "tier: cannot read %s\n", args[6].c_str());
      return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string err;
    auto l = tier::client::parse_mint_list(text, *asset, err);
    if (!l) {
      std::fprintf(stderr, "tier: %s: %s\n", args[6].c_str(), err.c_str());
      return 2;
    }
    list = std::move(*l);
  } else {
    const auto amount = parse_u64(args[6]);
    const auto pay = amount ? tier::client::payment_to(args[5], *amount, *asset) : std::nullopt;
    if (!pay) {
      std::fputs("tier: need a tier (person or multisig) address and a positive amount\n",
                 stderr);
      return 2;
    }
    list.push_back(*pay);
  }
  const auto inst = asset_of(nullptr, *asset);
  if (!inst) {
    return 1;
  }
  std::uint64_t sum = 0;
  std::vector<tier::crypto::Ed25519PublicKey> to;
  for (const auto& p : list) {
    if (p.output.amount > std::numeric_limits<std::uint64_t>::max() - sum) {
      std::fputs("tier: the amounts overflow\n", stderr);
      return 2;
    }
    sum += p.output.amount;
    if (p.hint) {
      to.push_back(*p.hint);
    }
  }
  if (inst->max_supply && (sum > *inst->max_supply || inst->minted > *inst->max_supply - sum)) {
    std::fprintf(stderr, "tier: over the max supply: %llu minted, %llu more, cap %llu\n",
                 static_cast<unsigned long long>(inst->minted),
                 static_cast<unsigned long long>(sum),
                 static_cast<unsigned long long>(*inst->max_supply));
    return 1;
  }
  return authorize_op(ring, args[3], *asset, inst->mint_authority, "mint",
                      assets::mint_signed(*asset, inst->nonce, tier::client::outputs_of(list)), to);
}

int cmd_asset_deliver(const Keyring& ring, const std::vector<std::string>& args) {
  // deliver <signer> <asset> <nonce>
  if (args.size() != 6) {
    return usage();
  }
  const auto asset = parse_asset(args[4]);
  const auto nonce = parse_u64(args[5]);
  if (!asset || !nonce) {
    return 2;
  }
  auto w = wallet_for(ring, args[3]);
  if (!w) {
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
  // The parcel goes to the recipients this wallet has keys of; keepers keep
  // it for every one.
  std::vector<tier::crypto::Ed25519PublicKey> to;
  for (const auto& e : ring.list()) {
    to.push_back(e.pubkey);
  }
  const auto rec = mint_record_of(&*session, *asset, *nonce);
  if (!rec) {
    return 1;
  }
  const auto& outs = rec->outputs;
  std::vector<tier::crypto::Ed25519PublicKey> mine;
  for (const auto& k : to) {
    const auto oid = tier::client::owner_id_of(k);
    if (std::any_of(outs.begin(), outs.end(),
                    [&](const tier::codec::Output& o) { return o.owner.id == oid; })) {
      mine.push_back(k);
    }
  }
  return deliver_mint(*session, *w, id->public_key(), *asset, *nonce, mine,
                      "tier wallet retry " + args[3]);
}

int cmd_asset_authority(const Keyring& ring, const std::vector<std::string>& args) {
  // authority <signer> <asset> mint|freeze|update <who>|none [--yes]
  if (args.size() != 7 && args.size() != 8) {
    return usage();
  }
  const auto asset = parse_asset(args[4]);
  if (!asset) {
    return 2;
  }
  const std::string& role = args[5];
  const std::uint8_t which = role == "mint"     ? assets::kWhichMint
                             : role == "freeze" ? assets::kWhichFreeze
                             : role == "update" ? assets::kWhichUpdate
                                                : 0;
  const bool yes = args.size() == 8 && args[7] == "--yes";
  if (which == 0 || (args.size() == 8 && !yes)) {
    return usage();
  }
  std::optional<assets::Authority> next;
  if (args[6] == "none") {
    if (!yes) {
      std::fprintf(stderr,
                   "tier: renouncing the %s authority is final: nobody can ever %s asset %s\n"
                   "  again. Add --yes to do it.\n",
                   role.c_str(),
                   which == assets::kWhichMint     ? "mint"
                   : which == assets::kWhichFreeze ? "freeze, thaw, pause or seize"
                                                : "update the metadata of",
                   asset_text(*asset).c_str());
      return 2;
    }
  } else {
    if (yes) {
      return usage();
    }
    next = parse_authority(ring, args[6]);
    if (!next || !authority_live(*next)) {
      return 2;
    }
  }
  const auto inst = asset_of(nullptr, *asset);
  if (!inst) {
    return 1;
  }
  const auto& current = which == assets::kWhichMint     ? inst->mint_authority
                        : which == assets::kWhichFreeze ? inst->freeze_authority
                                                     : inst->update_authority;
  if (current == next) {
    std::fputs("tier: nothing changes\n", stderr);
    return 2;
  }
  return authorize_op(ring, args[3], *asset, current, role.c_str(),
                      assets::set_authority_signed(*asset, inst->nonce, which, next), {});
}

int cmd_asset_freeze(const Keyring& ring, const std::vector<std::string>& args) {
  // freeze|thaw <signer> <asset> <address>
  if (args.size() != 6) {
    return usage();
  }
  const bool freeze = args[2] == "freeze";
  const auto asset = parse_asset(args[4]);
  const auto r = tier::client::parse_recipient(args[5]);
  if (!asset) {
    return 2;
  }
  if (!r) {
    std::fputs("tier: need a tier (person or multisig) address\n", stderr);
    return 2;
  }
  const tier::ledger::Owner owner =
      r->module ? tier::ledger::Owner{tier::codec::kOwnerKindModule, r->mda}
                : tier::ledger::Owner{tier::codec::kOwnerKindSingleKey,
                                      tier::client::owner_id_of(r->key)};
  const auto inst = asset_of(nullptr, *asset);
  if (!inst) {
    return 1;
  }
  if ((inst->caps & assets::kCapFreezable) == 0) {
    std::fprintf(stderr, "tier: asset %s is not freezable\n", asset_text(*asset).c_str());
    return 1;
  }
  const auto now = frozen_in(nullptr, *asset, owner);
  if (now && *now == freeze) {
    std::fprintf(stderr, "tier: %s is %s for asset %s already\n", args[5].c_str(),
                 freeze ? "frozen" : "not frozen", asset_text(*asset).c_str());
    return 1;
  }
  return authorize_op(
      ring, args[3], *asset, inst->freeze_authority, "freeze",
      assets::freeze_signed(freeze ? assets::kOpFreeze : assets::kOpThaw, *asset, inst->nonce, owner), {});
}

int cmd_asset_pause(const Keyring& ring, const std::vector<std::string>& args) {
  // pause|unpause <signer> <asset>
  if (args.size() != 5) {
    return usage();
  }
  const bool pause = args[2] == "pause";
  const auto asset = parse_asset(args[4]);
  if (!asset) {
    return 2;
  }
  const auto inst = asset_of(nullptr, *asset);
  if (!inst) {
    return 1;
  }
  if ((inst->caps & assets::kCapPausable) == 0) {
    std::fprintf(stderr, "tier: asset %s is not pausable\n", asset_text(*asset).c_str());
    return 1;
  }
  if (inst->paused == pause) {
    std::fprintf(stderr, "tier: asset %s is %s already\n", asset_text(*asset).c_str(), pause ? "paused" : "not paused");
    return 1;
  }
  return authorize_op(ring, args[3], *asset, inst->freeze_authority, "freeze",
                      assets::pause_signed(pause ? assets::kOpPause : assets::kOpUnpause, *asset,
                                        inst->nonce),
                      {});
}

// A hex file (whitespace ignored) holding a payment parcel / coin commit.
std::optional<tier::ledger::CommitMessage> read_commit_file(const tier::client::Wallet& w,
                                                            const std::string& path) {
  std::ifstream in(path);
  if (!in) {
    std::fprintf(stderr, "tier: cannot read %s\n", path.c_str());
    return std::nullopt;
  }
  std::string text;
  for (char c = 0; in.get(c);) {
    if (std::isxdigit(static_cast<unsigned char>(c)) != 0) {
      text.push_back(c);
    } else if (std::isspace(static_cast<unsigned char>(c)) == 0) {
      text.clear();
      break;
    }
  }
  std::vector<std::uint8_t> bytes;
  for (std::size_t i = 0; text.size() % 2 == 0 && i + 1 < text.size(); i += 2) {
    bytes.push_back(static_cast<std::uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
  }
  auto c = bytes.empty() ? std::nullopt : tier::client::verify_parcel(w.genesis, span_of(bytes));
  if (!c) {
    std::fprintf(stderr, "tier: %s is not a coin commit of this network (hex, with a valid\n"
                         "  certificate; `tier wallet coin export` writes one)\n",
                 path.c_str());
  }
  return c;
}

int cmd_asset_seize(const Keyring& ring, const std::vector<std::string>& args) {
  // seize <signer> <asset> <coin-id>... --to <address> [--commit <file>]...
  if (args.size() < 8) {
    return usage();
  }
  const std::string& signer = args[3];
  const auto asset = parse_asset(args[4]);
  if (!asset) {
    return 2;
  }
  std::vector<std::string> rest(args.begin() + 5, args.end());
  const auto to_s = flag_value(rest, "--to");
  std::vector<std::string> commit_files;
  while (const auto f = flag_value(rest, "--commit")) {
    commit_files.push_back(*f);
  }
  if (!to_s || rest.empty()) {
    return usage();
  }
  const auto to = tier::client::parse_recipient(*to_s);
  if (!to) {
    std::fputs("tier: --to needs a tier (person or multisig) address\n", stderr);
    return 2;
  }
  const tier::ledger::Owner to_owner =
      to->module ? tier::ledger::Owner{tier::codec::kOwnerKindModule, to->mda}
                 : tier::ledger::Owner{tier::codec::kOwnerKindSingleKey,
                                       tier::client::owner_id_of(to->key)};
  const auto inst = asset_of(nullptr, *asset);
  if (!inst) {
    return 1;
  }
  if ((inst->caps & assets::kCapSeizable) == 0) {
    std::fprintf(stderr, "tier: asset %s is not seizable\n", asset_text(*asset).c_str());
    return 1;
  }
  if (!inst->freeze_authority) {
    std::fprintf(stderr, "tier: asset %s has no freeze authority (renounced)\n", asset_text(*asset).c_str());
    return 1;
  }
  auto w = wallet_for(ring, signer);
  if (!w) {
    return 1;
  }
  std::vector<tier::ledger::CommitMessage> commits;
  for (const auto& f : commit_files) {
    auto c = read_commit_file(*w, f);
    if (!c) {
      return 2;
    }
    commits.push_back(std::move(*c));
  }
  // Each coin from a --commit file, else from the wallet DB.
  std::vector<tier::ledger::SpendCoin> coins;
  for (const auto& id_hex : rest) {
    const auto id = digest_from_hex(id_hex);
    if (!id) {
      std::fprintf(stderr, "tier: '%s' is not a coin id (64 hex)\n", id_hex.c_str());
      return 2;
    }
    std::optional<tier::ledger::SpendCoin> c;
    for (std::size_t k = 0; !c && k < commits.size(); ++k) {
      c = tier::client::coin_in_commit(commits[k], *id);
    }
    std::string err;
    if (!c) {
      c = tier::client::stored_spend_coin(*w, tier::client::to_hex(*id), err);
    }
    if (!c) {
      std::fprintf(stderr, "tier: %s; give the commit that created it with --commit <file>\n",
                   err.c_str());
      return 1;
    }
    if (c->coin.asset_id != *asset) {
      std::fprintf(stderr, "tier: coin %s is asset %s, not %s\n", id_hex.c_str(),
                   asset_text(c->coin.asset_id).c_str(), asset_text(*asset).c_str());
      return 2;
    }
    const auto frozen = frozen_in(nullptr, *asset, c->coin.owner);
    if (frozen && !*frozen) {
      std::fprintf(stderr, "tier: the owner of coin %s is not frozen for asset %s (freeze it\n"
                           "  first: tier wallet asset freeze)\n",
                   id_hex.c_str(), asset_text(*asset).c_str());
      return 1;
    }
    coins.push_back(std::move(*c));
  }
  std::string err;
  auto t = tier::client::seize_transfer(w->genesis, coins, to_owner, err);
  if (!t) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 2;
  }
  const auto& authority = *inst->freeze_authority;
  const auto digest = assets::seize_digest(*asset, tier::ledger::transfer_hash(*t));
  if (authority.kind == assets::kAuthorityMultisig) {
    MultisigRef ref;
    ref.mda = authority.id;
    if (const auto m = w->store.multisig_by_mda(tier::client::to_hex(ref.mda))) {
      ref.label = m->label;
    }
    std::printf("the freeze authority of asset %s is multisig %s: proposing\n", asset_text(*asset).c_str(),
                display_name(ref).c_str());
    ms::Proposal p;
    p.kind = ms::kKindSeize;
    p.payload = tier::client::encode_seize_payload(*asset, *t);
    p.inner = digest;
    if (p.payload.size() > ms::kMaxPayload) {
      std::fputs("tier: these coins' proofs are too large for one proposal; seize fewer\n"
                 "  coins at a time\n",
                 stderr);
      return 2;
    }
    auto a = act_as(ring, signer, ref);
    if (!a) {
      return 1;
    }
    return put_proposal(*a, std::move(p), {}, false);
  }
  const auto entry = ring.find(signer);
  if (!entry || entry->pubkey != authority.id) {
    std::fprintf(stderr, "tier: '%s' is not the freeze authority of asset %s (that is %s)\n",
                 signer.c_str(), asset_text(*asset).c_str(), authority_text(authority, ring.list()).c_str());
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
  assets::AuthProof proof;
  proof.sig = sign_with(*id, w->genesis.committee.network_id, digest);
  tier::client::add_seize_auth(*t, *asset, authority, proof);
  std::vector<tier::crypto::Ed25519PublicKey> parcel_to;
  if (!to->module) {
    parcel_to.push_back(to->key);
  }
  return send_seizure(*session, *w, id->public_key(), *asset, *t, parcel_to,
                      "tier wallet retry " + signer);
}

int cmd_asset_burn(const Keyring& ring, const std::vector<std::string>& args) {
  // burn <label> <asset> <amount>
  if (args.size() != 6) {
    return usage();
  }
  const auto asset = parse_asset(args[4]);
  const auto amount = parse_u64(args[5]);
  if (!asset || !amount || *amount == 0) {
    return usage();
  }
  auto w = wallet_for(ring, args[3]);
  if (!w) {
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
  const std::string retry_hint = "tier wallet retry " + args[3];
  resend_pending_spends(*session, *w, w->owner_hex, id->public_key(), retry_hint);
  std::string err;
  const auto spend =
      tier::client::plan_payment_to(*w, *id, assets::burn_owner(), *amount, 0, err, *asset);
  if (!spend) {
    std::fprintf(stderr, "tier: %s\n", err.c_str());
    return 1;
  }
  if (!submit_new_spend(*session, *w, spend->transfer, w->owner_hex, {}, id->public_key(),
                        retry_hint)) {
    return 1;
  }
  std::printf("  burned %llu of asset %s (sent to the burn address; nobody can spend it)\n",
              static_cast<unsigned long long>(*amount), asset_text(*asset).c_str());
  return 0;
}

int cmd_wallet_asset(const Keyring& ring, const std::vector<std::string>& args) {
  if (args.size() < 3) {
    return usage();
  }
  const std::string& sub = args[2];
  if (sub == "create") {
    return cmd_asset_create(ring, args);
  }
  if (sub == "show") {
    return cmd_asset_show(ring, args);
  }
  if (sub == "update") {
    return cmd_asset_update(ring, args);
  }
  if (sub == "mint") {
    return cmd_asset_mint(ring, args);
  }
  if (sub == "deliver") {
    return cmd_asset_deliver(ring, args);
  }
  if (sub == "authority") {
    return cmd_asset_authority(ring, args);
  }
  if (sub == "freeze" || sub == "thaw") {
    return cmd_asset_freeze(ring, args);
  }
  if (sub == "pause" || sub == "unpause") {
    return cmd_asset_pause(ring, args);
  }
  if (sub == "seize") {
    return cmd_asset_seize(ring, args);
  }
  if (sub == "burn") {
    return cmd_asset_burn(ring, args);
  }
  return usage();
}

int cmd_wallet_coin(const Keyring& ring, const std::vector<std::string>& args) {
  // coin export <label> <coin-id>: the commit that created the coin, as hex
  if (args.size() != 5 || args[2] != "export") {
    return usage();
  }
  auto w = wallet_for(ring, args[3]);
  if (!w) {
    return 1;
  }
  const auto c = w->store.coin(args[4]);
  if (!c || c->owner_id != w->owner_hex) {
    std::fprintf(stderr, "tier: no coin %s of '%s' in this wallet\n", args[4].c_str(),
                 args[3].c_str());
    return 1;
  }
  if (c->source != 1 || c->proof.empty()) {
    std::fputs("tier: a genesis coin needs no commit (its index is in the genesis)\n", stderr);
    return 1;
  }
  std::printf("%s\n", tier::client::to_hex(span_of(c->proof)).c_str());
  return 0;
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
  if (sub == "create") {
    return cmd_multisig_create(ring, args);
  }
  if (sub == "show") {
    return cmd_multisig_show(ring, args);
  }
  if (sub == "proposal") {
    return cmd_multisig_proposal(ring, args);
  }
  if (sub == "sync" || sub == "balance") {
    return cmd_multisig_sync(ring, args);
  }
  if (sub == "export") {
    return cmd_multisig_export(args);
  }
  if (sub == "import") {
    return cmd_multisig_import(args);
  }
  if (sub == "propose") {
    return cmd_multisig_propose(ring, args);
  }
  if (sub == "approve" || sub == "reject") {
    return cmd_multisig_vote(ring, args, sub == "approve");
  }
  if (sub == "withdraw") {
    return cmd_multisig_withdraw(ring, args);
  }
  if (sub == "cancel") {
    return cmd_multisig_cancel(ring, args);
  }
  if (sub == "execute") {
    return cmd_multisig_execute(ring, args);
  }
  if (sub == "run") {
    return cmd_multisig_run(ring, args);
  }
  if (sub == "consolidate") {
    return cmd_multisig_consolidate(ring, args);
  }
  if (sub == "set-config") {
    return cmd_multisig_set_config(ring, args);
  }
  if (sub == "executor") {
    return cmd_multisig_executor(ring, args);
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
  // A multisig's spend uses up a marker of its payout (the slot, or a part):
  // another spend of that marker, once this one holds votes, would freeze the
  // payout for good. It only ever goes again as itself (wallet multisig run).
  if (p->owner_id != w->owner_hex) {
    std::fprintf(stderr,
                 "tier: %s is a multisig's spend; it is never abandoned, only sent "
                 "again as itself (`tier wallet multisig run`)\n",
                 tx_hex.c_str());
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
  std::printf("abandoned; its coins are spendable again (the signed spend stays in "
              "the wallet)\n");
  return 0;
}

int cmd_wallet(const std::vector<std::string>& args) {
  const Keyring wring(
      tier::client::wallet_keystore_dir(tier::client::tier_home()));
  if (args[1] == "id") {
    return cmd_id(wring, std::vector<std::string>(args.begin() + 1, args.end()), "wallet");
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
  if (args[1] == "asset") {
    return cmd_wallet_asset(wring, args);
  }
  if (args[1] == "coin") {
    return cmd_wallet_coin(wring, args);
  }
  return usage();
}

}  // namespace

int main(int argc, char** argv) {
  // Line by line even into a pipe: progress shows as it happens, and an error
  // on stderr stays in its place among the stdout lines.
  (void)std::setvbuf(stdout, nullptr, _IOLBF, 0);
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
  if (args[0] == "wallet" && args.size() >= 2) {
    return cmd_wallet(args);
  }
  // The messenger: its identities, send/recv for scripts, and (with the TUI)
  // `tier messenger <label>` itself. Its subcommand words cannot be labels here.
  if (args[0] == "messenger" && args.size() >= 2) {
    if (args[1] == "id") {
      return cmd_id(ring, std::vector<std::string>(args.begin() + 1, args.end()), "messenger");
    }
    if (args[1] == "send") {
      return cmd_msg_send(ring, args);
    }
    if (args[1] == "recv") {
      return cmd_msg_recv(ring, args);
    }
#ifdef TIER_WITH_TUI
    return cmd_messenger(ring, args);
#endif
  }
  return usage();
}
