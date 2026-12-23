// apps/tier client core: the keyring keeps seeds encrypted and refuses a wrong
// passphrase; the envelope round-trips; and two clients exchange a sealed text
// message and its delivery receipt through an in-process tierd gateway that
// only ever handles opaque blobs. Garbage and records from another network are
// rejected on the client side.
#include <sys/stat.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "gateway_client.hpp"
#include "gateway_server.hpp"
#include "keyring.hpp"
#include "session.hpp"
#include "tier/app/registry.hpp"
#include "tier/crypto/identity.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::client::Keyring;
using tier::client::Session;
namespace fs = std::filesystem;

constexpr const char* kNetwork = "tier-client-test";

void test_hex_and_envelope() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto& pub = id.public_key();
  const auto hex =
      tier::client::to_hex(tier::crypto::ByteSpan(pub.data(), pub.size()));
  check(hex.size() == 64, "pubkey hex is 64 chars");
  const auto back = tier::client::parse_pubkey_hex(hex);
  check(back && *back == pub, "pubkey hex round-trips");
  check(!tier::client::parse_pubkey_hex("abc").has_value(), "short hex rejected");
  check(!tier::client::parse_pubkey_hex(std::string(64, 'z')).has_value(),
        "non-hex rejected");

  // Tier address = bech32m of the pubkey (as `tier messenger` shows it).
  const std::string address = tier::client::address_of(pub);
  check(address.size() == 58, "tier address is 58 chars (elided)");
  const auto from_addr = tier::client::parse_pubkey(address);
  check(from_addr && *from_addr == pub, "address round-trips to the pubkey");
  const auto from_hex = tier::client::parse_pubkey(hex);
  check(from_hex && *from_hex == pub, "parse_pubkey still takes 64 hex");
  std::string typo = address;
  typo[10] = typo[10] == 'q' ? 'p' : 'q';
  check(!tier::client::parse_pubkey(typo).has_value(),
        "address with a typo rejected (checksum)");

  const std::vector<std::uint8_t> sealed = {9, 8, 7};
  const auto blob = tier::client::wrap_envelope(
      pub, tier::crypto::ByteSpan(sealed.data(), sealed.size()));
  const auto env = tier::client::unwrap_envelope(
      tier::crypto::ByteSpan(blob.data(), blob.size()));
  check(env && env->sender == pub && env->sealed == sealed,
        "envelope round-trips");
  auto bad = blob;
  bad[0] = 0x7F;
  check(!tier::client::unwrap_envelope(
             tier::crypto::ByteSpan(bad.data(), bad.size()))
             .has_value(),
        "unknown envelope version rejected");
  check(!tier::client::unwrap_envelope(
             tier::crypto::ByteSpan(blob.data(), 1 + pub.size()))
             .has_value(),
        "envelope without a sealed body rejected");
}

void test_keyring(const std::string& dir) {
  const Keyring ring(dir);
  std::string err;
  const auto pub = ring.create("alice", "correct horse", err);
  check(pub.has_value(), "create alice");
  check(!ring.create("alice", "other", err).has_value(),
        "duplicate label refused");
  check(!ring.create("Bad Label", "x", err).has_value(), "invalid label refused");

  struct stat st {};
  check(::stat((dir + "/alice.json").c_str(), &st) == 0 &&
            (st.st_mode & 0777) == 0600,
        "keystore file is 0600");

  const auto entries = ring.list();
  check(entries.size() == 1 && entries[0].label == "alice" && pub &&
            entries[0].pubkey == *pub,
        "list shows alice with her pubkey");

  check(!ring.unlock("alice", "wrong", err).has_value(),
        "wrong passphrase refused");
  const auto id = ring.unlock("alice", "correct horse", err);
  check(id && pub && id->public_key() == *pub, "unlock recovers the identity");
  check(!ring.unlock("nobody", "x", err).has_value(), "unknown label refused");
}

// Runs the gateway on its own thread; the test thread acts as the clients.
class GatewayThread {
 public:
  // `setup` runs on the server before the polling thread starts.
  GatewayThread(const std::string& sock, const std::string& mbox,
                const std::function<void(tier::node::GatewayServer&)>& setup = {})
      : gw_(sock, mbox) {
    if (setup) {
      setup(gw_);
    }
    worker_ = std::thread([this] {
      while (!stop_.load()) {
        gw_.poll();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
    });
  }
  GatewayThread(const GatewayThread&) = delete;
  GatewayThread& operator=(const GatewayThread&) = delete;
  GatewayThread(GatewayThread&&) = delete;
  GatewayThread& operator=(GatewayThread&&) = delete;
  ~GatewayThread() {
    stop_.store(true);
    worker_.join();
  }

 private:
  tier::node::GatewayServer gw_;
  std::atomic<bool> stop_{false};
  std::thread worker_;
};

void test_messaging(const std::string& sock, const std::string& mbox) {
  GatewayThread gateway(sock, mbox);

  const auto alice = tier::crypto::NodeIdentity::generate();
  const auto bob = tier::crypto::NodeIdentity::generate();
  const auto carol = tier::crypto::NodeIdentity::generate();
  const auto dave = tier::crypto::NodeIdentity::generate();

  try {
    // Bob connects first so his keys are published before Alice looks him up.
    Session bob_s(sock, bob, kNetwork);
    Session alice_s(sock, alice, kNetwork);

    tier::app::AppFrame text;
    text.type = tier::app::AppType::text;
    text.flags = tier::app::kFlagWantsReceipt;
    text.msg_id = tier::client::new_msg_id();
    const std::string body = "hello bob";
    text.payload.assign(body.begin(), body.end());

    check(alice_s.send(bob.public_key(), tier::msg::Suite::hybrid, text) ==
              Session::SendStatus::sent,
          "alice sent bob a sealed message");

    check(bob_s.subscribe(), "bob subscribed");
    const auto in = bob_s.next(3000);
    check(in.has_value(), "bob received a message");
    if (in) {
      check(in->sender == alice.public_key(), "sender authenticated as alice");
      check(in->suite == tier::msg::Suite::hybrid, "suite preserved");
      check(in->frame.type == tier::app::AppType::text &&
                in->frame.msg_id == text.msg_id &&
                std::string(in->frame.payload.begin(), in->frame.payload.end()) ==
                    body,
            "text frame intact");
      check(bob_s.send_receipt(*in), "bob sent a receipt");
      check(bob_s.ack(in->mail_id), "bob acked");
    }

    check(alice_s.subscribe(), "alice subscribed");
    const auto receipt = alice_s.next(3000);
    check(receipt && receipt->frame.type == tier::app::AppType::delivery_receipt &&
              receipt->sender == bob.public_key() &&
              std::vector<std::uint8_t>(text.msg_id.begin(), text.msg_id.end()) ==
                  receipt->frame.payload,
          "alice got bob's receipt for her message");
    if (receipt) {
      (void)alice_s.ack(receipt->mail_id);
    }

    // A recipient that never registered is unknown, nothing is sent.
    check(alice_s.send(carol.public_key(), tier::msg::Suite::classical, text) ==
              Session::SendStatus::unknown_recipient,
          "unregistered recipient reported unknown");

    // Dave registers on another network: his record does not verify for us.
    {
      Session dave_s(sock, dave, "some-other-network");
      check(alice_s.send(dave.public_key(), tier::msg::Suite::classical, text) ==
                Session::SendStatus::unknown_recipient,
            "record signed for another network rejected");
    }

    // Carol pushes raw garbage at Bob through the gateway: Bob drops it.
    {
      tier::client::GatewayClient raw;
      std::string err;
      check(raw.connect(sock, err) && raw.authenticate(carol, 3000, err),
            "carol raw client authenticated");
      tier::gateway::SendSealed junk;
      std::copy(bob.public_key().begin(), bob.public_key().end(),
                junk.recipient.begin());
      junk.sealed = {1, 2, 3, 4, 5};
      check(raw.send(junk), "carol sent garbage");
      const auto none = bob_s.next(500);
      check(!none.has_value(), "garbage is not surfaced as a message");
      check(bob_s.dropped() == 1, "garbage counted as dropped");
    }
  } catch (const std::exception& e) {
    std::fprintf(stderr, "FAIL: session threw: %s\n", e.what());
    ++g_failures;
  }
}

// A module state larger than one reply is read in chunks and stitched, and a
// state that changes between chunks (its seq moved) is read again from the
// start, so the client never mixes two states. The fake committee below
// serves the state of `seq` in 56 KiB chunks, the way TransferProxy does.
std::vector<std::uint8_t> fake_state(std::uint64_t seq) {
  std::vector<std::uint8_t> st(200000 + seq);
  for (std::size_t i = 0; i < st.size(); ++i) {
    st[i] = static_cast<std::uint8_t>((i * 31U) + seq);
  }
  return st;
}

void test_module_state_chunks(const std::string& sock, const std::string& mbox) {
  constexpr std::size_t kChunk = std::size_t{56} * 1024;
  std::atomic<int> calls{0};
  std::atomic<int> mode{0};  // 0: seq moves once; 1: refuses; 2: always moves
  GatewayThread gateway(sock, mbox, [&](tier::node::GatewayServer& gw) {
    gw.on_module_query([&](const tier::gateway::Pubkey&, std::uint32_t offset,
                           const tier::node::GatewayServer::ModuleStateDone& done) {
      const int n = ++calls;
      if (mode.load() == 1) {
        const std::string why = "no replica answered";
        done(false, 0, 0, std::vector<std::uint8_t>(why.begin(), why.end()));
        return;
      }
      // Mode 0: the first chunk comes from seq 7, every later one from seq 8.
      std::uint64_t seq = n == 1 ? 7U : 8U;
      if (mode.load() == 2) {
        seq = static_cast<std::uint64_t>(n);
      }
      const auto st = fake_state(seq);
      std::vector<std::uint8_t> chunk;
      if (offset < st.size()) {
        const std::size_t len = std::min(kChunk, st.size() - offset);
        const auto from = st.begin() + static_cast<std::ptrdiff_t>(offset);
        chunk.assign(from, from + static_cast<std::ptrdiff_t>(len));
      }
      done(true, seq, static_cast<std::uint32_t>(st.size()), std::move(chunk));
    });
  });
  tier::crypto::Digest256 mda{};
  mda.fill(0x4D);

  std::string err;
  auto r = tier::client::query_module_anonymous(sock, mda, err, 3000);
  check(r && r->ok, "chunked state read");
  check(r && r->seq == 8 && r->state == fake_state(8),
        "a state that moved mid-read is read again at one seq");
  // The seq 7 chunk, the seq 8 chunk that shows the move, then the 4 chunks
  // of the seq 8 state (200008 bytes).
  check(calls.load() == 6, "the read restarted once");

  try {
    const auto me = tier::crypto::NodeIdentity::generate();
    Session s(sock, me, kNetwork);
    calls = 1;  // past the seq 7 answer: every chunk is from seq 8
    const auto r2 = s.query_module(mda, 3000);
    check(r2 && r2->ok && r2->seq == 8 && r2->state == fake_state(8),
          "a session reads the chunked state");

    mode = 1;
    const auto refused = s.query_module(mda, 3000);
    check(refused && !refused->ok &&
              std::string(refused->state.begin(), refused->state.end()) ==
                  "no replica answered",
          "a refusal is passed on as text");

    mode = 2;
    calls = 0;
    const auto moving = s.query_module(mda, 3000);
    check(moving && !moving->ok, "a state that never settles fails");
    check(calls.load() == 2 * tier::client::kModuleStateAttempts,
          "the read gives up after kModuleStateAttempts restarts");
  } catch (const std::exception& e) {
    std::fprintf(stderr, "FAIL: session threw: %s\n", e.what());
    ++g_failures;
  }
}

}  // namespace

int main() {
  const auto base = fs::temp_directory_path() / "tier_client_test";
  fs::remove_all(base);
  fs::create_directories(base);

  test_hex_and_envelope();
  test_keyring((base / "keystore").string());
  test_messaging((base / "gw.sock").string(), (base / "mailbox.db").string());
  test_module_state_chunks((base / "gw2.sock").string(),
                           (base / "mailbox2.db").string());

  fs::remove_all(base);
  if (g_failures == 0) {
    std::puts("tier_client: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
