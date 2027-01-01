// apps/node GatewayServer: the challenge-response handshake authenticates a
// client by key possession; a sealed message routes to an attached+subscribed
// recipient and queues in the mailbox for an offline one; the node never looks
// inside the sealed blob. A bad challenge signature is refused, and so is a
// signature over the raw nonce (the client must sign auth_digest(nonce)).
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <thread>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "gateway_server.hpp"
#include "mailbox.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/gateway/protocol.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using Byte = std::uint8_t;
using namespace tier::gateway;

int dial(const std::string& path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  timeval tv{};
  tv.tv_usec = 200000;  // 200ms recv timeout so a missing reply fails fast
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return fd;
}

void send_msg(int fd, const Message& m) {
  const auto body = encode(m);
  const auto n = static_cast<std::uint32_t>(body.size());
  std::vector<Byte> frame = {static_cast<Byte>((n >> 24) & 0xFF),
                             static_cast<Byte>((n >> 16) & 0xFF),
                             static_cast<Byte>((n >> 8) & 0xFF),
                             static_cast<Byte>(n & 0xFF)};
  frame.insert(frame.end(), body.begin(), body.end());
  std::size_t off = 0;
  while (off < frame.size()) {
    const ssize_t w = ::send(fd, frame.data() + off, frame.size() - off, 0);
    if (w <= 0) {
      return;
    }
    off += static_cast<std::size_t>(w);
  }
}

bool read_exact(int fd, Byte* p, std::size_t n) {
  std::size_t off = 0;
  while (off < n) {
    const ssize_t r = ::recv(fd, p + off, n - off, 0);
    if (r <= 0) {
      return false;
    }
    off += static_cast<std::size_t>(r);
  }
  return true;
}

// Pump the server, then read one framed message from the client (nullopt on
// timeout).
std::optional<Message> recv_msg(tier::node::GatewayServer& gw, int fd) {
  for (int i = 0; i < 20; ++i) {
    gw.poll();
  }
  std::array<Byte, 4> len{};
  if (!read_exact(fd, len.data(), 4)) {
    return std::nullopt;
  }
  const std::uint32_t n = (static_cast<std::uint32_t>(len[0]) << 24) |
                          (static_cast<std::uint32_t>(len[1]) << 16) |
                          (static_cast<std::uint32_t>(len[2]) << 8) |
                          static_cast<std::uint32_t>(len[3]);
  std::vector<Byte> body(n);
  if (n != 0 && !read_exact(fd, body.data(), n)) {
    return std::nullopt;
  }
  return decode(body);
}

enum class SigMode : std::uint8_t { kGood, kCorrupt, kRawNonce };

// Full handshake: returns true if the identity authenticated.
bool handshake(tier::node::GatewayServer& gw, int fd,
               const tier::crypto::NodeIdentity& id,
               SigMode mode = SigMode::kGood) {
  Pubkey pk{};
  std::copy(id.public_key().begin(), id.public_key().end(), pk.begin());
  send_msg(fd, Hello{pk});
  const auto ch = recv_msg(gw, fd);
  if (!ch || !std::holds_alternative<Challenge>(*ch)) {
    return false;
  }
  const auto& nonce = std::get<Challenge>(*ch).nonce;
  const auto digest = tier::gateway::auth_digest(nonce);
  const auto raw =
      mode == SigMode::kRawNonce
          ? id.signer().sign(tier::crypto::ByteSpan(nonce.data(), nonce.size()))
          : id.signer().sign(tier::crypto::ByteSpan(digest.data(), digest.size()));
  Signature sig{};
  std::copy(raw.begin(), raw.end(), sig.begin());
  if (mode == SigMode::kCorrupt) {
    sig[0] ^= 0xFF;
  }
  send_msg(fd, Auth{sig});
  const auto res = recv_msg(gw, fd);
  return res && std::holds_alternative<AuthOk>(*res);
}

void run(const std::string& sock, const std::string& mbox) {
  tier::node::GatewayServer gw(sock, mbox);

  const auto alice = tier::crypto::NodeIdentity::generate();
  const auto bob = tier::crypto::NodeIdentity::generate();
  const auto carol = tier::crypto::NodeIdentity::generate();

  Pubkey alice_pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(),
            alice_pk.begin());
  Pubkey carol_pk{};
  std::copy(carol.public_key().begin(), carol.public_key().end(),
            carol_pk.begin());

  // Bad signature is refused.
  {
    const int bad = dial(sock);
    check(bad >= 0, "bad client connected");
    check(!handshake(gw, bad, alice, SigMode::kCorrupt),
          "corrupt challenge signature refused");
    ::close(bad);
    for (int i = 0; i < 5; ++i) gw.poll();
  }

  // A signature over the raw nonce is refused: tierd must never be able to
  // obtain a bare signature over 32 bytes it chose (such as a tx_hash).
  {
    const int raw = dial(sock);
    check(raw >= 0, "raw-nonce client connected");
    check(!handshake(gw, raw, alice, SigMode::kRawNonce),
          "signature over the raw nonce refused");
    ::close(raw);
    for (int i = 0; i < 5; ++i) gw.poll();
  }

  // Alice attaches, authenticates and subscribes.
  const int a = dial(sock);
  check(a >= 0, "alice connected");
  check(handshake(gw, a, alice), "alice authenticated");
  send_msg(a, Subscribe{});
  for (int i = 0; i < 5; ++i) gw.poll();

  // Bob attaches, authenticates, and sends Alice a sealed blob.
  const int b = dial(sock);
  check(b >= 0, "bob connected");
  check(handshake(gw, b, bob), "bob authenticated");

  const std::vector<Byte> sealed = {0xAA, 0xBB, 0xCC, 0xDD};
  {
    SendSealed ss;
    ss.recipient = alice_pk;
    ss.sealed = sealed;
    send_msg(b, ss);
  }

  // Alice (online + subscribed) receives it verbatim.
  {
    const auto got = recv_msg(gw, a);
    check(got && std::holds_alternative<Deliver>(*got),
          "alice received a Deliver");
    if (got && std::holds_alternative<Deliver>(*got)) {
      const auto& d = std::get<Deliver>(*got);
      check(d.sealed == sealed, "sealed blob delivered byte-for-byte");
      send_msg(a, Ack{d.id});  // ack dequeues it
      for (int i = 0; i < 5; ++i) gw.poll();
    }
  }

  // Offline recipient: Bob sends to Carol (not attached) -> queued.
  {
    SendSealed ss;
    ss.recipient = carol_pk;
    ss.sealed = {0x01, 0x02};
    send_msg(b, ss);
    for (int i = 0; i < 5; ++i) gw.poll();
  }
  // Carol attaches later and gets the queued message on subscribe.
  {
    const int c = dial(sock);
    check(c >= 0, "carol connected");
    check(handshake(gw, c, carol), "carol authenticated");
    send_msg(c, Subscribe{});
    const auto got = recv_msg(gw, c);
    check(got && std::holds_alternative<Deliver>(*got),
          "carol received the queued message after subscribe");
    if (got && std::holds_alternative<Deliver>(*got)) {
      check(std::get<Deliver>(*got).sealed == std::vector<Byte>({0x01, 0x02}),
            "queued sealed blob intact");
    }
    ::close(c);
  }

  // Lookup: Alice publishes a record; Bob finds it, an unknown key is not found,
  // and an unauthenticated connection is refused.
  {
    Register r;
    r.record = {0x10, 0x20, 0x30};
    send_msg(a, r);
    for (int i = 0; i < 5; ++i) gw.poll();

    send_msg(b, Lookup{alice_pk});
    const auto got = recv_msg(gw, b);
    check(got && std::holds_alternative<LookupResult>(*got),
          "lookup answered with a result");
    if (got && std::holds_alternative<LookupResult>(*got)) {
      const auto& lr = std::get<LookupResult>(*got);
      check(lr.found && lr.pubkey == alice_pk && lr.record == r.record,
            "published record found verbatim");
    }

    Pubkey nobody{};
    nobody.fill(0x5A);
    send_msg(b, Lookup{nobody});
    const auto miss = recv_msg(gw, b);
    check(miss && std::holds_alternative<LookupResult>(*miss) &&
              !std::get<LookupResult>(*miss).found,
          "unknown pubkey not found");

    const int anon = dial(sock);
    check(anon >= 0, "anonymous client connected");
    send_msg(anon, Lookup{alice_pk});
    const auto refused = recv_msg(gw, anon);
    check(refused && std::holds_alternative<Error>(*refused),
          "lookup before auth refused");
    ::close(anon);
    check(gw.local_clients().size() == 1 && gw.local_clients()[0] == alice_pk,
          "alice is a local client after Register");
  }

  // Submit with no injected proxy -> an error result, not a crash.
  {
    SubmitTransfer st;
    st.transfer = {1, 2, 3};
    send_msg(b, st);
    const auto got = recv_msg(gw, b);
    check(got && std::holds_alternative<SubmitResult>(*got),
          "submit answered with a result");
    if (got && std::holds_alternative<SubmitResult>(*got)) {
      check(!std::get<SubmitResult>(*got).ok, "submit without proxy is not ok");
    }
  }

  ::close(a);
  ::close(b);
  for (int i = 0; i < 5; ++i) gw.poll();
}

// A restarted server still knows clients that registered before the restart,
// and still answers Lookup for them (records live in the mailbox).
void run_restart(const std::string& sock, const std::string& mbox) {
  const auto alice = tier::crypto::NodeIdentity::generate();
  const auto bob = tier::crypto::NodeIdentity::generate();
  Pubkey alice_pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(),
            alice_pk.begin());
  const std::vector<Byte> record = {0x42, 0x43};
  {
    tier::node::GatewayServer gw(sock, mbox);
    const int a = dial(sock);
    check(handshake(gw, a, alice), "alice authenticated (pre-restart)");
    Register r;
    r.record = record;
    send_msg(a, r);
    for (int i = 0; i < 5; ++i) gw.poll();
    ::close(a);
    for (int i = 0; i < 5; ++i) gw.poll();
  }
  std::filesystem::remove(sock);
  {
    tier::node::GatewayServer gw(sock, mbox);
    check(gw.local_clients().size() == 1 && gw.local_clients()[0] == alice_pk,
          "registered client restored after restart");
    const int b = dial(sock);
    check(handshake(gw, b, bob), "bob authenticated (post-restart)");
    send_msg(b, Lookup{alice_pk});
    const auto got = recv_msg(gw, b);
    check(got && std::holds_alternative<LookupResult>(*got) &&
              std::get<LookupResult>(*got).found &&
              std::get<LookupResult>(*got).record == record,
          "record of an offline client found after restart");
    ::close(b);
    for (int i = 0; i < 5; ++i) gw.poll();
  }
}

// The submit proxy answers asynchronously: the result reaches the client when
// the proxy calls `done`, not when the request was read; a result for a client
// that disconnected meanwhile is dropped without harm.
void run_submit(const std::string& sock, const std::string& mbox) {
  std::vector<tier::node::GatewayServer::SubmitDone> pending;
  std::vector<std::vector<Byte>> seen;
  tier::node::GatewayServer gw(
      sock, mbox,
      [&](bool is_transfer, std::span<const Byte> blob,
          tier::node::GatewayServer::SubmitDone done) {
        check(is_transfer, "transfer submit flagged as transfer");
        seen.emplace_back(blob.begin(), blob.end());
        pending.push_back(std::move(done));
      });
  const auto alice = tier::crypto::NodeIdentity::generate();
  const int a = dial(sock);
  check(handshake(gw, a, alice), "alice authenticated (submit)");

  SubmitTransfer st;
  st.transfer = {5, 6, 7};
  send_msg(a, st);
  const auto early = recv_msg(gw, a);
  check(!early.has_value(), "no result before the proxy finishes");
  check(pending.size() == 1 && seen.size() == 1 && seen[0] == st.transfer,
        "proxy got the submitted bytes");
  if (pending.size() == 1) {
    pending[0](true, {0xC0, 0xDE});
  }
  const auto got = recv_msg(gw, a);
  check(got && std::holds_alternative<SubmitResult>(*got) &&
            std::get<SubmitResult>(*got).ok &&
            std::get<SubmitResult>(*got).detail == std::vector<Byte>({0xC0, 0xDE}),
        "deferred result delivered to the client");

  // A second submit whose client leaves before the proxy answers.
  send_msg(a, st);
  for (int i = 0; i < 5; ++i) gw.poll();
  ::close(a);
  for (int i = 0; i < 5; ++i) gw.poll();
  check(pending.size() == 2, "second submit reached the proxy");
  if (pending.size() == 2) {
    pending[1](false, {});  // must not crash or reach anyone
  }
  for (int i = 0; i < 5; ++i) gw.poll();
}

// Registry requests from one local user: a third of what a replica takes from
// this node, free ones and signed ones apart; past it the client is told to
// try again and nothing reaches the proxy.
void run_registry_share(const std::string& sock, const std::string& mbox) {
  std::size_t forwarded = 0;
  tier::node::GatewayServer gw(
      sock, mbox,
      [&](bool, std::span<const Byte>, tier::node::GatewayServer::SubmitDone done) {
        ++forwarded;
        done(true, {});
      });
  const auto alice = tier::crypto::NodeIdentity::generate();
  const int a = dial(sock);
  check(handshake(gw, a, alice), "registry share: authenticated");
  const auto submit = [&](Byte op) {
    SubmitShardEnvelope env;
    env.frame = {0, 2, op, 9, 9};
    send_msg(a, env);
    const auto r = recv_msg(gw, a);
    return r && std::holds_alternative<SubmitResult>(*r) && std::get<SubmitResult>(*r).ok;
  };
  const auto free_share = static_cast<std::size_t>(
      tier::node::registry_rate::kFreeOpsPerMinute * tier::node::registry_rate::kLocalShare);
  std::size_t ok = 0;
  for (std::size_t i = 0; i < free_share + 5; ++i) {
    ok += submit(tier::node::registry_rate::kOpRegister) ? 1U : 0U;
  }
  check(ok == free_share && forwarded == free_share,
        "registry share: one user's free requests stop at its share");
  check(submit(0x07), "registry share: its signed requests have their own budget");
  ::close(a);
  for (int i = 0; i < 5; ++i) gw.poll();
}

// Delegation and remote lookup: with a node id set, AuthOk is followed by
// NodeInfo; a Delegate reaches the callback and, when accepted, is stored (and
// restored by a new server on the same mailbox); a refused one answers Error.
// A Lookup for a client not registered here goes to the async resolver, and the
// answer reaches the asker when the resolver calls back.
void run_delegate(const std::string& sock, const std::string& mbox) {
  Pubkey node_id{};
  node_id.fill(0x5A);
  const auto alice = tier::crypto::NodeIdentity::generate();
  Pubkey alice_pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(),
            alice_pk.begin());
  Pubkey remote{};
  remote.fill(0x33);
  {
    std::vector<tier::node::GatewayServer::LookupDone> lookups;
    tier::node::GatewayServer gw(
        sock, mbox, {}, {}, {},
        [&](const Pubkey& pk, tier::node::GatewayServer::LookupDone done) {
          check(pk == remote, "resolver asked for the remote client");
          lookups.push_back(std::move(done));
        });
    gw.set_node_id(node_id);
    int calls = 0;
    gw.on_delegate([&](const Pubkey& pk, std::span<const Byte> cred) {
      ++calls;
      check(pk == alice_pk, "delegate callback gets the session pubkey");
      return !cred.empty() && cred[0] == 0x01;  // accept only "good" blobs
    });

    const int a = dial(sock);
    check(handshake(gw, a, alice), "alice authenticated (delegate)");
    const auto info = recv_msg(gw, a);
    check(info && std::holds_alternative<NodeInfo>(*info) &&
              std::get<NodeInfo>(*info).node_id == node_id,
          "NodeInfo with the node id follows AuthOk");

    send_msg(a, Delegate{{0x02, 0x02}});
    const auto refused = recv_msg(gw, a);
    check(refused && std::holds_alternative<Error>(*refused),
          "refused delegation answered with Error");
    send_msg(a, Delegate{{0x01, 0x07}});
    for (int i = 0; i < 20; ++i) gw.poll();
    check(calls == 2, "both delegations reached the callback");
    const auto stored = gw.delegations();
    check(stored.size() == 1 && stored[0].pubkey == alice_pk &&
              stored[0].credential == std::vector<Byte>({0x01, 0x07}),
          "only the accepted delegation is stored");

    send_msg(a, Lookup{remote});
    const auto early = recv_msg(gw, a);
    check(!early.has_value(), "no lookup answer before the resolver");
    check(lookups.size() == 1, "lookup handed to the resolver");
    if (lookups.size() == 1) {
      lookups[0](std::vector<Byte>{9, 8, 7});
    }
    const auto ans = recv_msg(gw, a);
    check(ans && std::holds_alternative<LookupResult>(*ans) &&
              std::get<LookupResult>(*ans).pubkey == remote &&
              std::get<LookupResult>(*ans).found &&
              std::get<LookupResult>(*ans).record == std::vector<Byte>({9, 8, 7}),
          "resolver answer delivered to the asker");
    ::close(a);
    for (int i = 0; i < 5; ++i) gw.poll();
  }
  {
    tier::node::GatewayServer gw(sock, mbox);
    const auto stored = gw.delegations();
    check(stored.size() == 1 && stored[0].pubkey == alice_pk,
          "delegation survives a restart");
  }
}

// One identity, two sessions: a subscribed receiver and a short-lived second
// session (e.g. `tier messenger send` while `tier messenger recv --follow` runs). Mail must
// keep reaching the receiver while the second session is open and after it
// closes.
void run_two_sessions(const std::string& sock, const std::string& mbox) {
  tier::node::GatewayServer gw(sock, mbox);
  const auto alice = tier::crypto::NodeIdentity::generate();
  const auto bob = tier::crypto::NodeIdentity::generate();
  Pubkey alice_pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(),
            alice_pk.begin());

  const int recv_fd = dial(sock);
  check(handshake(gw, recv_fd, alice), "alice receiver authenticated");
  send_msg(recv_fd, Subscribe{});
  for (int i = 0; i < 10; ++i) gw.poll();

  const int extra_fd = dial(sock);
  check(handshake(gw, extra_fd, alice), "alice second session authenticated");

  const int bob_fd = dial(sock);
  check(handshake(gw, bob_fd, bob), "bob authenticated (two sessions)");

  SendSealed m1;
  m1.recipient = alice_pk;
  m1.sealed = {0xA1};
  send_msg(bob_fd, m1);
  const auto d1 = recv_msg(gw, recv_fd);
  check(d1 && std::holds_alternative<Deliver>(*d1) &&
            std::get<Deliver>(*d1).sealed == m1.sealed,
        "receiver gets mail while a second session is open");
  if (d1 && std::holds_alternative<Deliver>(*d1)) {
    send_msg(recv_fd, Ack{std::get<Deliver>(*d1).id});
  }

  ::close(extra_fd);
  for (int i = 0; i < 10; ++i) gw.poll();

  SendSealed m2;
  m2.recipient = alice_pk;
  m2.sealed = {0xA2};
  send_msg(bob_fd, m2);
  const auto d2 = recv_msg(gw, recv_fd);
  check(d2 && std::holds_alternative<Deliver>(*d2) &&
            std::get<Deliver>(*d2).sealed == m2.sealed,
        "receiver still gets mail after the second session closed");
  ::close(recv_fd);
  ::close(bob_fd);
  for (int i = 0; i < 5; ++i) gw.poll();
}

// Poll the server and read whatever the client gets, frame by frame, until
// nothing more comes for a while (big frames need the server polled meanwhile).
std::vector<Message> drain(tier::node::GatewayServer& gw, int fd) {
  std::vector<Message> out;
  std::vector<Byte> in;
  std::vector<Byte> buf(std::size_t{1} << 16);
  for (int idle = 0; idle < 50;) {
    gw.poll();
    bool got = false;
    for (;;) {
      const ssize_t n = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
      if (n <= 0) {
        break;
      }
      in.insert(in.end(), buf.begin(), buf.begin() + n);
      got = true;
    }
    std::size_t off = 0;
    while (in.size() - off >= 4) {
      const std::uint32_t len = (static_cast<std::uint32_t>(in[off]) << 24) |
                                (static_cast<std::uint32_t>(in[off + 1]) << 16) |
                                (static_cast<std::uint32_t>(in[off + 2]) << 8) |
                                static_cast<std::uint32_t>(in[off + 3]);
      if (in.size() - off - 4 < len) {
        break;
      }
      const auto m = decode(std::span<const Byte>(in.data() + off + 4, len));
      if (m) {
        out.push_back(*m);
      }
      off += 4 + len;
    }
    in.erase(in.begin(), in.begin() + static_cast<std::ptrdiff_t>(off));
    if (got) {
      idle = 0;
    } else {
      ++idle;
      ::usleep(1000);
    }
  }
  return out;
}

std::size_t delivers(const std::vector<Message>& ms) {
  std::size_t n = 0;
  for (const auto& m : ms) {
    if (std::holds_alternative<Deliver>(m)) {
      ++n;
    }
  }
  return n;
}

// Queued mail goes out once per session: a repeated Subscribe does not queue it
// again, and a new message is sent alone, not with everything still unacked. A
// backlog larger than a connection may hold (GatewayListener::kMaxQueued) comes
// whole, in order, to a client that reads.
void run_backlog(const std::string& sock, const std::string& mbox) {
  tier::node::GatewayServer gw(sock, mbox);
  const auto carol = tier::crypto::NodeIdentity::generate();
  Pubkey carol_pk{};
  std::copy(carol.public_key().begin(), carol.public_key().end(), carol_pk.begin());
  const std::vector<std::vector<Byte>> small = {{0x01}, {0x02}, {0x03}};
  for (const auto& m : small) {
    gw.accept_incoming(carol_pk, m);
  }
  const int c = dial(sock);
  check(handshake(gw, c, carol), "backlog: carol authenticated");
  // A client of this node (as every tier client registers on connect): its
  // queue outlives its connection.
  {
    Register r;
    r.record = {0x61};
    send_msg(c, r);
  }
  send_msg(c, Subscribe{});
  send_msg(c, Subscribe{});
  send_msg(c, Subscribe{});
  const auto first = drain(gw, c);
  check(delivers(first) == small.size(),
        "backlog: queued mail sent once despite repeated Subscribe");
  gw.accept_incoming(carol_pk, std::vector<Byte>{0x04});
  const auto next = drain(gw, c);
  check(delivers(next) == 1 && next.size() == 1 &&
            std::holds_alternative<Deliver>(next[0]) &&
            std::get<Deliver>(next[0]).sealed == std::vector<Byte>{0x04},
        "backlog: a new message is sent alone");
  ::close(c);
  for (int i = 0; i < 5; ++i) gw.poll();

  // A fresh session gets again everything not acked.
  const int c2 = dial(sock);
  check(handshake(gw, c2, carol), "backlog: carol reconnected");
  send_msg(c2, Subscribe{});
  check(delivers(drain(gw, c2)) == small.size() + 1,
        "backlog: a new session gets all unacked mail again");
  ::close(c2);
  for (int i = 0; i < 5; ++i) gw.poll();

  // Dave: 20 messages of almost 1 MiB, more than a connection may hold.
  const auto dave = tier::crypto::NodeIdentity::generate();
  Pubkey dave_pk{};
  std::copy(dave.public_key().begin(), dave.public_key().end(), dave_pk.begin());
  const std::size_t big_n = 20;
  for (std::size_t i = 0; i < big_n; ++i) {
    std::vector<Byte> m((std::size_t{1} << 20) - 2048, static_cast<Byte>(i));
    gw.accept_incoming(dave_pk, m);
  }
  const int d = dial(sock);
  check(handshake(gw, d, dave), "backlog: dave authenticated");
  send_msg(d, Subscribe{});
  const auto got = drain(gw, d);
  bool in_order = delivers(got) == big_n;
  std::size_t k = 0;
  for (const auto& m : got) {
    if (std::holds_alternative<Deliver>(m)) {
      in_order = in_order && std::get<Deliver>(m).sealed.front() == static_cast<Byte>(k++);
    }
  }
  check(in_order, "backlog: a 20 MiB backlog arrives whole and in order");
  check(gw.session_count() == 1, "backlog: the reading client stays connected");
  ::close(d);
  for (int i = 0; i < 5; ++i) gw.poll();
}

// The [mailbox] limits at the gateway: a SendSealed into a full mailbox is
// answered with an Error (the client then leaves it with the keepers), and a
// Register past max_clients is refused and does not make a local client.
void run_limits(const std::string& sock, const std::string& mbox) {
  tier::node::GatewayServer gw(sock, mbox);
  tier::node::MailboxLimits lim;
  lim.max_messages = 1;
  lim.max_clients = 1;
  gw.set_mailbox_limits(lim);
  check(gw.mailbox_limits().max_messages == 1, "limits: set on the server");

  const auto alice = tier::crypto::NodeIdentity::generate();
  const auto bob = tier::crypto::NodeIdentity::generate();
  Pubkey alice_pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(), alice_pk.begin());

  const int a = dial(sock);
  check(a >= 0 && handshake(gw, a, alice), "limits: alice authenticated");
  const int b = dial(sock);
  check(b >= 0 && handshake(gw, b, bob), "limits: bob authenticated");

  Register r;
  r.record = {0x01};
  send_msg(a, r);
  for (int i = 0; i < 5; ++i) gw.poll();
  check(gw.local_clients().size() == 1, "limits: alice registered");

  // Bob is the second client of a node that keeps one: refused.
  send_msg(b, r);
  const auto full = recv_msg(gw, b);
  check(full && std::holds_alternative<Error>(*full), "limits: a second Register refused");
  check(gw.local_clients().size() == 1 && gw.local_clients()[0] == alice_pk,
        "limits: the refused client is not local");

  // Alice (offline for delivery: not subscribed) takes one message, not two.
  SendSealed ss;
  ss.recipient = alice_pk;
  ss.sealed = {0xAB};
  send_msg(b, ss);
  for (int i = 0; i < 5; ++i) gw.poll();
  send_msg(b, ss);
  const auto refused = recv_msg(gw, b);
  check(refused && std::holds_alternative<Error>(*refused),
        "limits: a SendSealed into a full mailbox answered with Error");

  // The one queued message is what she gets.
  send_msg(a, Subscribe{});
  const auto got = recv_msg(gw, a);
  check(got && std::holds_alternative<Deliver>(*got) &&
            std::get<Deliver>(*got).sealed == std::vector<Byte>({0xAB}),
        "limits: the queued message delivered");
  ::close(a);
  ::close(b);
  for (int i = 0; i < 5; ++i) gw.poll();
}

// One local user keeps at most a tenth of max_clients records: with 20, the
// third Register from this process's uid is refused, though the node has room.
void run_user_quota(const std::string& sock, const std::string& mbox) {
  tier::node::GatewayServer gw(sock, mbox);
  tier::node::MailboxLimits lim;
  lim.max_clients = 20;
  gw.set_mailbox_limits(lim);
  check(lim.max_clients_per_user() == 2, "user quota: a tenth of max_clients");
  std::vector<int> fds;
  for (std::size_t i = 0; i < 3; ++i) {
    const auto id = tier::crypto::NodeIdentity::generate();
    const int fd = dial(sock);
    check(fd >= 0 && handshake(gw, fd, id), "user quota: client authenticated");
    Register r;
    r.record = {0x01};
    send_msg(fd, r);
    for (int k = 0; k < 5; ++k) gw.poll();
    fds.push_back(fd);
  }
  check(gw.local_clients().size() == 2, "user quota: two records for one local user");
  const auto refused = recv_msg(gw, fds.back());
  check(refused && std::holds_alternative<Error>(*refused),
        "user quota: the third Register of the same local user is refused");
  for (const int fd : fds) {
    ::close(fd);
  }
  for (int i = 0; i < 5; ++i) gw.poll();
}

// A queue for a client that never registered lives only while it is attached:
// its last connection takes it, and a restart drops any left. A registered
// client's queue stays. (Otherwise fresh keys, each attached once, would each
// keep a full queue.)
void run_unregistered_queue(const std::string& sock, const std::string& mbox) {
  const auto alice = tier::crypto::NodeIdentity::generate();  // registers
  const auto bob = tier::crypto::NodeIdentity::generate();    // sends
  const auto dave = tier::crypto::NodeIdentity::generate();   // attached only
  const auto erin = tier::crypto::NodeIdentity::generate();   // never attached
  const auto fay = tier::crypto::NodeIdentity::generate();    // delegates only
  const auto pk = [](const tier::crypto::NodeIdentity& id) {
    Pubkey p{};
    std::copy(id.public_key().begin(), id.public_key().end(), p.begin());
    return p;
  };
  const auto queued = [&](const Pubkey& p) {
    auto store = tier::node::MailboxStore::open(mbox);
    return store ? store->count(std::span<const Byte>(p.data(), p.size())) : 999;
  };
  const auto send_to = [](int fd, const Pubkey& to) {
    SendSealed ss;
    ss.recipient = to;
    ss.sealed = {0x01, 0x02, 0x03};
    send_msg(fd, ss);
  };
  {
    tier::node::GatewayServer gw(sock, mbox);
    gw.on_delegate([](const Pubkey&, std::span<const Byte>) { return true; });
    const int f = dial(sock);
    check(handshake(gw, f, fay), "unregistered: fay authenticated");
    send_msg(f, Delegate{{0x01}});
    const int a = dial(sock);
    check(handshake(gw, a, alice), "unregistered: alice authenticated");
    Register r;
    r.record = {0x51};
    send_msg(a, r);
    const int d = dial(sock);
    check(handshake(gw, d, dave), "unregistered: dave authenticated");
    const int b = dial(sock);
    check(handshake(gw, b, bob), "unregistered: bob authenticated");
    send_to(b, pk(alice));
    send_to(b, pk(dave));
    send_to(b, pk(erin));
    send_to(b, pk(fay));
    for (int i = 0; i < 10; ++i) gw.poll();
    check(queued(pk(alice)) == 1 && queued(pk(dave)) == 1 && queued(pk(erin)) == 1,
          "unregistered: each recipient has its message queued");
    ::close(d);
    for (int i = 0; i < 10; ++i) gw.poll();
    check(queued(pk(dave)) == 0, "unregistered: the queue goes with its last connection");
    ::close(a);
    for (int i = 0; i < 10; ++i) gw.poll();
    check(queued(pk(alice)) == 1, "unregistered: a registered client's queue stays");
    ::close(f);
    for (int i = 0; i < 10; ++i) gw.poll();
    check(queued(pk(fay)) == 1, "unregistered: a delegated client's queue stays");
    ::close(b);
    for (int i = 0; i < 10; ++i) gw.poll();
  }
  std::filesystem::remove(sock);
  {
    tier::node::GatewayServer gw(sock, mbox);
    check(queued(pk(erin)) == 0, "unregistered: a restart drops a queue nobody registered");
    check(queued(pk(alice)) == 1 && queued(pk(fay)) == 1,
          "unregistered: and keeps the queues of registered and delegated clients");
  }
}

// Whether the server closed `fd` (EOF; nothing pending is read past).
bool closed_by_server(int fd) {
  Byte b = 0;
  return ::recv(fd, &b, 1, MSG_DONTWAIT) == 0;
}

// A new Hello on an authenticated connection starts over, under the auth
// timeout again: a client that never answers the new challenge is dropped.
void run_rehello(const std::string& sock, const std::string& mbox) {
  tier::node::GatewayServer gw(sock, mbox);
  gw.set_auth_timeout(std::chrono::milliseconds(200));
  const auto alice = tier::crypto::NodeIdentity::generate();
  const int fd = dial(sock);
  check(fd >= 0 && handshake(gw, fd, alice), "rehello: authenticated");
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  for (int i = 0; i < 20; ++i) gw.poll();
  check(!closed_by_server(fd), "rehello: an authenticated client outlives the auth timeout");
  Pubkey pk{};
  std::copy(alice.public_key().begin(), alice.public_key().end(), pk.begin());
  send_msg(fd, Hello{pk});
  const auto ch = recv_msg(gw, fd);
  check(ch && std::holds_alternative<Challenge>(*ch), "rehello: a new challenge");
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  for (int i = 0; i < 20; ++i) gw.poll();
  check(closed_by_server(fd), "rehello: unanswered, the connection is dropped after the timeout");
  ::close(fd);
}

void cleanup(const std::string& sock, const std::string& mbox) {
  std::filesystem::remove(sock);
  std::filesystem::remove(mbox);
  std::filesystem::remove(mbox + "-wal");
  std::filesystem::remove(mbox + "-shm");
}

}  // namespace

int main() {
  const auto dir = std::filesystem::temp_directory_path();
  const std::string sock = (dir / "tier_gws_test.sock").string();
  const std::string mbox = (dir / "tier_gws_test_mb.db").string();
  cleanup(sock, mbox);
  run(sock, mbox);
  cleanup(sock, mbox);
  run_restart(sock, mbox);
  cleanup(sock, mbox);
  run_submit(sock, mbox);
  cleanup(sock, mbox);
  run_delegate(sock, mbox);
  cleanup(sock, mbox);
  run_two_sessions(sock, mbox);
  cleanup(sock, mbox);
  run_backlog(sock, mbox);
  cleanup(sock, mbox);
  run_limits(sock, mbox);
  cleanup(sock, mbox);
  run_user_quota(sock, mbox);
  cleanup(sock, mbox);
  run_unregistered_queue(sock, mbox);
  cleanup(sock, mbox);
  run_rehello(sock, mbox);
  cleanup(sock, mbox);
  run_registry_share(sock, mbox);
  cleanup(sock, mbox);
  if (g_failures == 0) {
    std::puts("gateway_server: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
