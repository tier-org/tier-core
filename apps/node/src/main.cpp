#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <functional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "tier/app/dispatcher.hpp"
#include "tier/app/frame.hpp"
#include "tier/app/handler.hpp"
#include "tier/core/admin.hpp"
#include "tier/core/genesis_path.hpp"
#include "tier/core/membership.hpp"
#include "tier/core/seeds.hpp"
#include "tier/core/version.hpp"
#include "tier/core/version_range.hpp"
#include "tier/core/witness.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/genesis.hpp"
#include "tier/ledger/genesis_json.hpp"
#include "tier/ledger/lmdb_coin_store.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/msg/registration.hpp"
#include "tier/msg/sealed.hpp"
#include "tier/net/admin_listener.hpp"
#include "tier/net/endpoint.hpp"
#include "tier/net/http_listener.hpp"
#include "tier/net/node.hpp"
#include "tier/net/subscriber_hub.hpp"

#include "config.hpp"
#include "gateway_server.hpp"
#include "transfer_proxy.hpp"
#include "roles.hpp"
#include "keeper_service.hpp"
#include "shard_service.hpp"
#include "witness_json.hpp"

namespace {

std::atomic<bool> g_stop{false};

void on_stop_signal(int /*sig*/) { g_stop.store(true); }

// SIGINT/SIGTERM end the main loop, so tierd closes its connections with a
// CONNECTION_CLOSE (peers stop sending to it at once, instead of writing into
// a dead connection until its idle timeout) and its stores close cleanly. No
// SA_RESTART: the loop's epoll_wait returns EINTR and the loop re-checks.
void install_stop_handlers() {
  struct sigaction sa{};
  sa.sa_handler = on_stop_signal;
  ::sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);
}

std::string join_addresses(const std::vector<std::string>& addresses) {
  std::string out;
  for (const std::string& addr : addresses) {
    if (!out.empty()) {
      out += ',';
    }
    out += addr;
  }
  return out;
}

// role_name, format_roles, parse_roles and the preset/roles precedence live in
// roles.hpp (free of I/O, unit-tested); used here as tier::node::...

// Where the node's long-term Ed25519 seed lives. Override with TIER_ID_FILE
// (e.g. /etc/tier-network/id or /var/lib/tier/id for a system daemon);
// otherwise a non-root XDG state path is used.
std::string resolve_id_path() {
  if (const char* const env = std::getenv("TIER_ID_FILE"); env != nullptr) {
    return env;
  }
  if (const char* const xdg = std::getenv("XDG_STATE_HOME"); xdg != nullptr) {
    return std::string(xdg) + "/tier/node_key";
  }
  if (const char* const home = std::getenv("HOME"); home != nullptr) {
    return std::string(home) + "/.local/state/tier/node_key";
  }
  return "tier_node_key";
}

// Where the local admin/diagnostics socket lives. Overridable with
// TIER_ADMIN_SOCK; the default matches the systemd unit's RuntimeDirectory
// (/run/tierd, created for the service user).
std::string resolve_admin_path() {
  if (const char* const env = std::getenv("TIER_ADMIN_SOCK"); env != nullptr) {
    return env;
  }
  return "/run/tierd/tierd.sock";
}

// Load the operator config file. TIER_CONFIG overrides the default path
// (/etc/tier/tierd.toml). A default path that does not exist is not an error -
// the node then runs on environment variables and baked defaults alone. An
// explicit TIER_CONFIG that cannot be read, or a file that fails to parse, is a
// fatal operator error: returns std::nullopt with `error` set. `found` reports
// whether a file was actually loaded (for logging).
std::optional<tier::node::Config> load_node_config(std::string& error,
                                                   bool& found,
                                                   std::string& path_out) {
  found = false;
  bool explicit_path = false;
  std::string path = "/etc/tier/tierd.toml";
  if (const char* const env = std::getenv("TIER_CONFIG");
      env != nullptr && *env != '\0') {
    path = env;
    explicit_path = true;
  }
  path_out = path;

  std::ifstream in(path, std::ios::binary);
  if (!in) {
    if (explicit_path) {
      error = "cannot open config file " + path;
      return std::nullopt;
    }
    return tier::node::Config{};  // no default file: env/baked only
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  if (in.bad()) {
    error = "cannot read config file " + path;
    return std::nullopt;
  }
  const std::string text = buffer.str();
  std::string parse_error;
  auto cfg = tier::node::parse_config(text, parse_error);
  if (!cfg) {
    error = path + ": " + parse_error;
    return std::nullopt;
  }
  found = true;
  return cfg;
}

// fsync the directory that holds `path` so a freshly created file is durable
// across a crash (the install below is only guaranteed after the directory
// entry is flushed). Returns false on failure with errno set to the cause, so
// the caller can refuse to proceed rather than claim a durable key it does not
// have.
bool fsync_parent_dir(const std::string& path) {
  const std::filesystem::path p(path);
  const std::string dir =
      p.has_parent_path() ? p.parent_path().string() : std::string(".");
  const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  const bool ok = ::fsync(fd) == 0;
  const int saved = errno;  // close() must not clobber the fsync failure cause
  ::close(fd);
  if (!ok) {
    errno = saved;
  }
  return ok;
}

// Outcome of persist_seed. `exists` means another process installed the key
// between our absence check and our install - a creation race we lost, not an
// error: the caller loads the winning key instead.
enum class PersistResult : std::uint8_t { ok, exists, error };

// Atomically persist the 32-byte seed to `path`: write a private, per-process
// temp file (created 0600, before any secret byte is written), flush it, then
// install it with link() - which fails if `path` already exists, so a key that
// appeared after our absence check is never clobbered - and flush the directory.
// Leaves no new key in place on error, and never truncates an existing file.
PersistResult persist_seed(const std::string& path,
                           std::span<const tier::crypto::Byte> seed) {
  // Per-process temp name: two concurrent starts never share a temp path, so
  // neither can unlink or overwrite the other's in-flight file.
  const std::string tmp =
      path + ".tmp." + std::to_string(static_cast<long>(::getpid()));
  ::unlink(tmp.c_str());  // clear our own leftover from a crashed prior run
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) {
    std::fprintf(stderr, "cannot create key temp file %s: %s\n", tmp.c_str(),
                 std::strerror(errno));
    return PersistResult::error;
  }
  // Guarantee 0600 regardless of umask, before writing the secret.
  if (::fchmod(fd, 0600) != 0) {
    std::fprintf(stderr, "cannot set key file mode: %s\n", std::strerror(errno));
    ::close(fd);
    ::unlink(tmp.c_str());
    return PersistResult::error;
  }
  std::size_t written = 0;
  while (written < seed.size()) {
    const ssize_t n =
        ::write(fd, seed.data() + written, seed.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      std::fprintf(stderr, "cannot write key: %s\n", std::strerror(errno));
      ::close(fd);
      ::unlink(tmp.c_str());
      return PersistResult::error;
    }
    written += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) != 0 || ::close(fd) != 0) {
    std::fprintf(stderr, "cannot flush key file: %s\n", std::strerror(errno));
    ::unlink(tmp.c_str());
    return PersistResult::error;
  }
  // Install without clobbering: link() fails with EEXIST if another process won
  // the creation race, so we never overwrite a key that appeared after our
  // absence check. The key then lives at `path`; drop the temp name.
  if (::link(tmp.c_str(), path.c_str()) != 0) {
    const int e = errno;
    ::unlink(tmp.c_str());
    if (e == EEXIST) {
      return PersistResult::exists;
    }
    std::fprintf(stderr, "cannot install key file %s: %s\n", path.c_str(),
                 std::strerror(e));
    return PersistResult::error;
  }
  ::unlink(tmp.c_str());
  if (!fsync_parent_dir(path)) {
    // The key is linked at `path` but its directory entry may not survive a
    // crash. Refuse rather than report a durability we cannot vouch for; a
    // restart will find the key already present and load it.
    std::fprintf(stderr, "cannot flush key directory for %s: %s\n", path.c_str(),
                 std::strerror(errno));
    return PersistResult::error;
  }
  return PersistResult::ok;
}

// Read the identity from an existing key file. Returns the identity on success;
// std::nullopt otherwise, with `absent` set true only when the file is confirmed
// not to exist (ENOENT) - the one case in which the caller may mint a new key.
// Every present-but-bad case (wrong type or size, unreadable, stat error) is
// diagnosed here, leaves the file untouched, and reports absent == false.
std::optional<tier::crypto::NodeIdentity> read_existing_identity(
    const std::string& path, bool& absent) {
  absent = false;
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      absent = true;
      return std::nullopt;
    }
    // Present but unstattable (e.g. a permission or I/O error): do not mask it
    // by minting a new identity on top of a file we simply cannot see.
    std::fprintf(stderr, "cannot access key file %s: %s\n", path.c_str(),
                 std::strerror(errno));
    return std::nullopt;
  }
  // The file exists: it must be a regular file of exactly the seed size and
  // fully readable, or we stop. We never regenerate over an existing file.
  if (!S_ISREG(st.st_mode)) {
    std::fprintf(stderr, "key file %s is not a regular file\n", path.c_str());
    return std::nullopt;
  }
  if (static_cast<std::uintmax_t>(st.st_size) != tier::crypto::kEd25519SeedSize) {
    std::fprintf(stderr,
                 "key file %s has wrong size (%lld bytes, expected %zu); "
                 "refusing to overwrite - move it aside to mint a new key\n",
                 path.c_str(), static_cast<long long>(st.st_size),
                 static_cast<std::size_t>(tier::crypto::kEd25519SeedSize));
    return std::nullopt;
  }
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    std::fprintf(stderr, "cannot open key file %s: %s\n", path.c_str(),
                 std::strerror(errno));
    return std::nullopt;
  }
  std::array<tier::crypto::Byte, tier::crypto::kEd25519SeedSize> seed{};
  std::size_t got = 0;
  bool read_ok = true;
  while (got < seed.size()) {
    const ssize_t n = ::read(fd, seed.data() + got, seed.size() - got);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      std::fprintf(stderr, "cannot read key file %s: %s\n", path.c_str(),
                   std::strerror(errno));
      read_ok = false;
      break;
    }
    if (n == 0) {
      break;  // short file despite the size check (raced); treated as an error
    }
    got += static_cast<std::size_t>(n);
  }
  ::close(fd);
  if (!read_ok || got != seed.size()) {
    std::fprintf(stderr, "key file %s could not be fully read; not starting\n",
                 path.c_str());
    return std::nullopt;
  }
  return tier::crypto::NodeIdentity::from_seed(seed);
}

// Load the node identity from a 32-byte seed file, creating (and persisting) a
// fresh one only when the file is confirmed absent. The seed is the node's
// permanent network name, so this fails closed rather than silently minting a
// new identity: a corrupt, wrong-sized, unreadable or otherwise present-but-bad
// file aborts startup and is left untouched, and a new key is not used unless it
// was durably written. Returns std::nullopt on any such error.
std::optional<tier::crypto::NodeIdentity> load_or_create_identity(
    const std::string& path) {
  bool absent = false;
  if (auto existing = read_existing_identity(path, absent)) {
    return existing;
  }
  if (!absent) {
    return std::nullopt;  // present but bad; already diagnosed, left untouched
  }

  // Confirmed absent: create the parent directory (0700) and a fresh identity.
  std::error_code ec;
  const std::filesystem::path file(path);
  if (file.has_parent_path()) {
    std::filesystem::create_directories(file.parent_path(), ec);
    if (ec) {
      std::fprintf(stderr, "cannot create key directory %s: %s\n",
                   file.parent_path().string().c_str(), ec.message().c_str());
      return std::nullopt;
    }
    std::filesystem::permissions(file.parent_path(), std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::replace, ec);
  }
  auto identity = tier::crypto::NodeIdentity::generate();
  switch (persist_seed(path, identity.seed())) {
    case PersistResult::ok:
      return identity;
    case PersistResult::exists: {
      // Lost a creation race: another process installed the key first. Load the
      // winner so both processes converge on one identity.
      bool raced_absent = false;
      if (auto winner = read_existing_identity(path, raced_absent)) {
        return winner;
      }
      std::fprintf(stderr,
                   "key file %s appeared during creation but could not be read; "
                   "not starting\n",
                   path.c_str());
      return std::nullopt;
    }
    case PersistResult::error:
      return std::nullopt;  // do not run with an unsaved identity
  }
  return std::nullopt;  // unreachable; keeps the compiler happy
}

void print_hex(const char* label, std::span<const tier::crypto::Byte> bytes) {
  std::fputs(label, stdout);
  for (const auto b : bytes) {
    std::printf("%02x", static_cast<unsigned>(b));
  }
  std::fputc('\n', stdout);
}

// Lowercase hex of an id, for a user's seed-file name.
std::string hex_of(std::span<const tier::crypto::Byte> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const auto b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0F]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

// Where runtime-managed user identities are stored: a `users` directory beside
// the node key. Each hosted user is one <user-id-hex>.seed file (the Ed25519
// seed, 0600), so the set survives a restart. Managed only via tierctl, never
// configuration.
std::string resolve_users_dir() {
  const std::filesystem::path idp(resolve_id_path());
  const auto parent =
      idp.has_parent_path() ? idp.parent_path() : std::filesystem::path(".");
  return (parent / "users").string();
}

// The thin-client mailbox lives in the node's state dir, beside the node key, so
// queued sealed messages survive a restart. The node never reads their contents.
std::string resolve_mailbox_path() {
  const std::filesystem::path idp(resolve_id_path());
  const auto parent =
      idp.has_parent_path() ? idp.parent_path() : std::filesystem::path(".");
  return (parent / "mailbox.db").string();
}

// Where thin clients (wallet/messenger) attach. Overridable with
// TIER_CLIENT_SOCK. Distinct from the admin socket: this one is world-
// connectable (identity is proven cryptographically, not by file mode), so the
// containing directory must be reachable by client users - a packaging concern.
std::string resolve_client_socket_path() {
  if (const char* const env = std::getenv("TIER_CLIENT_SOCK"); env != nullptr) {
    return env;
  }
  return "/run/tierd/client.sock";
}

// Load every persisted user seed from `dir` and host it on the node.
void load_users(tier::net::Node& node, const std::string& dir) {
  std::error_code ec;
  if (!std::filesystem::is_directory(dir, ec)) {
    return;
  }
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    if (ec) {
      break;
    }
    if (!entry.is_regular_file() || entry.path().extension() != ".seed") {
      continue;
    }
    bool absent = false;
    auto id = read_existing_identity(entry.path().string(), absent);
    if (!id) {
      std::fprintf(stderr, "skipping unreadable user seed %s\n",
                   entry.path().string().c_str());
      continue;
    }
    const auto uid = node.add_user(std::move(*id));
    print_hex("user:     ", uid);
  }
}

// Bridges the application dispatcher (layer 2) to the node and the subscriber
// hub: it delivers chat messages and receipts to a user's live subscribers
// (`tierctl stream`) and sends frames via the node when a handler emits one
// (e.g. a delivery receipt).
class DaemonAppContext final : public tier::app::AppContext {
 public:
  DaemonAppContext(tier::net::Node& node, tier::net::SubscriberHub& hub)
      : node_(node), hub_(hub) {}

  bool deliver_message(const tier::core::PeerId& local_user,
                       const tier::core::PeerId& sender_user,
                       tier::msg::Suite suite,
                       const tier::app::AppFrame& frame) override {
    tier::core::AdminStreamMessage m;
    m.sender_user = sender_user;
    m.suite = static_cast<std::uint8_t>(suite);
    m.type = static_cast<std::uint16_t>(frame.type);
    m.msg_id = frame.msg_id;
    m.payload = frame.payload;
    const auto rec = tier::core::encode_admin_stream_message(m);
    return hub_.publish(local_user,
                        std::span<const std::uint8_t>(rec.data(), rec.size())) > 0;
  }

  bool deliver_receipt(
      const tier::core::PeerId& local_user,
      const std::array<std::uint8_t, tier::app::kMsgIdLen>& msg_id) override {
    tier::core::AdminStreamReceipt r;
    r.msg_id = msg_id;
    const auto rec = tier::core::encode_admin_stream_receipt(r);
    return hub_.publish(local_user,
                        std::span<const std::uint8_t>(rec.data(), rec.size())) > 0;
  }

  void send_as(const tier::core::PeerId& from_user,
               const tier::core::PeerId& to_user, tier::msg::Suite suite,
               const tier::app::AppFrame& frame) override {
    const auto bytes = tier::app::encode_app_frame(frame);
    (void)node_.send_as_user(
        from_user, to_user, suite,
        std::span<const tier::crypto::Byte>(bytes.data(), bytes.size()));
  }

 private:
  tier::net::Node& node_;
  tier::net::SubscriberHub& hub_;
};

int usage() {
  std::fputs(
      "usage:\n"
      "  tierd run <port> [<seed_ip> <seed_port>]\n"
      "  tierd listen <port>\n"
      "  tierd connect <ip> <port>\n"
      "  tierd networks            list the baked per-network version policy\n",
      stderr);
  return 2;
}

// Print the per-network version policy baked into this binary (from the
// top-level networks/ files). Read-only, needs no identity; lets an operator
// see what version each public network admits before joining.
int run_networks() {
  std::string err;
  if (!tier::core::validate_baked_networks(&err)) {
    std::fprintf(stderr, "baked networks table invalid: %s\n", err.c_str());
    return 1;
  }
  std::printf("%-20s  %s\n", "NETWORK", "VERSION POLICY");
  for (const auto& n : tier::core::baked_networks()) {
    std::printf("%-20s  %s\n", n.name.c_str(),
                tier::core::to_string(n.range).c_str());
  }
  std::fputs(
      "\nPrivate networks have no baked policy (unconstrained); set "
      "TIER_VERSION_RANGE to pin one.\n",
      stdout);
  return 0;
}

// Owned-object payment state a validator node keeps live for the duration of
// the run: the durable coin store, committee 0 (and the set it resolves), and
// the genesis coins. The Node vote/commit hooks capture a reference to this, so
// it must outlive the poll loop.
// Packaged state paths used when a validator's config has no [payments] /
// [shard] table (inside the systemd StateDirectory, /var/lib/tier).
constexpr const char* kDefaultCoinStore = "/var/lib/tier/coins";
constexpr const char* kDefaultShardLog = "/var/lib/tier/shard.db";

struct PaymentState {
  std::unique_ptr<tier::ledger::LmdbCoinStore> store;
  std::optional<tier::ledger::VectorCommitteeSet> committees;
  std::optional<tier::ledger::VectorGenesisCoins> genesis_coins;
  tier::codec::CommitteeVersion committee0;
  std::vector<tier::ledger::GenesisModule> modules;  // declared instances
  bool loaded = false;   // committee0/store/committees/genesis_coins are set
  bool voting = false;   // this node is a committee-0 member and may vote
  // The validator vote/commit logic registered on the Node, kept so the
  // gateway's transfer proxy can apply it to its own clients' transfers (a
  // node cannot send itself a submit over the network). Empty unless voting.
  std::function<std::optional<std::vector<tier::crypto::Byte>>(
      std::span<const tier::crypto::Byte>)>
      local_vote;
  std::function<void(std::span<const tier::crypto::Byte>)> local_commit;
  std::vector<tier::codec::Output> genesis_outputs;  // by genesis index
  // Called after each transfer this validator commits (the keeper service:
  // keeps the transfers paying a multisig, drops records of spent coins).
  std::function<void(const tier::codec::TransferBody&, const tier::codec::Certificate&)>
      on_committed;
};

// Read and parse this network's genesis file (committee 0 + coins). Returns
// nullopt and sets *rc: 0 for an intentional skip (no genesis for this network -
// the node still runs), 2 for a fatal misconfiguration (unreadable/undecodable
// file). On success *rc is 0.
std::optional<tier::ledger::GenesisFile> load_network_genesis(
    const std::string& network, const char* layer, int& rc) {
  rc = 0;
  const auto genesis_path = tier::core::genesis_path_for(network);
  if (!genesis_path) {
    std::printf("%s: no genesis for network %s - layer off (set TIER_GENESIS "
                "for a private/test network)\n",
                layer, network.c_str());
    return std::nullopt;
  }
  std::string raw;
  {
    std::ifstream in(*genesis_path, std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "%s: cannot open genesis file %s\n", layer,
                   genesis_path->c_str());
      rc = 2;
      return std::nullopt;
    }
    raw.assign(std::istreambuf_iterator<char>(in),
               std::istreambuf_iterator<char>());
  }
  std::string gen_error;
  auto gen = tier::ledger::load_genesis_json(raw, network, &gen_error);
  if (!gen) {
    std::fprintf(stderr, "%s: bad genesis file %s: %s\n", layer,
                 genesis_path->c_str(), gen_error.c_str());
    rc = 2;
    return std::nullopt;
  }
  return gen;
}

// Load the payment layer (if [payments] is set and the validator role is held):
// open the store, resolve committee 0 and the genesis coins into `state`, and
// determine whether this node may vote. Does NOT register the node hooks - that
// is register_payment_hooks, called after the shard (if any) is built so its
// authority can be injected. Returns 0 on success or intentional skip, nonzero
// on a fatal misconfiguration.
int load_payments(const tier::node::Config& config,
                  const tier::core::RoleSet& roles, const std::string& network,
                  const tier::crypto::NodeIdentity& identity,
                  PaymentState& state, bool implicit) {
  if (!config.payments) {
    return 0;
  }
  if (!tier::core::has_role(roles, tier::core::Role::validator)) {
    std::printf(
        "payments: [payments] section ignored - the validator role is not "
        "held\n");
    return 0;
  }
  int rc = 0;
  auto gen = load_network_genesis(network, "payments", rc);
  if (!gen) {
    return rc;  // 0 = no genesis (skip), 2 = fatal
  }
  state.committee0 = gen->committee;
  try {
    state.store = tier::ledger::LmdbCoinStore::open(config.payments->store);
  } catch (const std::exception& e) {
    std::fprintf(stderr, "payments: cannot open coin store %s (%s)\n",
                 config.payments->store.c_str(), e.what());
    if (implicit) {
      // The default path, not the operator's choice: run without payments
      // rather than refuse to start (e.g. a non-root dev run).
      std::fprintf(stderr,
                   "payments: off - set [payments] store in the config to a "
                   "writable path\n");
      return 0;
    }
    return 2;
  }
  {
    std::vector<tier::codec::CommitteeVersion> versions;
    versions.push_back(state.committee0);
    state.committees.emplace(std::move(versions));
  }
  state.genesis_outputs = gen->outputs;
  state.genesis_coins.emplace(gen->outputs);
  state.modules = gen->modules;
  state.loaded = true;

  const auto& our_key = identity.public_key();
  for (const auto& m : state.committee0.members) {
    if (m.node_key == our_key) {
      state.voting = true;
      break;
    }
  }
  if (!state.voting) {
    std::printf(
        "payments: node key not in committee 0 - store open, not voting\n");
  }
  return 0;
}

// Register the validator vote/commit hooks (only when this node votes). The
// vote path accepts MDA-owned (module) coin spends on the strength of
// `module_authority` (the shard's live committed state); null = no module coin
// can be spent, the fast path is unchanged.
void register_payment_hooks(const tier::node::Config& config,
                            tier::net::Node& node,
                            const tier::crypto::NodeIdentity& identity,
                            PaymentState& state,
                            const tier::ledger::ModuleAuthority* module_authority) {
  if (!config.payments || !state.voting) {
    return;  // voting implies payments loaded; the guard also satisfies the optional check
  }
  const tier::crypto::Digest256 network_id = state.committee0.network_id;
  state.local_vote =
      [&state, &identity, network_id, module_authority](
          std::span<const tier::crypto::Byte> payload)
          -> std::optional<std::vector<tier::crypto::Byte>> {
        const auto transfer = tier::ledger::decode_transfer_submit(payload);
        if (!transfer) {
          return std::nullopt;
        }
        const tier::ledger::VoteOutcome outcome = tier::ledger::handle_vote(
            *transfer, *state.store, *state.committees, *state.genesis_coins,
            /*fee_asset_id=*/tier::codec::kByteAsset, network_id, identity.signer(), state.committee0,
            module_authority);
        if (!outcome.vote) {
          // One line per refused submit, with a static reason string; the
          // submitter gets the refusal back in place of a vote.
          const auto tx = tier::ledger::transfer_hash(*transfer);
          std::printf("payments: vote refused tx=%02x%02x%02x%02x%02x%02x%02x%02x: %s\n",
                      tx[0], tx[1], tx[2], tx[3], tx[4], tx[5], tx[6], tx[7],
                      outcome.reason);
          std::fflush(stdout);
          tier::ledger::TransferRefusal refusal;
          refusal.tx_hash = tx;
          refusal.member_key = identity.public_key();
          refusal.reason = outcome.refusal;
          refusal.conflict_tx = outcome.conflict_tx;
          return tier::ledger::encode_transfer_refusal(refusal);
        }
        return tier::ledger::encode_transfer_vote(*outcome.vote);
      };
  state.local_commit = [&state](std::span<const tier::crypto::Byte> payload) {
    const auto msg = tier::ledger::decode_transfer_commit(payload);
    if (!msg) {
      return;
    }
    const auto outcome = tier::ledger::handle_commit(msg->transfer, msg->cert,
                                                     *state.store, *state.committees);
    if (outcome.committed && state.on_committed) {
      state.on_committed(msg->transfer.body, msg->cert);
    }
  };
  node.on_transfer_submit(
      [&state](const tier::core::PeerId& /*from*/,
               std::span<const tier::crypto::Byte> payload) {
        return state.local_vote(payload);
      });
  node.on_transfer_commit(
      [&state](const tier::core::PeerId& /*from*/,
               std::span<const tier::crypto::Byte> payload) {
        state.local_commit(payload);
      });
  std::printf(
      "payments: validator active (store=%s, committee 0 members=%zu%s)\n",
      config.payments->store.c_str(), state.committee0.members.size(),
      module_authority != nullptr ? ", module authority wired" : "");
}

// The address of an optional's value, or nullptr. A function of its own so the
// check and the access sit together where clang-tidy's optional-access
// analysis can see them (inline in run_node it loses track).
template <typename T>
T* ptr_or_null(std::optional<T>& o) {
  return o.has_value() ? &*o : nullptr;
}

// The stateful-module shard a validator keeps live: the foundation multisig
// instance under committee 0. The Node shard hook and the poll loop drive it, so
// it must outlive the loop.
struct ShardState {
  std::unique_ptr<tier::node::ShardService> service;
};

// Build the shard (if [shard] is set, the validator role is held, and this node
// is a committee-0 member) and register the shard message hook. Requires the
// payment layer to have loaded committee 0 (the shard runs under it). Returns 0
// on success or intentional skip, nonzero on a fatal misconfiguration.
int wire_shard(const tier::node::Config& config,
               const tier::core::RoleSet& roles,
               const tier::crypto::NodeIdentity& identity,
               tier::net::Node& node, PaymentState& payments,
               ShardState& shard, bool implicit) {
  if (!config.shard) {
    return 0;
  }
  if (!tier::core::has_role(roles, tier::core::Role::validator)) {
    std::printf(
        "shard: [shard] section ignored - the validator role is not held\n");
    return 0;
  }
  if (!payments.loaded) {
    std::fprintf(stderr,
                 "shard: [shard] requires [payments] with a genesis for this "
                 "network (committee 0)\n");
    return 2;
  }
  if (!payments.voting) {
    std::printf("shard: node key not in committee 0 - shard not started\n");
    return 0;
  }
  // The genesis multisigs (genesis "modules" of the multisig type) are the
  // registry's initial state - genesis content, identical on every node. More
  // register at run time.
  namespace ms = tier::modules::multisig;
  std::vector<ms::GenesisInstance> genesis;
  for (const auto& m : payments.modules) {
    if (m.type == ms::kType) {
      ms::GenesisInstance g;
      g.mda = m.mda;
      g.signers.threshold = m.threshold;
      g.signers.members = m.members;
      genesis.push_back(std::move(g));
    }
  }

  auto send = [&node](const tier::core::PeerId& to,
                      const std::vector<tier::crypto::Byte>& bytes) {
    (void)node.send_control(
        to, std::span<const tier::crypto::Byte>(bytes.data(), bytes.size()));
  };
  // Which transfer this validator bound a coin (a slot marker) to: the anchor
  // check of a multisig payout's later parts.
  ms::LockLookup locks = [&payments](const tier::crypto::Digest256& coin_id)
      -> std::optional<tier::crypto::Digest256> {
    if (!payments.store) {
      return std::nullopt;
    }
    const auto st = payments.store->lock_state(coin_id);
    if (st.kind == tier::ledger::CoinLock::free) {
      return std::nullopt;
    }
    return st.tx_hash;
  };
  std::string err;
  const auto build = [&]() {
    return tier::node::ShardService::create(payments.committee0, identity, genesis, locks,
                                            config.shard->log, send, &err);
  };
  shard.service = build();
  const bool old_log =
      err.find(tier::consensus::ShardLog::kOldFormat) != std::string::npos ||
      err.find(tier::consensus::ShardLog::kOtherShard) != std::string::npos;
  if (!shard.service && old_log) {
    // A log of an earlier multisig shard (another format or module type): its
    // state cannot be carried into the registry. Keep it as a backup and start
    // the registry afresh from genesis (the network was reset together with
    // this upgrade).
    const std::string bak = config.shard->log + ".old.bak";
    std::error_code ec;
    std::filesystem::rename(config.shard->log, bak, ec);
    if (ec) {
      std::fprintf(stderr, "shard: cannot move the old log to %s (%s)\n", bak.c_str(),
                   ec.message().c_str());
      return 2;
    }
    for (const char* side : {"-wal", "-shm"}) {
      std::error_code side_ec;
      std::filesystem::rename(config.shard->log + side, bak + side, side_ec);
    }
    std::printf("shard: old log moved to %s - starting a fresh registry\n", bak.c_str());
    err.clear();
    shard.service = build();
  }
  if (!shard.service) {
    std::fprintf(stderr, "shard: %s\n", err.c_str());
    if (implicit) {
      std::fprintf(stderr,
                   "shard: off - set [shard] log in the config to a writable "
                   "path\n");
      return 0;
    }
    return 2;
  }
  node.on_shard_message(
      [&shard](const tier::core::PeerId& from,
               std::span<const tier::crypto::Byte> payload) {
        shard.service->handle(std::chrono::steady_clock::now(), from,
                              tier::codec::ByteSpan(payload.data(), payload.size()));
      });
  for (const auto& g : genesis) {
    print_hex("shard: genesis multisig: ",
              std::span<const tier::crypto::Byte>(g.mda.data(), g.mda.size()));
  }
  std::printf("shard: multisig registry active (log=%s, genesis multisigs=%zu)\n",
              config.shard->log.c_str(), genesis.size());
  return 0;
}

// Long-lived participant: gossips membership and logs every peer it learns of.
int run_node(const tier::crypto::NodeIdentity& identity, std::uint16_t port,
             const char* seed_ip, std::uint16_t seed_port, bool has_seed) {
  // Operator config file (TIER_CONFIG or /etc/tier/tierd.toml). It is the
  // canonical home for the knobs below; an environment variable, when set,
  // overrides the file for its knob, and a command-line argument overrides the
  // environment. A missing default file is fine (env/baked only); a bad file is
  // a fatal operator error.
  std::string config_error;
  bool config_found = false;
  std::string config_path;
  const auto config = load_node_config(config_error, config_found, config_path);
  if (!config) {
    std::fprintf(stderr, "%s\n", config_error.c_str());
    return 2;
  }
  if (config_found) {
    std::printf("config: %s\n", config_path.c_str());
  }
  const auto join = [](const std::vector<std::string>& v, char sep) {
    std::string out;
    for (const auto& s : v) {
      if (!out.empty()) {
        out.push_back(sep);
      }
      out += s;
    }
    return out;
  };

  // Resolve the network (cluster) this node joins. TIER_NETWORK selects it;
  // unset means the config file, then mainnet. Networks are isolated at the
  // handshake, so a typo would silently strand the node on a cluster of one -
  // validate and fail fast.
  std::string network(tier::core::kDefaultNetwork);
  if (config->network) {
    network = *config->network;
  }
  if (const char* const env = std::getenv("TIER_NETWORK");
      env != nullptr && *env != '\0') {
    network = env;
  }
  if (!tier::core::is_valid_network_name(network)) {
    std::fprintf(stderr,
                 "invalid TIER_NETWORK '%s' (expected [a-z0-9-], 1..32 chars)\n",
                 network.c_str());
    return 2;
  }
  std::printf("network: %s\n", network.c_str());

  // Resolve this network's software-version policy: the baked per-network
  // default, overridden by TIER_VERSION_RANGE ("min,max", min inclusive, max
  // exclusive). The range is local policy, never sent on the wire. A malformed
  // override is an operator error - fail fast rather than join unconstrained.
  tier::core::VersionRange version_range =
      tier::core::network_version_range(network);
  std::optional<std::string> version_range_spec;
  if (config->version_range) {
    version_range_spec = *config->version_range;
  }
  if (const char* const env = std::getenv("TIER_VERSION_RANGE");
      env != nullptr && *env != '\0') {
    version_range_spec = env;
  }
  if (version_range_spec) {
    const auto parsed = tier::core::parse_version_range(*version_range_spec);
    if (!parsed) {
      std::fprintf(stderr,
                   "invalid version_range '%s' (expected \"min,max\", "
                   "min inclusive and max exclusive, e.g. \"1.4.0,1.5.0\")\n",
                   version_range_spec->c_str());
      return 2;
    }
    version_range = *parsed;
  }
  // Self-check: refuse to join a network this build is not allowed on, so an
  // out-of-policy node fails closed instead of being silently ignored by peers.
  if (!tier::core::version_admitted(version_range, tier::core::version())) {
    std::fprintf(stderr,
                 "version %.*s is not allowed on network %s (policy %s)\n",
                 static_cast<int>(tier::core::version().size()),
                 tier::core::version().data(), network.c_str(),
                 tier::core::to_string(version_range).c_str());
    return 2;
  }
  if (!version_range.unconstrained()) {
    std::printf("version policy: %s\n",
                tier::core::to_string(version_range).c_str());
  }

  // Roles this node holds, from a preset (config `preset` / TIER_PRESET) or an
  // explicit list (config `roles` / TIER_ROLES). A preset is a code-controlled
  // role set the operator opts into once; it wins over an explicit roles list in
  // the same layer, env wins over file, and nothing set means the default
  // "client" preset - an edge node (dial-out only; any other role makes it
  // reachable infrastructure, docs/network.md). Fail fast on an unknown preset
  // or role name rather than start with a silently wrong role set.
  const tier::node::RoleResolution role_res = tier::node::resolve_role_set(
      std::getenv("TIER_PRESET"), std::getenv("TIER_ROLES"), config->preset,
      config->roles);
  if (!role_res.ok) {
    std::fprintf(stderr, "%s\n", role_res.error.c_str());
    return 2;
  }
  if (role_res.roles_ignored) {
    std::fprintf(stderr,
                 "warning: both 'preset' and 'roles' are set; using preset "
                 "'%s' and ignoring 'roles'\n",
                 role_res.preset.c_str());
  }
  if (!role_res.preset.empty()) {
    std::printf("preset: %s\n", role_res.preset.c_str());
  }

  // Witness (docs/network.md): runs only when the role is held (directly or via
  // the ganesha preset), the config has a [witness] section and this node id is
  // on the network's baked allowlist. Otherwise the witness bit is dropped from
  // the advertised roles, so the record never claims a role the node does not
  // perform.
  std::vector<tier::core::PeerId> witness_allowlist =
      tier::core::network_witnesses(network);
  // TIER_WITNESSES replaces the allowlist on a private network only (tests,
  // private clusters). A public network's list is governance and comes from
  // the binary alone; the override is ignored there.
  if (const char* const env = std::getenv("TIER_WITNESSES");
      env != nullptr && *env != '\0') {
    bool baked = false;
    for (const auto& n : tier::core::baked_networks()) {
      baked = baked || n.name == network;
    }
    if (baked) {
      std::fprintf(stderr,
                   "warning: TIER_WITNESSES ignored on public network %s\n",
                   network.c_str());
    } else {
      auto list = tier::core::parse_witness_list(env);
      if (!list) {
        std::fprintf(stderr,
                     "invalid TIER_WITNESSES (expected 64-hex node ids "
                     "separated by commas)\n");
        return 2;
      }
      witness_allowlist = std::move(*list);
    }
  }
  const tier::core::WitnessActivation witness_act =
      tier::core::witness_activation(role_res.roles, config->witness.has_value(),
                                     witness_allowlist,
                                     tier::crypto::sha256(identity.public_key()));
  if (!witness_act.reason.empty()) {
    std::printf("witness: disabled - %s\n", witness_act.reason.c_str());
  } else if (config->witness &&
             !tier::core::has_role(role_res.roles, tier::core::Role::witness)) {
    std::printf("witness: [witness] section ignored - the witness role is not "
                "held\n");
  }
  const tier::core::RoleSet roles = witness_act.roles;
  std::printf("roles: %s\n", tier::node::format_roles(roles).c_str());

  // Bind the IPv6 wildcard: the endpoint's socket is dual-stack, so "::" serves
  // both IPv6 and IPv4 (v4-mapped) peers. "0.0.0.0" would bind the v4 side only.
  tier::net::Node node(identity, roles, "::", port, {}, network,
                       version_range);

  // User identities are hosted at runtime via tierctl (user add / ls / rm), not
  // via configuration or environment. Load any previously added users from the
  // node's state directory so they survive a restart; new ones are persisted
  // there on add (see docs/messenger.md).
  const std::string users_dir = resolve_users_dir();
  load_users(node, users_dir);

  // Application layer (layer 2, see docs/messenger.md). The hub holds live
  // subscriber connections; the dispatcher routes incoming user messages to the
  // built-in handlers through the daemon context. Node (device-to-device)
  // messages are untouched: they stay in the node inbox for `tierctl inbox`.
  tier::net::SubscriberHub hub;
  tier::app::AppDispatcher dispatcher;
  dispatcher.register_handler(tier::app::make_text_handler());
  dispatcher.register_handler(tier::app::make_receipt_handler());
  dispatcher.register_handler(tier::app::make_telemetry_handler());
  dispatcher.register_handler(tier::app::make_payment_handler());
  DaemonAppContext app_ctx(node, hub);
  // A user message is not buffered on the node; it arrives here and is enqueued
  // for the dispatcher, which delivers it to the recipient user's subscribers or
  // drops it (online-only). A plain node message carries no sender_user and is
  // ignored here (it is in the inbox already).
  node.on_message_received(
      [&dispatcher](const tier::net::Node::ReceivedMessage& m) {
        if (!m.sender_user || !m.recipient_user) {
          return;
        }
        tier::app::RawUserMessage raw;
        raw.sender_user = *m.sender_user;
        raw.recipient_user = *m.recipient_user;
        raw.suite = m.suite;
        raw.frame_bytes = m.plaintext;
        dispatcher.enqueue(std::move(raw));
      });

  const tier::core::PeerId self = node.peer_id();
  node.on_membership_change([self, &witness_allowlist](
                                const tier::core::PeerInfo& peer) {
    if (peer.id == self) {
      // Our own entry changed: we adopted a reachable address from a peer.
      std::printf("advertising addr=%s\n", join_addresses(peer.addresses).c_str());
      std::fflush(stdout);
      return;
    }
    std::fputs("discovered peer ", stdout);
    for (const auto b : peer.id) {
      std::printf("%02x", static_cast<unsigned>(b));
    }
    std::printf(" roles=%s addr=%s\n",
                tier::node::format_roles(tier::core::effective_roles(
                                             witness_allowlist, peer.id,
                                             peer.roles))
                    .c_str(),
                join_addresses(peer.addresses).c_str());
    std::fflush(stdout);
  });

  // Owned-object payment layer: if configured, load committee 0 + genesis coins
  // for this network and open the coin store. The stateful-module shard (the
  // foundation multisig) is built next so its authority can be injected into the
  // payment vote path; the hooks are registered last. All three states must
  // outlive the poll loop below (the hooks and tick capture them). See
  // load_payments / wire_shard / register_payment_hooks and the design docs.
  //
  // A validator needs no [payments]/[shard] tables: when this network has a
  // genesis (the package ships mainnet's), the validator role implies the
  // payment layer at the packaged state path, and a committee-0 member also
  // runs the multisig registry shard. Membership in committee
  // 0 (genesis), not this config, decides who votes. Explicit tables still
  // override the paths.
  tier::node::Config node_cfg = *config;
  const bool validator = tier::core::has_role(roles, tier::core::Role::validator);
  const bool implicit_payments = validator && !node_cfg.payments &&
                                 tier::core::genesis_path_for(network).has_value();
  if (implicit_payments) {
    node_cfg.payments = tier::node::PaymentsConfig{kDefaultCoinStore};
  }
  PaymentState payments;
  if (const int rc = load_payments(node_cfg, roles, network, identity, payments,
                                   implicit_payments);
      rc != 0) {
    return rc;
  }
  // Every committee-0 member runs the multisig registry: multisigs register
  // at run time, so it is needed whether or not genesis declares one.
  const bool implicit_shard = validator && !node_cfg.shard && payments.voting;
  if (implicit_shard) {
    node_cfg.shard = tier::node::ShardConfig{kDefaultShardLog};
  }
  ShardState shard;
  if (const int rc = wire_shard(node_cfg, roles, identity, node, payments, shard,
                                implicit_shard);
      rc != 0) {
    return rc;
  }
  register_payment_hooks(
      node_cfg, node, identity, payments,
      shard.service ? &shard.service->authority() : nullptr);

  // Keeper storage on this node: a committee-0 validator that announces the
  // keeper role keeps records (next to its coin store). Everyone else only
  // carries its clients' keeper requests (the KeeperService below).
  std::optional<tier::keeper::Store> keeper_store;
  if (validator && tier::core::has_role(roles, tier::core::Role::keeper) && payments.voting &&
      node_cfg.payments) {
    const std::string path =
        (std::filesystem::path(node_cfg.payments->store).parent_path() / "keeper.db").string();
    keeper_store = tier::keeper::Store::open(path);
    if (keeper_store) {
      std::printf("keeper: storing records (%s)\n", path.c_str());
    } else {
      std::fprintf(stderr, "keeper: cannot open %s - not keeping records\n", path.c_str());
    }
  } else if (tier::core::has_role(roles, tier::core::Role::keeper)) {
    std::printf("keeper: the keeper role needs a committee-0 validator - not keeping records\n");
  }

  print_hex("node id:  ", node.peer_id());
  std::printf("listening on [::]:%u\n", static_cast<unsigned>(node.local_port()));

  // Witness: probe the backbone and serve the result as JSON over plain HTTP on
  // the configured address (a reverse proxy in front terminates TLS and serves
  // the public name). If the HTTP port cannot be bound the prober still runs;
  // the node is not taken down over its status page.
  std::optional<tier::net::HttpListener> witness_http;
  tier::node::WitnessInfo witness_info;
  // active implies a [witness] section (witness_activation checks it).
  if (witness_act.active && config->witness) {
    node.enable_witness();
    witness_info.network = network;
    witness_info.self = node.peer_id();
    witness_info.version = std::string(tier::core::version());
    witness_info.started_unix =
        static_cast<std::uint64_t>(std::time(nullptr));
    witness_info.allowlist = witness_allowlist;
    const tier::node::WitnessConfig& wc = *config->witness;
    try {
      witness_http.emplace(wc.listen, wc.port);
      const std::string host = wc.listen.find(':') != std::string::npos
                                   ? "[" + wc.listen + "]"
                                   : wc.listen;
      std::printf("witness: enabled, status on http://%s:%u/status\n",
                  host.c_str(),
                  static_cast<unsigned>(witness_http->local_port()));
    } catch (const std::exception& e) {
      std::fprintf(stderr, "witness: enabled, status endpoint disabled (%s)\n",
                   e.what());
    }
  }
  const auto witness_handler =
      [&node, &witness_info, &payments, &keeper_store, &shard](
          std::string_view path,
          std::string_view query) -> tier::net::HttpListener::Response {
    if (path == "/assets") {
      // A page of the network's assets, from this node's registry shard replica.
      if (!shard.service) {
        return {404, "application/json",
                "{\"error\":\"this node does not run the registry shard\"}\n"};
      }
      const auto q = tier::node::parse_asset_page_query(query);
      if (!q.error.empty()) {
        std::string body = "{\"error\":";
        tier::node::witness_json_detail::append_escaped(body, q.error);
        body += "}\n";
        return {400, "application/json", body};
      }
      const auto now = static_cast<std::uint64_t>(std::time(nullptr));
      try {
        return {200, "application/json",
                tier::node::render_asset_page(
                    witness_info, now,
                    tier::modules::assets::list_assets(shard.service->state(), q.after, q.limit))};
      } catch (const tier::codec::CodecError&) {
        return {500, "application/json", "{\"error\":\"corrupt registry record\"}\n"};
      }
    }
    if (path.starts_with("/assets/")) {
      // One asset, from this node's registry shard replica.
      if (!shard.service) {
        return {404, "application/json",
                "{\"error\":\"this node does not run the registry shard\"}\n"};
      }
      const auto now = static_cast<std::uint64_t>(std::time(nullptr));
      try {
        const auto id = tier::node::parse_asset_id(path.substr(std::string_view("/assets/").size()));
        if (!id) {
          return {400, "application/json", "{\"error\":\"not an asset address\"}\n"};
        }
        const auto inst = tier::modules::assets::read_asset(shard.service->state(), *id);
        if (!inst) {
          return {404, "application/json", "{\"error\":\"no such asset\"}\n"};
        }
        return {200, "application/json", tier::node::render_asset(witness_info, now, *inst)};
      } catch (const tier::codec::CodecError&) {
        return {500, "application/json", "{\"error\":\"corrupt registry record\"}\n"};
      }
    }
    if (path == "/coins/spent" || path == "/coins/unspent") {
      const auto q = tier::node::parse_page_query(query);
      if (!q.error.empty()) {
        std::string body = "{\"error\":";
        tier::node::witness_json_detail::append_escaped(body, q.error);
        body += "}\n";
        return {400, "application/json", body};
      }
      const auto now = static_cast<std::uint64_t>(std::time(nullptr));
      if (path == "/coins/spent") {
        // The committed spends of this node's coin store (a validator's).
        if (q.owner) {
          return {400, "application/json",
                  "{\"error\":\"owner is not known for spent coins\"}\n"};
        }
        if (!payments.store) {
          return {404, "application/json", "{\"error\":\"no coin store on this node\"}\n"};
        }
        return {200, "application/json",
                tier::node::render_spent_page(
                    witness_info, now, payments.store->spent_page(q.after, q.before, q.limit))};
      }
      // The unspent coins this node holds as a keeper, checked against its
      // coin store.
      if (!keeper_store) {
        return {404, "application/json", "{\"error\":\"this node is not a keeper\"}\n"};
      }
      return {200, "application/json",
              tier::node::render_unspent_page(
                  witness_info, now,
                  tier::node::unspent_page(*keeper_store, payments.store.get(),
                                           payments.genesis_outputs, q.after, q.before,
                                           q.owner, q.limit))};
    }
    if (path != "/" && path != "/status") {
      return {404, "application/json", "{\"error\":\"Not Found\"}\n"};
    }
    const tier::net::WitnessProber* const prober = node.witness();
    if (prober == nullptr) {
      return {503, "application/json", "{\"error\":\"witness not running\"}\n"};
    }
    return {200, "application/json",
            tier::node::render_witness_status(
                witness_info, static_cast<std::uint64_t>(std::time(nullptr)),
                prober->options(), prober->status())};
  };

  // Join via the preconfigured seeds baked into the binary. One reachable seed
  // is enough; the rest of the membership arrives by anti-entropy. A node that
  // is itself a seed skips its own address.
  //
  // The config `seeds` list, or TIER_SEEDS when set, FULLY replaces the baked
  // list (private networks, localnet, e2e tests): the node then dials only those
  // addresses and never the production seeds. An override that parses to nothing
  // is honored as an isolated node rather than silently falling back, so a test
  // net can never leak onto the real network. Env overrides the config file.
  std::vector<std::string> seeds;
  if (const char* const env = std::getenv("TIER_SEEDS");
      env != nullptr && *env != '\0') {
    seeds = tier::core::parse_seed_list(env);
    std::printf("TIER_SEEDS override: %zu seed address(es)\n", seeds.size());
  } else if (config->seeds) {
    seeds = tier::core::parse_seed_list(join(*config->seeds, ' '));
    std::printf("config seeds: %zu seed address(es)\n", seeds.size());
  } else {
    seeds = tier::core::seed_addresses(network);
    std::printf("dialing %zu preconfigured seed address(es) for %s\n",
                seeds.size(), network.c_str());
  }
  node.bootstrap(seeds);

  // An optional explicit seed on the command line is dialed in addition.
  if (has_seed) {
    std::printf("dialing seed %s:%u\n", seed_ip, static_cast<unsigned>(seed_port));
    node.connect(seed_ip, seed_port);
  }
  std::fflush(stdout);

  // Local admin/diagnostics socket for tierctl. Optional: if it cannot be set
  // up (e.g. the runtime directory is missing outside systemd) the node runs
  // without it rather than failing. The handler answers from the live view.
  std::optional<tier::net::AdminListener> admin;
  const std::string admin_path = resolve_admin_path();
  try {
    admin.emplace(admin_path);
    std::printf("admin socket: %s\n", admin_path.c_str());
  } catch (const std::exception& e) {
    std::printf("admin socket disabled (%s)\n", e.what());
  }
  std::fflush(stdout);
  const auto admin_handler =
      [&node, &users_dir, &witness_allowlist, &identity, roles](
          const tier::core::AdminRequest& req) -> std::vector<std::uint8_t> {
    switch (req.op) {
      case tier::core::AdminOp::id: {
        tier::core::AdminId id;
        id.device_id = node.peer_id();
        tier::core::PeerId pub{};
        std::copy(identity.public_key().begin(), identity.public_key().end(),
                  pub.begin());
        id.public_key = pub;
        return tier::core::encode_admin_id_reply(id);
      }
      case tier::core::AdminOp::validator_register: {
        // Sign a validator registry entry with the node key: the network, the
        // key and the public addresses this node advertises (as its peers
        // observe them). The key never leaves the daemon.
        tier::core::AdminRegistration out;
        out.network = node.network();
        if (!tier::core::has_role(roles, tier::core::Role::validator)) {
          out.status = tier::core::RegisterStatus::not_validator;
          return tier::core::encode_admin_register_reply(out);
        }
        std::vector<std::string> addresses;
        if (const auto self_rec = node.membership().find(node.peer_id())) {
          for (const std::string& a : self_rec->addresses) {
            if (tier::msg::check_registration_address(a).empty()) {
              addresses.push_back(a);
            }
          }
        }
        if (addresses.empty()) {
          out.status = tier::core::RegisterStatus::no_address;
          return tier::core::encode_admin_register_reply(out);
        }
        const auto reg = tier::msg::sign_registration(
            identity, node.network(), std::move(addresses),
            static_cast<std::uint64_t>(std::time(nullptr)));
        out.text = tier::msg::render_registration(reg);
        return tier::core::encode_admin_register_reply(out);
      }
      case tier::core::AdminOp::peers: {
        const auto all_peers = node.membership().snapshot();
        auto connected = node.connected_peers();
        std::sort(connected.begin(), connected.end());

        std::uint32_t known_count = 0;
        std::uint32_t connected_count = 0;
        std::uint32_t client_only_known_count = 0;
        std::uint32_t client_only_connected_count = 0;
        std::vector<tier::core::PeerInfo> infrastructure_peers;
        std::vector<tier::core::PeerId> connected_infrastructure;
        for (auto peer : all_peers) {
          // Report roles as this node interprets them: an unlisted node's
          // witness bit is not a witness (tier/core/witness.hpp).
          peer.roles = tier::core::effective_roles(witness_allowlist, peer.id,
                                                   peer.roles);
          ++known_count;
          const bool is_connected =
              std::binary_search(connected.begin(), connected.end(), peer.id);
          if (is_connected) ++connected_count;

          if (!tier::core::is_infrastructure(peer.roles)) {
            ++client_only_known_count;
            if (is_connected) ++client_only_connected_count;
          } else {
            infrastructure_peers.push_back(peer);
            if (is_connected) connected_infrastructure.push_back(peer.id);
          }
        }
        return tier::core::encode_admin_peers(
            node.network(), known_count, connected_count,
            client_only_known_count, client_only_connected_count,
            infrastructure_peers, connected_infrastructure);
      }
      case tier::core::AdminOp::send: {
        if (!tier::msg::is_known_suite(req.suite)) {
          return tier::core::encode_admin_send_reply(false);
        }
        const auto result = node.send_message(
            req.recipient, static_cast<tier::msg::Suite>(req.suite),
            std::span<const tier::crypto::Byte>(req.plaintext.data(),
                                                req.plaintext.size()));
        // Accepted for delivery whether sent now or queued pending discovery;
        // only an outright failure (e.g. unknown suite, self-send) is false.
        const bool accepted =
            result != tier::net::Node::SendResult::failed;
        return tier::core::encode_admin_send_reply(accepted);
      }
      case tier::core::AdminOp::send_as: {
        if (!tier::msg::is_known_suite(req.suite)) {
          return tier::core::encode_admin_send_as_reply(
              tier::core::SendStatus::failed);
        }
        const auto result = node.send_as_user(
            req.from_user, req.recipient,
            static_cast<tier::msg::Suite>(req.suite),
            std::span<const tier::crypto::Byte>(req.plaintext.data(),
                                                req.plaintext.size()));
        tier::core::SendStatus status = tier::core::SendStatus::accepted;
        if (result == tier::net::Node::SendResult::failed) {
          status = tier::core::SendStatus::failed;
        } else if (result ==
                   tier::net::Node::SendResult::recipient_offline) {
          status = tier::core::SendStatus::recipient_offline;
        }
        return tier::core::encode_admin_send_as_reply(status);
      }
      case tier::core::AdminOp::user_status: {
        const auto p = node.query_user_presence(req.recipient);
        tier::core::UserPresence up = tier::core::UserPresence::unknown;
        if (p == tier::net::Node::Presence::online) {
          up = tier::core::UserPresence::online;
        } else if (p == tier::net::Node::Presence::offline) {
          up = tier::core::UserPresence::offline;
        }
        return tier::core::encode_admin_user_status_reply(up);
      }
      case tier::core::AdminOp::user_add: {
        tier::crypto::NodeIdentity ident =
            req.has_seed
                ? tier::crypto::NodeIdentity::from_seed(tier::crypto::ByteSpan(
                      req.seed.data(), req.seed.size()))
                : tier::crypto::NodeIdentity::generate();
        const auto seed = ident.seed();  // copy before the identity is moved
        tier::core::AdminUserAddReply rep;
        rep.user_id = node.add_user(std::move(ident));
        // Persist so the user survives a restart.
        std::error_code ec;
        std::filesystem::create_directories(users_dir, ec);
        const std::string path =
            users_dir + "/" + hex_of(rep.user_id) + ".seed";
        rep.ok = persist_seed(path, tier::crypto::ByteSpan(
                                         seed.data(), seed.size())) !=
                 PersistResult::error;
        return tier::core::encode_admin_user_add_reply(rep);
      }
      case tier::core::AdminOp::user_list:
        return tier::core::encode_admin_user_list(node.user_ids());
      case tier::core::AdminOp::user_remove: {
        const bool existed = node.remove_user(req.recipient);
        if (existed) {
          std::error_code ec;
          std::filesystem::remove(
              users_dir + "/" + hex_of(req.recipient) + ".seed", ec);
        }
        return tier::core::encode_admin_user_remove_reply(existed);
      }
      case tier::core::AdminOp::inbox: {
        std::vector<tier::core::AdminInboxMessage> out;
        for (auto& m : node.take_inbox()) {
          tier::core::AdminInboxMessage im;
          im.sender = m.sender;
          im.sender_user = m.sender_user;
          im.recipient_user = m.recipient_user;
          im.suite = static_cast<std::uint8_t>(m.suite);
          im.plaintext = std::move(m.plaintext);
          out.push_back(std::move(im));
        }
        return tier::core::encode_admin_inbox(out);
      }
      case tier::core::AdminOp::subscribe:
        // Handled by the subscribe hook (the connection is kept open); if it
        // ever reaches here, close the connection with no reply.
        return {};
    }
    return {};
  };

  // Periodically report how many peers we know of versus how many we actually
  // hold a connection to, so mesh formation is visible at a glance.
  // Presence: a user is online exactly while it has a live subscriber. A debounce
  // on going offline absorbs a client that reconnects quickly (restart, chat
  // reopen), so we do not flap the directory enrollment on every blip.
  constexpr auto kPresenceOfflineGrace = std::chrono::seconds(3);
  std::map<tier::core::PeerId, std::chrono::steady_clock::time_point> offline_at;

  // A subscribe request's connection is kept open and handed to the hub, keyed
  // by the local user it streams. A user hosted here can be subscribed to even
  // before it is added; delivery just finds no subscriber until one attaches.
  // Attaching marks the user online and cancels any pending offline.
  const auto subscribe_hook = [&hub, &node, &offline_at](
                                  const tier::core::AdminRequest& req,
                                  int fd) -> bool {
    hub.add(req.recipient, fd);
    offline_at.erase(req.recipient);
    node.set_user_presence(req.recipient, true);
    return true;
  };

  // Thin-client gateway: wallet/messenger clients attach here, prove key
  // possession, then exchange sealed messages (the node routes them by recipient
  // pubkey to the attached session or the mailbox, never decrypting) and submit
  // signed transactions. A client delegates to this node (Delegate) and is then
  // enrolled in the network user directory with this node as its home, so a
  // client of ANY node finds it: its sealed messages and its published record
  // are carried node-to-node to and from the home node. Optional: if the socket
  // or mailbox cannot be set up the node runs without it.
  std::optional<tier::node::GatewayServer> gateway;
  const std::string client_sock = resolve_client_socket_path();
  const std::string mailbox_path = resolve_mailbox_path();
  // A client authenticates with its raw identity pubkey; the network routes by
  // its device id = sha256(pubkey). sha256 is one-way, so keep the reverse map
  // for the egress callback (which only learns the device id).
  auto routing_id = [](const tier::gateway::Pubkey& p) {
    const auto d =
        tier::crypto::sha256(tier::crypto::ByteSpan(p.data(), p.size()));
    tier::core::PeerId id{};
    std::copy(d.begin(), d.end(), id.begin());
    return id;
  };
  auto client_routing =
      std::make_shared<std::map<tier::core::PeerId, tier::gateway::Pubkey>>();
  // Register: mark the client reachable through this node. Its directory
  // enrollment comes with its delegation (on_delegate below).
  tier::node::GatewayServer::RegisterFn on_register =
      [&node, client_routing, routing_id](
          const tier::gateway::Pubkey& pk, std::span<const std::uint8_t>) {
        const auto d = routing_id(pk);
        (*client_routing)[d] = pk;
        node.add_local_client(d);
      };
  // Forward a sender's opaque sealed blob to an off-node recipient. The client
  // sealed it; we only relay. sender is the raw pubkey (relay-frame src hint).
  tier::node::GatewayServer::ForwardFn forward =
      [&node, routing_id](const tier::gateway::Pubkey& recipient,
                          const tier::gateway::Pubkey& sender,
                          std::span<const std::uint8_t> sealed) {
        // Queued for directory resolution counts as handed off: the node
        // carries it to the recipient's home node as soon as it is found.
        return node.forward_client_sealed(routing_id(recipient), sender,
                                          sealed) !=
               tier::net::Node::SendResult::failed;
      };
  // Lookup of a client that is not ours: fetch its record from its home node.
  tier::node::GatewayServer::LookupFn lookup =
      [&node](const tier::gateway::Pubkey& pk,
              tier::node::GatewayServer::LookupDone done) {
        node.lookup_client_record(pk, std::move(done));
      };
  // Transfer proxy: drives a client's signed transfer through the payment
  // committee on this node's connections (submit -> votes -> certificate ->
  // commit). Needs this network's genesis for committee 0; without one the
  // gateway answers submits with an error. A node that is itself a committee
  // member votes and commits locally through the hooks kept in `payments`.
  std::optional<tier::node::TransferProxy> transfer_proxy;
  std::optional<tier::node::KeeperService> keeper_service;
  {
    std::optional<tier::codec::CommitteeVersion> committee;
    if (payments.loaded) {
      committee = payments.committee0;
    } else {
      int grc = 0;
      if (auto gen = load_network_genesis(network, "gateway", grc)) {
        committee = gen->committee;
      }
    }
    if (committee) {
      std::optional<tier::node::KeeperService::KeeperRole> keeper_role;
      if (keeper_store) {
        tier::node::KeeperService::KeeperRole kr;
        kr.store = &*keeper_store;
        kr.coins = payments.store.get();
        kr.registry = [&shard]() -> const tier::state::StateView* {
          return shard.service ? &shard.service->state() : nullptr;
        };
        for (std::size_t i = 0; i < payments.genesis_outputs.size(); ++i) {
          const auto& o = payments.genesis_outputs[i];
          if (o.owner.kind == tier::codec::kOwnerKindModule) {
            kr.genesis_coins.emplace_back(static_cast<std::uint16_t>(i), o.owner.id);
          }
        }
        keeper_role = std::move(kr);
      }
      keeper_service.emplace(node, *committee, std::move(keeper_role));
      node.on_keeper_message([&keeper_service](const tier::core::PeerId& from,
                                               std::span<const tier::crypto::Byte> payload) {
        if (keeper_service) {
          keeper_service->on_message(from, payload);
        }
      });
      payments.on_committed = [&keeper_service](const tier::codec::TransferBody& body,
                                                const tier::codec::Certificate& cert) {
        if (keeper_service) {
          keeper_service->on_committed(body, cert);
        }
      };
      // A client's message this node could not carry to the recipient's home
      // node goes to the recipient's keepers instead of being dropped.
      node.on_client_blob_undelivered(
          [&keeper_service](const tier::core::PeerId& user,
                            std::span<const std::uint8_t> blob) {
            if (keeper_service) {
              keeper_service->keep_message(user, blob);
            }
          });
      transfer_proxy.emplace(node, std::move(*committee), payments.local_vote,
                             payments.local_commit);
      node.on_transfer_vote(
          [&transfer_proxy](const tier::core::PeerId& from,
                            std::span<const std::uint8_t> payload) {
            if (transfer_proxy) {
              transfer_proxy->on_vote(payload, from);
            }
          });
      // A registry replica feeds client requests to its own ShardService too.
      if (shard.service) {
        transfer_proxy->set_local_shard(
            [&shard, &node](std::span<const std::uint8_t> frame) {
              if (shard.service) {
                shard.service->handle(
                    std::chrono::steady_clock::now(), node.peer_id(),
                    tier::codec::ByteSpan(frame.data(), frame.size()));
              }
            });
      }
      // Module state queries: a replica here answers locally; answers from the
      // other replicas (shard_message kState) go to the proxy, everything else
      // to the shard as before.
      if (shard.service) {
        transfer_proxy->set_local_state(
            [&shard](std::span<const std::uint8_t> nonce,
                     std::span<const std::uint8_t> query) {
              return shard.service->answer_payload(
                  tier::codec::ByteSpan(nonce.data(), nonce.size()),
                  tier::codec::ByteSpan(query.data(), query.size()));
            });
      }
      node.on_shard_message(
          [&shard, &transfer_proxy](const tier::core::PeerId& from,
                                    std::span<const tier::crypto::Byte> payload) {
            constexpr auto kState = static_cast<tier::crypto::Byte>(
                tier::node::ShardService::Kind::kState);
            if (payload.size() >= 2 && payload[1] == kState) {
              if (transfer_proxy) {
                transfer_proxy->on_shard_state(from, payload.subspan(2));
              }
              return;
            }
            if (shard.service) {
              shard.service->handle(
                  std::chrono::steady_clock::now(), from,
                  tier::codec::ByteSpan(payload.data(), payload.size()));
            }
          });
    }
  }
  tier::node::GatewayServer::SubmitFn submit_fn;
  if (transfer_proxy) {
    submit_fn = [&transfer_proxy](bool is_transfer,
                                  std::span<const std::uint8_t> blob,
                                  tier::node::GatewayServer::SubmitDone done) {
      if (!transfer_proxy) {
        return;
      }
      if (is_transfer) {
        transfer_proxy->submit(blob, std::move(done));
      } else {
        transfer_proxy->submit_shard(blob, std::move(done));
      }
    };
  }
  try {
    gateway.emplace(client_sock, mailbox_path, std::move(submit_fn),
                    std::move(on_register), std::move(forward),
                    std::move(lookup));
    // The [mailbox] limits, set before the first poll (which drops expired mail).
    tier::node::MailboxLimits limits;
    if (config->mailbox) {
      const tier::node::MailboxConfig& mc = *config->mailbox;
      limits.max_bytes = mc.max_bytes.value_or(limits.max_bytes);
      limits.max_messages = mc.max_messages.value_or(limits.max_messages);
      if (mc.ttl_days) {
        limits.ttl_seconds = *mc.ttl_days * 86400;
      }
      limits.max_clients = mc.max_clients.value_or(limits.max_clients);
      limits.max_total_bytes = mc.max_total_bytes.value_or(limits.max_total_bytes);
    }
    gateway->set_mailbox_limits(limits);
    // Clients learn our device id after AuthOk and delegate to it.
    gateway->set_node_id(node.peer_id());
    // Live state of a module (the foundation multisig), agreed by > 1/3 of the
    // committee weight; see TransferProxy::query_module.
    gateway->on_module_query(
        [&transfer_proxy](const tier::gateway::Pubkey& mda,
                          std::vector<std::uint8_t> query,
                          tier::node::GatewayServer::ModuleStateDone done) {
          if (!transfer_proxy) {
            const std::string why = "no genesis for this network on this node";
            done(false, 0, std::vector<std::uint8_t>(why.begin(), why.end()));
            return;
          }
          tier::crypto::Digest256 d{};
          std::copy(mda.begin(), mda.end(), d.begin());
          transfer_proxy->query_module(d, std::move(query), std::move(done));
        });
    gateway->on_keeper([&keeper_service](const tier::gateway::KeeperRequest& req,
                                         tier::node::GatewayServer::KeeperDone done) {
      if (!keeper_service) {
        tier::gateway::KeeperReply r;
        r.op = req.op;
        const std::string why = "no genesis for this network on this node";
        r.data.assign(why.begin(), why.end());
        done(std::move(r));
        return;
      }
      keeper_service->request(req, std::move(done));
    });
    gateway->on_delegate([&node](const tier::gateway::Pubkey& pk,
                                 std::span<const std::uint8_t> credential) {
      return node.add_client_delegation(
          pk, std::vector<std::uint8_t>(credential.begin(), credential.end()));
    });
    // A remote node asks for the record of one of our clients.
    node.on_client_record_request(
        [&gateway](const tier::crypto::Ed25519PublicKey& pk)
            -> std::optional<std::vector<std::uint8_t>> {
          if (!gateway) {
            return std::nullopt;
          }
          return gateway->record_of(pk);
        });
    // Clients that registered before a restart (their records survive in the
    // mailbox) are still relayed for here: restore the routing for each.
    // Bind once: clang-tidy's optional-access analysis loses the emplace above
    // across the node calls in these loops.
    tier::node::GatewayServer& gw = *gateway;
    for (const auto& pk : gw.local_clients()) {
      const auto d = routing_id(pk);
      (*client_routing)[d] = pk;
      node.add_local_client(d);
    }
    // ... and still enrolled in the directory with us as their home.
    for (const auto& del : gw.delegations()) {
      if (!node.add_client_delegation(del.pubkey, del.credential)) {
        std::fprintf(stderr, "client gateway: stored delegation no longer "
                             "verifies; the client re-delegates on connect\n");
      }
    }
    // Egress: a sealed blob relayed in for one of our clients -> hand it to the
    // gateway (queue + deliver if attached). The node never opened it.
    node.on_relay_for_local_client(
        [&gateway, client_routing](const tier::core::PeerId& device,
                                   const tier::core::PeerId& /*src_key*/,
                                   std::span<const std::uint8_t> sealed) {
          if (!gateway) {
            return;
          }
          const auto it = client_routing->find(device);
          if (it != client_routing->end()) {
            gateway->accept_incoming(it->second, sealed);
          }
        });
    // An idle client the gateway forgot: no longer routed or enrolled here.
    gw.on_forget([&node, client_routing, routing_id](const tier::gateway::Pubkey& pk) {
      const auto d = routing_id(pk);
      client_routing->erase(d);
      node.remove_local_client(d);
      node.remove_client_delegation(d);
    });
    {
      const tier::node::MailboxLimits& l = gateway->mailbox_limits();
      std::printf("client gateway: %s (mailbox %s: per recipient %llu bytes, "
                  "%llu messages, kept %llu days; %llu clients; %llu bytes in all)\n",
                  client_sock.c_str(), mailbox_path.c_str(),
                  static_cast<unsigned long long>(l.max_bytes),
                  static_cast<unsigned long long>(l.max_messages),
                  static_cast<unsigned long long>(l.ttl_seconds / 86400),
                  static_cast<unsigned long long>(l.max_clients),
                  static_cast<unsigned long long>(l.max_total_bytes));
    }
  } catch (const std::exception& e) {
    std::printf("client gateway disabled (%s)\n", e.what());
  }
  std::fflush(stdout);

  // Plain pointers for the optional listeners, resolved once: the loop below
  // is long enough that clang-tidy's optional-access analysis cannot follow an
  // `if (opt) opt->...` check through it.
  tier::net::AdminListener* const admin_listener = ptr_or_null(admin);
  tier::node::GatewayServer* const gateway_server = ptr_or_null(gateway);
  tier::node::TransferProxy* const transfer_proxy_ptr =
      ptr_or_null(transfer_proxy);
  tier::node::KeeperService* const keeper_service_ptr = ptr_or_null(keeper_service);
  tier::net::HttpListener* const status_listener = ptr_or_null(witness_http);
  tier::node::ShardService* const shard_service = shard.service.get();
  auto last_status = std::chrono::steady_clock::now();
  install_stop_handlers();
  while (!g_stop.load()) {
    node.poll(200);
    // Route any user messages that arrived during the poll to their handlers
    // (delivering to live subscribers, emitting receipts). Sequential for now.
    dispatcher.drain(app_ctx);
    // Drive the shard engine (view-change timing + periodic catch-up). If a
    // durable append ever failed, the committed state is no longer known to be
    // persisted: stop rather than keep ordering money we could not recover.
    if (shard_service != nullptr) {
      shard_service->tick(std::chrono::steady_clock::now());
      if (!shard_service->persist_ok()) {
        std::fprintf(stderr,
                     "shard: %s - stopping to avoid an unrecoverable committed "
                     "state\n",
                     shard_service->halt_reason());
        return 3;
      }
    }
    if (admin_listener != nullptr) {
      admin_listener->serve(admin_handler, subscribe_hook);
    }
    if (gateway_server != nullptr) {
      gateway_server->poll();
    }
    if (transfer_proxy_ptr != nullptr) {
      transfer_proxy_ptr->tick();
    }
    if (keeper_service_ptr != nullptr) {
      keeper_service_ptr->tick();
    }
    if (status_listener != nullptr) {
      status_listener->serve(witness_handler);
    }
    const auto now = std::chrono::steady_clock::now();
    // Presence maintenance: a client that fully closed its connection makes its
    // user a candidate for offline after the grace window; a re-subscribe before
    // then cancels it. Only flip to offline once the grace elapses and the user
    // still has no subscriber.
    for (const auto& user : hub.reap_closed()) {
      if (!hub.has(user)) {
        offline_at[user] = now + kPresenceOfflineGrace;
      }
    }
    for (auto it = offline_at.begin(); it != offline_at.end();) {
      if (hub.has(it->first)) {
        it = offline_at.erase(it);  // re-subscribed within the grace
      } else if (now >= it->second) {
        node.set_user_presence(it->first, false);
        it = offline_at.erase(it);
      } else {
        ++it;
      }
    }
    if (now - last_status >= std::chrono::seconds(2)) {
      std::printf("status: known=%zu connected=%zu\n", node.membership().size(),
                  node.connected_peers().size());
      std::fflush(stdout);
      last_status = now;
    }
  }
  std::printf("tierd: stopping; closing %zu connection(s)\n", node.connected_peers().size());
  std::fflush(stdout);
  node.close_all_connections();
  return 0;
}

bool parse_port(std::string_view text, std::uint16_t& out) {
  unsigned value = 0;
  const auto* const end = text.data() + text.size();
  const auto result = std::from_chars(text.data(), end, value);
  if (result.ec != std::errc{} || result.ptr != end || value > 65535) {
    return false;
  }
  out = static_cast<std::uint16_t>(value);
  return true;
}

int run_listen(const tier::crypto::NodeIdentity& identity, std::uint16_t port) {
  tier::net::Endpoint ep(identity, "::", port);
  ep.on_handshake(
      [](tier::net::ConnId, bool, const tier::net::PeerId& peer) {
        print_hex("peer connected: ", peer);
        std::fflush(stdout);
      });
  ep.on_message([&ep](tier::net::ConnId conn, const tier::net::PeerId&,
                      std::span<const tier::crypto::Byte> payload) {
    ep.send(conn, payload);  // echo
    std::printf("echoed %zu bytes\n", payload.size());
    std::fflush(stdout);
  });

  print_hex("node id:  ", identity.public_key());
  std::printf("listening on [::]:%u\n", static_cast<unsigned>(ep.local_port()));
  std::fflush(stdout);
  for (;;) {
    ep.poll(1000);
  }
}

int run_connect(const tier::crypto::NodeIdentity& identity, const char* ip,
                std::uint16_t port) {
  tier::net::Endpoint ep(identity, "::", 0);
  const std::vector<tier::crypto::Byte> ping{0x70, 0x69, 0x6E, 0x67};  // "ping"

  bool got_echo = false;
  ep.on_handshake([&ep, &ping](tier::net::ConnId conn, bool initiator,
                               const tier::net::PeerId& peer) {
    print_hex("connected to: ", peer);
    if (initiator) {
      ep.send(conn, ping);
    }
  });
  ep.on_message([&got_echo](tier::net::ConnId, const tier::net::PeerId&,
                            std::span<const tier::crypto::Byte> payload) {
    print_hex("echo:         ", payload);
    got_echo = true;
  });

  print_hex("node id:      ", identity.public_key());
  ep.connect(ip, port);
  for (int i = 0; i < 5000 && !got_echo; ++i) {
    ep.poll(5);
  }
  if (!got_echo) {
    std::fputs("no echo received\n", stderr);
    return 1;
  }
  std::printf("kex group:    %s\n", ep.last_negotiated_group().c_str());
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--version") {
    std::printf("tierd %.*s\n", static_cast<int>(tier::core::version().size()),
                tier::core::version().data());
    return 0;
  }
  if (argc < 2) {
    return usage();
  }

  // Read-only diagnostics that need no node identity (so they do not create a
  // key file as a side effect).
  if (std::string_view(argv[1]) == "networks") {
    if (argc != 2) {
      return usage();
    }
    return run_networks();
  }

  const std::string id_path = resolve_id_path();
  const auto identity_opt = load_or_create_identity(id_path);
  if (!identity_opt) {
    return 2;  // identity could not be loaded or safely created
  }
  const tier::crypto::NodeIdentity& identity = *identity_opt;
  std::printf("id file:  %s\n", id_path.c_str());
  const std::string_view cmd = argv[1];

  if (cmd == "run") {
    std::uint16_t port = 0;
    if ((argc != 3 && argc != 5) || !parse_port(argv[2], port)) {
      return usage();
    }
    if (argc == 5) {
      std::uint16_t seed_port = 0;
      if (!parse_port(argv[4], seed_port)) {
        return usage();
      }
      return run_node(identity, port, argv[3], seed_port, true);
    }
    return run_node(identity, port, nullptr, 0, false);
  }

  if (cmd == "listen") {
    std::uint16_t port = 0;
    if (argc != 3 || !parse_port(argv[2], port)) {
      return usage();
    }
    return run_listen(identity, port);
  }

  if (cmd == "connect") {
    std::uint16_t port = 0;
    if (argc != 4 || !parse_port(argv[3], port)) {
      return usage();
    }
    return run_connect(identity, argv[2], port);
  }

  return usage();
}
