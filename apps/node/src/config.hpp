#ifndef TIER_NODE_CONFIG_HPP
#define TIER_NODE_CONFIG_HPP

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Operator configuration read from the node config file (/etc/tier/tierd.toml
// by default, or $TIER_CONFIG). The file is a small, dependency-free subset of
// TOML - enough for the flat operator knobs today, and a strict subset of real
// TOML so the format does not have to change if a parser library is adopted
// later. Supported syntax, one key per line:
//
//   # a comment (also allowed after a value)
//   network = "testnet"            # quoted or bare scalar string
//   preset = "validator"           # named role set (see tier::core preset_roles)
//   version_range = "1.4.0,1.5.0"
//   roles = ["validator", "keeper"]  # inline array of strings
//   seeds = ["[fd00::2]:7777", "10.0.0.2:7777"]
//
//   [witness]                      # a table: the keys below it belong to it
//   listen = "::"                  # HTTP status bind address
//   port = 7776                    # HTTP status port
//
//   [payments]                     # the owned-object payment layer
//   store = "/var/lib/tier/coins"  # durable coin store (LMDB) path
//
//   [shard]                        # the stateful-module shard (foundation multisig)
//   log = "/var/lib/tier/shard.db" # durable committed log (SQLite) path
//
//   [mailbox]                      # what the node keeps for its thin clients
//   max_bytes = 67108864           # queued bytes per recipient
//   max_messages = 10000           # queued messages per recipient
//   ttl_days = 30                  # a queued message older than this is dropped
//   max_clients = 10000            # client records, and delegations, kept;
//                                  # a tenth per local user; one idle for
//                                  # ttl_days with nothing queued is forgotten
//
// Top-level keys must come before the first table header, as in TOML. The
// tables are [witness], [payments], [shard] and [mailbox]. [mailbox] values
// are positive decimal integers; an absent key keeps the built-in default
// (tier::node::MailboxLimits). The presence of [witness]
// enables the witness (see tier::core::witness_activation), so an empty
// [witness] section enables it with the defaults above. [payments] declares the
// payment layer; it still needs the validator role, a `store` path, and a
// genesis for the network (resolved by tier::core::genesis_path_for), all
// checked at wiring time. [shard] declares that this node runs the
// stateful-module shard; it needs only a `log` path. The instance itself (the
// foundation multisig: its initial members, threshold and salt) and the
// committee come from the network genesis, not from this file - so operators
// cannot diverge on the signer set. It still needs the validator role and this
// node to be a committee-0 member, checked at wiring time.
//
// `preset` and `roles` are two ways to express the same setting; if both are
// given the preset wins (see tier::node::resolve_role_set).
//
// Every field is optional: an absent key leaves that knob to its other source.
// The daemon layers sources as CLI > environment > this file > baked default,
// so the file is the canonical home and environment variables override it.
//
// Values are kept as raw strings; the daemon interprets roles and the version
// range through the same code paths as the matching environment variables, so a
// file value and an env value mean exactly the same thing.
namespace tier::node {

// The [witness] table. Present (even empty) = the operator enabled the witness
// on this node; the role and the allowlist still have to agree.
struct WitnessConfig {
  std::string listen = "::";  // "::" or "0.0.0.0" = all interfaces
  std::uint16_t port = 7776;
};

// The [payments] table. Present = this node runs the owned-object payment layer
// (it still needs the validator role and to be a member of committee 0). A
// validator without the table gets it implicitly at /var/lib/tier/coins when
// its network has a genesis, and a committee-0 member likewise gets [shard] at
// /var/lib/tier/shard.db when genesis declares the multisig (main.cpp). `store`
// is the durable coin store path (LMDB) - a per-node operational path. The
// bootstrap file (committee 0 + genesis coins) is NOT configured here: it is a
// per-network artifact resolved by network name (tier::core::genesis_path_for,
// TIER_GENESIS override), exactly like seeds.
struct PaymentsConfig {
  std::string store;  // LMDB coin-store path
};

// The [shard] table. Present = this node runs the stateful-module shard (the
// foundation multisig). `log` is the durable committed-log path (SQLite) - a
// per-node operational path. The multisig instance (members, threshold, salt)
// and the committee come from the network genesis, not from here, so there is
// nothing else to configure.
struct ShardConfig {
  std::string log;  // SQLite committed-log path
};

// The [mailbox] table: limits of the thin-client mailbox (gateway). Each key is
// optional; an unset one keeps its MailboxLimits default (mailbox.hpp).
struct MailboxConfig {
  std::optional<std::uint64_t> max_bytes;
  std::optional<std::uint64_t> max_messages;
  std::optional<std::uint64_t> ttl_days;
  std::optional<std::uint64_t> max_clients;
  std::optional<std::uint64_t> max_total_bytes;
};

struct Config {
  std::optional<std::string> network;
  std::optional<std::string> preset;
  std::optional<std::vector<std::string>> roles;
  std::optional<std::vector<std::string>> seeds;
  std::optional<std::string> version_range;
  std::optional<WitnessConfig> witness;
  std::optional<PaymentsConfig> payments;
  std::optional<ShardConfig> shard;
  std::optional<MailboxConfig> mailbox;
};

namespace detail {

inline std::string_view trim(std::string_view s) {
  const auto is_space = [](char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
  };
  while (!s.empty() && is_space(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && is_space(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

// Drop an unquoted trailing "# comment" from a value, leaving quoted '#' alone.
inline std::string_view strip_comment(std::string_view s) {
  bool in_quote = false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '"') {
      in_quote = !in_quote;
    } else if (s[i] == '#' && !in_quote) {
      return trim(s.substr(0, i));
    }
  }
  return s;
}

// A single scalar: a "quoted" string (returning its contents) or a bare token.
// Sets ok=false if an opening quote has no closing quote.
inline std::string parse_scalar(std::string_view v, bool& ok) {
  ok = true;
  v = trim(v);
  if (v.size() >= 1 && v.front() == '"') {
    if (v.size() < 2 || v.back() != '"') {
      ok = false;
      return {};
    }
    return std::string(v.substr(1, v.size() - 2));
  }
  return std::string(v);
}

// Split the inside of "[...]" on commas that are not inside quotes.
inline std::optional<std::vector<std::string>> parse_array(std::string_view v) {
  v = trim(v);
  if (v.size() < 2 || v.front() != '[' || v.back() != ']') {
    return std::nullopt;
  }
  const std::string_view inner = trim(v.substr(1, v.size() - 2));
  std::vector<std::string> out;
  if (inner.empty()) {
    return out;  // "[]" is a valid empty array
  }
  std::size_t start = 0;
  bool in_quote = false;
  const auto push = [&](std::string_view elem) -> bool {
    elem = trim(elem);
    if (elem.empty()) {
      return true;  // tolerate a trailing comma
    }
    bool ok = false;
    std::string s = parse_scalar(elem, ok);
    if (!ok) {
      return false;
    }
    out.push_back(std::move(s));
    return true;
  };
  for (std::size_t i = 0; i < inner.size(); ++i) {
    if (inner[i] == '"') {
      in_quote = !in_quote;
    } else if (inner[i] == ',' && !in_quote) {
      if (!push(inner.substr(start, i - start))) {
        return std::nullopt;
      }
      start = i + 1;
    }
  }
  if (!push(inner.substr(start))) {
    return std::nullopt;
  }
  return out;
}

// A TCP port: decimal 1..65535, nothing else.
inline std::optional<std::uint16_t> parse_port(std::string_view v) {
  if (v.empty() || v.size() > 5) {
    return std::nullopt;
  }
  unsigned value = 0;
  for (const char c : v) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    value = (value * 10) + static_cast<unsigned>(c - '0');
  }
  if (value == 0 || value > 65535) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(value);
}

// A positive decimal integer no larger than `max`, nothing else.
inline std::optional<std::uint64_t> parse_positive(std::string_view v,
                                                   std::uint64_t max) {
  if (v.empty() || v.size() > 20) {
    return std::nullopt;
  }
  std::uint64_t value = 0;
  for (const char c : v) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    const auto digit = static_cast<std::uint64_t>(c - '0');
    if (value > (max - digit) / 10) {
      return std::nullopt;
    }
    value = (value * 10) + digit;
  }
  if (value == 0) {
    return std::nullopt;
  }
  return value;
}

}  // namespace detail

// Parse the config text. On success returns the Config; on a malformed line or
// an unknown/duplicate key returns std::nullopt and sets `error` to a one-line,
// 1-based diagnostic.
inline std::optional<Config> parse_config(std::string_view text,
                                          std::string& error) {
  Config cfg;
  std::size_t line_no = 0;
  std::size_t pos = 0;
  // The table the following keys belong to: empty = top level.
  std::string table;
  bool witness_listen_set = false;
  bool witness_port_set = false;
  bool payments_store_set = false;
  bool shard_log_set = false;
  const auto fail = [&](const std::string& msg) -> std::optional<Config> {
    error = "line " + std::to_string(line_no) + ": " + msg;
    return std::nullopt;
  };

  while (pos <= text.size()) {
    const std::size_t nl = text.find('\n', pos);
    const std::string_view raw =
        text.substr(pos, nl == std::string_view::npos ? std::string_view::npos
                                                       : nl - pos);
    pos = (nl == std::string_view::npos) ? text.size() + 1 : nl + 1;
    ++line_no;

    const std::string_view line = detail::trim(raw);
    if (line.empty() || line.front() == '#') {
      continue;
    }
    if (line.front() == '[') {
      const std::string_view header = detail::strip_comment(line);
      if (header.size() < 3 || header.back() != ']') {
        return fail("malformed table header");
      }
      const std::string name(detail::trim(header.substr(1, header.size() - 2)));
      if (name != "witness" && name != "payments" && name != "shard" &&
          name != "mailbox") {
        return fail("unknown table [" + name + "]");
      }
      if ((name == "witness" && cfg.witness.has_value()) ||
          (name == "payments" && cfg.payments.has_value()) ||
          (name == "shard" && cfg.shard.has_value()) ||
          (name == "mailbox" && cfg.mailbox.has_value())) {
        return fail("duplicate table [" + name + "]");
      }
      if (name == "witness") {
        cfg.witness = WitnessConfig{};
      } else if (name == "payments") {
        cfg.payments = PaymentsConfig{};
      } else if (name == "shard") {
        cfg.shard = ShardConfig{};
      } else {
        cfg.mailbox = MailboxConfig{};
      }
      table = name;
      continue;
    }
    const std::size_t eq = line.find('=');
    if (eq == std::string_view::npos) {
      return fail("expected key = value");
    }
    const std::string_view key = detail::trim(line.substr(0, eq));
    const std::string_view value =
        detail::strip_comment(detail::trim(line.substr(eq + 1)));
    if (key.empty()) {
      return fail("empty key");
    }
    if (value.empty()) {
      return fail("missing value");
    }

    const bool is_array = value.front() == '[';
    const auto want_scalar = [&](std::optional<std::string>& field)
        -> std::optional<Config> {
      if (field.has_value()) {
        return fail("duplicate key '" + std::string(key) + "'");
      }
      if (is_array) {
        return fail("key '" + std::string(key) + "' expects a string");
      }
      bool ok = false;
      std::string s = detail::parse_scalar(value, ok);
      if (!ok) {
        return fail("unterminated string");
      }
      field = std::move(s);
      return Config{};  // sentinel: success (ignored)
    };
    const auto want_array = [&](std::optional<std::vector<std::string>>& field)
        -> std::optional<Config> {
      if (field.has_value()) {
        return fail("duplicate key '" + std::string(key) + "'");
      }
      if (is_array) {
        auto arr = detail::parse_array(value);
        if (!arr) {
          return fail("malformed array");
        }
        field = std::move(*arr);
      } else {
        // A bare scalar is accepted as a single-element list, so
        // `roles = "transmitter"` works as well as `roles = ["transmitter"]`.
        bool ok = false;
        std::string s = detail::parse_scalar(value, ok);
        if (!ok) {
          return fail("unterminated string");
        }
        field = std::vector<std::string>{std::move(s)};
      }
      return Config{};
    };

    if (table == "witness") {
      if (is_array) {
        return fail("key '" + std::string(key) + "' expects a scalar");
      }
      bool ok = false;
      const std::string v = detail::parse_scalar(value, ok);
      if (!ok) {
        return fail("unterminated string");
      }
      if (key == "listen") {
        if (witness_listen_set) {
          return fail("duplicate key 'listen'");
        }
        if (v.empty()) {
          return fail("'listen' must be an IP address");
        }
        cfg.witness->listen = v;
        witness_listen_set = true;
      } else if (key == "port") {
        if (witness_port_set) {
          return fail("duplicate key 'port'");
        }
        const auto port = detail::parse_port(v);
        if (!port) {
          return fail("'port' must be 1..65535");
        }
        cfg.witness->port = *port;
        witness_port_set = true;
      } else {
        return fail("unknown key '" + std::string(key) + "' in [witness]");
      }
      continue;
    }

    if (table == "payments") {
      if (is_array) {
        return fail("key '" + std::string(key) + "' expects a scalar");
      }
      bool ok = false;
      const std::string v = detail::parse_scalar(value, ok);
      if (!ok) {
        return fail("unterminated string");
      }
      if (v.empty()) {
        return fail("'" + std::string(key) + "' must be a path");
      }
      if (key == "store") {
        if (payments_store_set) {
          return fail("duplicate key 'store'");
        }
        cfg.payments->store = v;
        payments_store_set = true;
      } else {
        return fail("unknown key '" + std::string(key) + "' in [payments]");
      }
      continue;
    }

    if (table == "shard") {
      if (is_array) {
        return fail("key '" + std::string(key) + "' expects a scalar");
      }
      bool ok = false;
      const std::string v = detail::parse_scalar(value, ok);
      if (!ok) {
        return fail("unterminated string");
      }
      if (key == "log") {
        if (shard_log_set) {
          return fail("duplicate key 'log'");
        }
        if (v.empty()) {
          return fail("'log' must be a path");
        }
        cfg.shard->log = v;
        shard_log_set = true;
      } else {
        return fail("unknown key '" + std::string(key) + "' in [shard]");
      }
      continue;
    }

    if (table == "mailbox") {
      if (is_array) {
        return fail("key '" + std::string(key) + "' expects a number");
      }
      bool ok = false;
      const std::string v = detail::parse_scalar(value, ok);
      if (!ok) {
        return fail("unterminated string");
      }
      std::optional<std::uint64_t>* field = nullptr;
      // Bounds keep every value, and ttl_days in seconds, within int64 (SQLite).
      constexpr auto kInt64Max =
          static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
      std::uint64_t max = kInt64Max;
      if (key == "max_bytes") {
        field = &cfg.mailbox->max_bytes;
      } else if (key == "max_messages") {
        field = &cfg.mailbox->max_messages;
      } else if (key == "ttl_days") {
        field = &cfg.mailbox->ttl_days;
        max = kInt64Max / 86400;
      } else if (key == "max_clients") {
        field = &cfg.mailbox->max_clients;
      } else if (key == "max_total_bytes") {
        field = &cfg.mailbox->max_total_bytes;
      } else {
        return fail("unknown key '" + std::string(key) + "' in [mailbox]");
      }
      if (field->has_value()) {
        return fail("duplicate key '" + std::string(key) + "'");
      }
      const auto n = detail::parse_positive(v, max);
      if (!n) {
        return fail("'" + std::string(key) + "' must be a positive integer");
      }
      *field = n;
      continue;
    }

    std::optional<Config> err;
    if (key == "network") {
      err = want_scalar(cfg.network);
    } else if (key == "preset") {
      err = want_scalar(cfg.preset);
    } else if (key == "version_range") {
      err = want_scalar(cfg.version_range);
    } else if (key == "roles") {
      err = want_array(cfg.roles);
    } else if (key == "seeds") {
      err = want_array(cfg.seeds);
    } else {
      return fail("unknown key '" + std::string(key) + "'");
    }
    if (!err) {
      return std::nullopt;  // a helper already set `error`
    }
  }
  return cfg;
}

}  // namespace tier::node

#endif  // TIER_NODE_CONFIG_HPP
