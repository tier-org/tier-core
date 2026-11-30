#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "envelope.hpp"
#include "tier/core/membership.hpp"  // PeerId

namespace tier::agent {

enum class Role : std::uint8_t { agent, collector, both };

struct Config {
  Role role = Role::agent;
  // Path to tierd's admin UNIX socket (the node this agent drives).
  std::string admin_socket = "/run/tierd/tierd.sock";
  // Where this actor's 32-byte Ed25519 identity seed is stored (created on first
  // run). Its user id/address is stable across restarts so peers can target it.
  std::string seed_file = "/var/lib/tier-agent/agent.seed";

  // --- agent role ---
  tier::core::PeerId collector{};  // resolved from the collector's tier address
  bool has_collector = false;
  // Batched shipping: buffer samples and flush one envelope every `interval_secs`
  // (or early once `max_batch` distinct samples are buffered). Gauges collapse to
  // the newest value per key within a batch; events are all retained.
  std::uint32_t interval_secs = 10;
  std::uint32_t max_batch = 256;
  // Optional periodic source (serf-like): run this shell command every interval
  // and parse its stdout as ingest lines. Empty = read ingest lines from stdin.
  std::string exec;

  // --- collector role ---
  // Local store is a directory: a gauge snapshot plus time-segmented event logs
  // (see store.hpp). Retention bounds it - by age and/or total event-log size.
  std::string store_path = "/var/lib/tier-agent/data";
  std::uint64_t retention_secs = 7ULL * 24 * 3600;  // drop data older; 0=keep all
  std::uint64_t max_bytes = 0;                    // event-log size cap; 0 = none
  std::uint32_t snapshot_interval_secs = 60;      // snapshot + sweep cadence
  std::vector<tier::core::PeerId> accept_from;  // allowlist; empty = accept any
  bool keeper_persistence = false;              // opt-in HA (not wired yet)
  // Optional local read interface: a UNIX socket that serves a snapshot of the
  // store (optionally filtered by a request line). Empty = no read socket.
  std::string query_socket;
  // When set, grant this group access to the socket with mode 0660.
  std::string query_socket_group;

  // --- collector web server ---
  bool web_enabled = false;
  std::string web_bind_address = "127.0.0.1";
  std::uint16_t web_port = 8080;
  std::string web_dashboard_config;
};

// Parse the TOML-subset config text. On error returns nullopt and sets `err`.
[[nodiscard]] std::optional<Config> parse_config(const std::string& text,
                                                 std::string& err);

// Parse one ingest line: "<kind> <key> <value...>" where kind is
// gauge|g|event|e. The value is the rest of the line (may contain spaces).
// Returns nullopt on a blank/comment line or a malformed one.
[[nodiscard]] std::optional<Sample> parse_sample_line(const std::string& line);

}  // namespace tier::agent
