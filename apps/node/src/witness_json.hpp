#ifndef TIER_NODE_WITNESS_JSON_HPP
#define TIER_NODE_WITNESS_JSON_HPP

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "roles.hpp"
#include "tier/core/membership.hpp"
#include "tier/core/witness.hpp"
#include "tier/net/witness_prober.hpp"

// The witness status document served over HTTP (GET / or /status). Free of I/O
// so its shape is unit-tested directly. Schema (version 1):
//
//   {
//     "schema": 1,
//     "network": "mainnet",
//     "generated_unix": 1764800000,
//     "witness": {"id": "<64 hex>", "version": "0.6.0", "started_unix": ...},
//     "probe": {"interval_s": 60, "timeout_s": 5},
//     "summary": {"nodes": 12, "reachable": 11},
//     "nodes": [
//       {"id": "<64 hex>", "roles": ["client", "validator", ...],
//        "version": "0.6.0", "incarnation": 7, "liveness": "alive",
//        "in_membership": true, "first_seen_unix": ...,
//        "probed": true, "reachable": true, "ok": 59, "total": 60,
//        "uptime": 0.9833, "last_ok_unix": ...,
//        "addresses": [
//          {"address": "203.0.113.10:7777", "family": "ipv4", "probed": true,
//           "reachable": true, "ok": 59, "total": 60, "uptime": 0.9833,
//           "last_probe_unix": ..., "last_ok_unix": ...,
//           "handshake_ms": 41.2, "rtt_ms": 20.3, "error": null}]}]
//   }
//
// Counters count probe rounds since this witness started (they are in memory);
// "uptime" is ok/total, or null before the first round. Unix times are null
// when the event has not happened yet. Strings that come from the network (a
// node's version, its addresses) are JSON-escaped.
namespace tier::node {

struct WitnessInfo {
  std::string network;
  tier::core::PeerId self{};
  std::string version;
  std::uint64_t started_unix = 0;
  std::vector<tier::core::PeerId> allowlist;
};

namespace witness_json_detail {

inline void append_escaped(std::string& out, std::string_view s) {
  out += '"';
  for (const char ch : s) {
    const auto c = static_cast<unsigned char>(ch);
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20 || c >= 0x7F) {
          // Control bytes and anything non-ASCII (a peer's free-form string is
          // not guaranteed to be valid UTF-8) are escaped byte by byte.
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  out += '"';
}

inline std::string hex_id(const tier::core::PeerId& id) {
  static const char* const hex = "0123456789abcdef";
  std::string out;
  out.reserve(id.size() * 2);
  for (const auto b : id) {
    out += hex[b >> 4];
    out += hex[b & 0x0F];
  }
  return out;
}

inline void append_uint(std::string& out, std::uint64_t v) {
  out += std::to_string(v);
}

inline void append_time(std::string& out, std::uint64_t unix) {
  if (unix == 0) {
    out += "null";
  } else {
    append_uint(out, unix);
  }
}

inline void append_ratio(std::string& out, std::uint64_t ok,
                         std::uint64_t total) {
  if (total == 0) {
    out += "null";
    return;
  }
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%.4f",
                static_cast<double>(ok) / static_cast<double>(total));
  out += buf;
}

inline void append_ms(std::string& out, std::chrono::microseconds us) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%.1f", static_cast<double>(us.count()) / 1000.0);
  out += buf;
}

inline const char* liveness_name(tier::core::Liveness l) {
  switch (l) {
    case tier::core::Liveness::alive:
      return "alive";
    case tier::core::Liveness::suspect:
      return "suspect";
    case tier::core::Liveness::dead:
      return "dead";
  }
  return "unknown";
}

inline const char* family_of(std::string_view address) {
  return !address.empty() && address.front() == '[' ? "ipv6" : "ipv4";
}

}  // namespace witness_json_detail

inline std::string render_witness_status(
    const WitnessInfo& info, std::uint64_t now_unix,
    const tier::net::WitnessProber::Options& probe,
    const std::vector<tier::net::WitnessProber::PeerStatus>& peers) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  std::size_t reachable = 0;
  for (const auto& p : peers) {
    if (p.reachable) {
      ++reachable;
    }
  }

  std::string out;
  out.reserve(512 + (peers.size() * 512));
  out += "{\"schema\":1,\"network\":";
  append_escaped(out, info.network);
  out += ",\"generated_unix\":";
  append_uint(out, now_unix);
  out += ",\"witness\":{\"id\":\"";
  out += hex_id(info.self);
  out += "\",\"version\":";
  append_escaped(out, info.version);
  out += ",\"started_unix\":";
  append_time(out, info.started_unix);
  out += "},\"probe\":{\"interval_s\":";
  append_uint(out, static_cast<std::uint64_t>(
                       std::chrono::duration_cast<std::chrono::seconds>(
                           probe.interval)
                           .count()));
  out += ",\"timeout_s\":";
  append_uint(out, static_cast<std::uint64_t>(
                       std::chrono::duration_cast<std::chrono::seconds>(
                           probe.timeout)
                           .count()));
  out += "},\"summary\":{\"nodes\":";
  append_uint(out, peers.size());
  out += ",\"reachable\":";
  append_uint(out, reachable);
  out += "},\"nodes\":[";

  bool first_peer = true;
  for (const auto& p : peers) {
    if (!first_peer) {
      out += ',';
    }
    first_peer = false;
    out += "{\"id\":\"";
    out += hex_id(p.id);
    out += "\",\"roles\":[";
    const tier::core::RoleSet roles =
        tier::core::effective_roles(info.allowlist, p.id, p.roles);
    bool first_role = true;
    for (const tier::core::Role r :
         {tier::core::Role::client, tier::core::Role::validator,
          tier::core::Role::keeper, tier::core::Role::transmitter,
          tier::core::Role::communicator, tier::core::Role::witness}) {
      if (tier::core::has_role(roles, r)) {
        if (!first_role) {
          out += ',';
        }
        first_role = false;
        out += '"';
        out += role_name(r);
        out += '"';
      }
    }
    out += "],\"version\":";
    if (p.version.empty()) {
      out += "null";
    } else {
      append_escaped(out, p.version);
    }
    out += ",\"incarnation\":";
    append_uint(out, p.incarnation);
    out += ",\"liveness\":\"";
    out += liveness_name(p.liveness);
    out += "\",\"in_membership\":";
    out += p.in_membership ? "true" : "false";
    out += ",\"first_seen_unix\":";
    append_time(out, p.first_seen_unix);
    out += ",\"probed\":";
    out += p.probed ? "true" : "false";
    out += ",\"reachable\":";
    out += p.reachable ? "true" : "false";
    out += ",\"ok\":";
    append_uint(out, p.ok);
    out += ",\"total\":";
    append_uint(out, p.total);
    out += ",\"uptime\":";
    append_ratio(out, p.ok, p.total);
    out += ",\"last_ok_unix\":";
    append_time(out, p.last_ok_unix);
    out += ",\"addresses\":[";
    bool first_addr = true;
    for (const auto& a : p.addresses) {
      if (!first_addr) {
        out += ',';
      }
      first_addr = false;
      out += "{\"address\":";
      append_escaped(out, a.address);
      out += ",\"family\":\"";
      out += family_of(a.address);
      out += "\",\"probed\":";
      out += a.probed ? "true" : "false";
      out += ",\"reachable\":";
      out += a.reachable ? "true" : "false";
      out += ",\"ok\":";
      append_uint(out, a.ok);
      out += ",\"total\":";
      append_uint(out, a.total);
      out += ",\"uptime\":";
      append_ratio(out, a.ok, a.total);
      out += ",\"last_probe_unix\":";
      append_time(out, a.last_probe_unix);
      out += ",\"last_ok_unix\":";
      append_time(out, a.last_ok_unix);
      out += ",\"handshake_ms\":";
      if (a.last_ok_unix == 0) {
        out += "null";
      } else {
        append_ms(out, a.handshake);
      }
      out += ",\"rtt_ms\":";
      if (a.last_ok_unix == 0) {
        out += "null";
      } else {
        append_ms(out, a.rtt);
      }
      out += ",\"error\":";
      if (a.error.empty()) {
        out += "null";
      } else {
        append_escaped(out, a.error);
      }
      out += '}';
    }
    out += "]}";
  }
  out += "]}\n";
  return out;
}

}  // namespace tier::node

#endif  // TIER_NODE_WITNESS_JSON_HPP
