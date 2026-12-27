#ifndef TIER_NODE_WITNESS_JSON_HPP
#define TIER_NODE_WITNESS_JSON_HPP

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "roles.hpp"
#include "tier/core/membership.hpp"
#include "tier/core/witness.hpp"
#include "tier/core/address.hpp"
#include "tier/ledger/coin_store.hpp"
#include "tier/modules/assets/assets.hpp"
#include "tier/net/witness_prober.hpp"
#include "unspent_coins.hpp"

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

// ---- Spent coins (GET /coins/spent) ----
//
// The committed spends in this node's coin store (a validator's), a page at a
// time in coin_id order:
//
//   GET /coins/spent[?after=<coin_id>|before=<coin_id>][&limit=N]
//
//   {
//     "schema": 1,
//     "network": "mainnet",
//     "generated_unix": 1764800000,
//     "witness": "<64 hex>",
//     "spent": [{"coin": "<64 hex>", "tx": "<64 hex>"}, ...],
//     "more": true
//   }
//
// "tx" is the transaction that spent the coin. Only final spends are listed
// (a coin locked by a vote but not committed is not). `after` / `before` are
// exclusive; the next page is `after=<last coin>`, the previous one
// `before=<first coin>`. "more" says whether another spend lies beyond the page
// in the direction it was read. limit: 1..1000, default 100.

inline constexpr std::size_t kPageDefault = 100;
inline constexpr std::size_t kPageMax = 1000;

struct PageQuery {
  std::optional<tier::ledger::Digest256> after;
  std::optional<tier::ledger::Digest256> before;
  std::size_t limit = kPageDefault;
  std::optional<tier::ledger::Digest256> owner;  // /coins/unspent only
  std::string error;  // non-empty = a bad request
};

namespace witness_json_detail {

inline int hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

inline std::optional<tier::ledger::Digest256> parse_digest(std::string_view s) {
  tier::ledger::Digest256 d{};
  if (s.size() != d.size() * 2) {
    return std::nullopt;
  }
  for (std::size_t i = 0; i < d.size(); ++i) {
    const int hi = hex_value(s[2 * i]);
    const int lo = hex_value(s[(2 * i) + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    d[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return d;
}

// A page size 1..kPageMax in decimal, or nullopt.
inline std::optional<std::size_t> parse_limit(std::string_view value) {
  std::size_t n = 0;
  bool ok = !value.empty() && value.size() <= 4;
  for (const char c : value) {
    ok = ok && c >= '0' && c <= '9';
    if (ok) {
      n = (n * 10) + static_cast<std::size_t>(c - '0');
    }
  }
  if (!ok || n == 0 || n > kPageMax) {
    return std::nullopt;
  }
  return n;
}

}  // namespace witness_json_detail

// Parse the query string of a paged view (GET /coins/spent, /coins/unspent).
// Unknown keys are ignored.
inline PageQuery parse_page_query(std::string_view query) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  PageQuery q;
  while (!query.empty()) {
    const std::size_t amp = query.find('&');
    const std::string_view pair = query.substr(0, amp);
    query = amp == std::string_view::npos ? std::string_view() : query.substr(amp + 1);
    const std::size_t eq = pair.find('=');
    const std::string_view key = pair.substr(0, eq);
    const std::string_view value =
        eq == std::string_view::npos ? std::string_view() : pair.substr(eq + 1);
    if (key == "after" || key == "before") {
      const auto d = parse_digest(value);
      if (!d) {
        q.error = std::string(key) + " must be a 64-hex coin id";
        return q;
      }
      (key == "after" ? q.after : q.before) = d;
    } else if (key == "limit") {
      const auto n = parse_limit(value);
      if (!n) {
        q.error = "limit must be 1.." + std::to_string(kPageMax);
        return q;
      }
      q.limit = *n;
    } else if (key == "owner") {
      // A key address or a multisig (module) address, either form.
      auto id = tier::core::id_from_address(value);
      if (!id) {
        id = tier::core::module_id_from_address(value);
      }
      if (!id) {
        q.error = "owner must be a tier address";
        return q;
      }
      q.owner = id;
    }
  }
  if (q.after && q.before) {
    q.error = "give after or before, not both";
  }
  return q;
}

inline std::string render_spent_page(const WitnessInfo& info, std::uint64_t now_unix,
                                     const tier::ledger::SpentPage& page) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  std::string out;
  out.reserve(160 + (page.entries.size() * 150));
  out += "{\"schema\":1,\"network\":";
  append_escaped(out, info.network);
  out += ",\"generated_unix\":";
  append_uint(out, now_unix);
  out += ",\"witness\":\"";
  out += hex_id(info.self);
  out += "\",\"spent\":[";
  bool first = true;
  for (const auto& e : page.entries) {
    out += first ? "" : ",";
    first = false;
    out += "{\"coin\":\"";
    out += hex_id(e.coin_id);
    out += "\",\"tx\":\"";
    out += hex_id(e.tx_hash);
    out += "\"}";
  }
  out += "],\"more\":";
  out += page.more ? "true" : "false";
  out += "}\n";
  return out;
}

// ---- Unspent coins (GET /coins/unspent) ----
//
// The unspent coins this node holds as a keeper: multisig coins, payments kept
// with `--keep`, and unspent genesis coins of multisigs. Paged like
// /coins/spent (after / before / limit); `owner=<address>` (a key or a
// multisig address) keeps only that owner's coins:
//
//   {
//     "schema": 1, "network": "mainnet", "generated_unix": ..., "witness": "<64 hex>",
//     "unspent": [{"coin": "<64 hex>", "tx": "<64 hex>" | null,
//                  "genesis": <index> | null, "owner": "<address>",
//                  "owner_kind": "key" | "module" | "other", "asset": "<asset address>",
//                  "amount": "1000", "state": "unspent" | "locked"}, ...],
//     "more": false
//   }
//
// "tx" is the transfer that created the coin (null for a genesis coin).
// "amount" is a decimal string (a u64 does not fit a JSON number exactly).
// "owner" is the tier address (a module's address for a multisig; 64 hex for
// any other owner kind). "locked": a vote locked the coin to a spend that is
// not final yet. A coin this node's validator has seen spent is not listed.
//
// Errors of both views: 400 {"error": "..."} for a bad query (a malformed
// after/before/owner, limit out of range, after with before, owner on
// /coins/spent); 404 {"error": "..."} when the node has no coin store
// (/coins/spent) or is not a keeper (/coins/unspent).

inline std::string render_unspent_page(const WitnessInfo& info, std::uint64_t now_unix,
                                       const UnspentPage& page) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  std::string out;
  out.reserve(160 + (page.coins.size() * 320));
  out += "{\"schema\":1,\"network\":";
  append_escaped(out, info.network);
  out += ",\"generated_unix\":";
  append_uint(out, now_unix);
  out += ",\"witness\":\"";
  out += hex_id(info.self);
  out += "\",\"unspent\":[";
  bool first = true;
  for (const auto& c : page.coins) {
    out += first ? "" : ",";
    first = false;
    out += "{\"coin\":\"";
    out += hex_id(c.coin_id);
    out += "\",\"tx\":";
    if (c.tx_hash) {
      out += '"';
      out += hex_id(*c.tx_hash);
      out += '"';
    } else {
      out += "null";
    }
    out += ",\"genesis\":";
    if (c.genesis_index) {
      append_uint(out, *c.genesis_index);
    } else {
      out += "null";
    }
    const auto& owner = c.output.owner;
    out += ",\"owner\":\"";
    if (owner.kind == tier::codec::kOwnerKindSingleKey) {
      out += tier::core::address_from_id(owner.id);
      out += "\",\"owner_kind\":\"key\"";
    } else if (owner.kind == tier::codec::kOwnerKindModule) {
      out += tier::core::module_address_from_id(owner.id);
      out += "\",\"owner_kind\":\"module\"";
    } else {
      out += hex_id(owner.id);
      out += "\",\"owner_kind\":\"other\"";
    }
    out += ",\"asset\":\"";
    out += tier::core::asset_address_from_id(c.output.asset_id);
    out += "\",\"amount\":\"";
    append_uint(out, c.output.amount);
    out += "\",\"state\":\"";
    out += c.locked ? "locked" : "unspent";
    out += "\"}";
  }
  out += "],\"more\":";
  out += page.more ? "true" : "false";
  out += "}\n";
  return out;
}

// ---- Assets (GET /assets/<address>) ----
//
// One asset as this node's registry shard replica has it
// (docs-internal/stateful-modules-shards-design.md 7.1), by its asset address
// (tier::core::asset_address_from_id; "tiera1..." also accepted). The list of
// all assets is GET /assets (below).
//
//   GET /assets/<asset address>
//
//   {"schema": 1, "network": "mainnet", "generated_unix": ..., "witness": "<64 hex>",
//    "asset": <asset>}
//
//   <asset> = {"address": "<asset address>", "ticker": "USDX", "name": "...",
//              "uri": "...", "metadata_hash": "<64 hex>" | null, "decimals": 6,
//              "caps": ["freezable", "seizable", "pausable"], "max_supply": "..." | null,
//              "minted": "...", "paused": false, "creator": "<64 hex key>",
//              "creator_address": "<tier address>" | null (the built-ins),
//              "mint_authority": <authority> | null, "freeze_authority": ...,
//              "update_authority": ..., "nonce": 3}
//   <authority> = {"kind": "key", "key": "<64 hex>", "address": "<tier address>"}
//               | {"kind": "multisig", "address": "<tier module address>"}
//
// Amounts (max_supply, minted) are decimal strings in minimal units; a display
// amount is the value / 10^decimals. "minted" does not drop when coins are
// burned (sent to the burn address). Errors: 400 for a bad address, 404
// for an unknown asset or a node that does not run the registry shard.

namespace witness_json_detail {

// A string the registry checked is UTF-8 without control characters: its
// non-ASCII bytes go out as they are (append_escaped would split them).
inline void append_escaped_utf8(std::string& out, std::string_view s) {
  out += '"';
  for (const char ch : s) {
    if (ch == '"' || ch == '\\') {
      out += '\\';
      out += ch;
    } else if (static_cast<unsigned char>(ch) < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
      out += buf;
    } else {
      out += ch;
    }
  }
  out += '"';
}

inline void append_authority(std::string& out,
                             const std::optional<tier::modules::assets::Authority>& a) {
  if (!a) {
    out += "null";
    return;
  }
  if (a->kind == tier::modules::assets::kAuthorityKey) {
    out += "{\"kind\":\"key\",\"key\":\"";
    out += hex_id(a->id);
    out += "\",\"address\":\"";
    out += tier::core::address_from_id(a->id);
  } else {
    out += "{\"kind\":\"multisig\",\"address\":\"";
    out += tier::core::module_address_from_id(a->id);
  }
  out += "\"}";
}

inline void append_asset(std::string& out,
                              const tier::modules::assets::Asset& i) {
  namespace assets = tier::modules::assets;
  out += "{\"address\":\"";
  out += tier::core::asset_address_from_id(i.asset_id);
  out += "\",\"ticker\":";
  append_escaped(out, i.meta.ticker);
  out += ",\"name\":";
  append_escaped_utf8(out, i.meta.name);
  out += ",\"uri\":";
  append_escaped(out, i.meta.uri);
  out += ",\"metadata_hash\":";
  if (i.meta.metadata_hash == tier::ledger::Digest256{}) {
    out += "null";
  } else {
    out += '"';
    out += hex_id(i.meta.metadata_hash);
    out += '"';
  }
  out += ",\"decimals\":";
  append_uint(out, i.decimals);
  out += ",\"caps\":[";
  bool first = true;
  const auto cap = [&](std::uint8_t bit, const char* name) {
    if ((i.caps & bit) != 0) {
      out += first ? "\"" : ",\"";
      out += name;
      out += '"';
      first = false;
    }
  };
  cap(assets::kCapFreezable, "freezable");
  cap(assets::kCapSeizable, "seizable");
  cap(assets::kCapPausable, "pausable");
  out += "],\"max_supply\":";
  if (i.max_supply) {
    out += '"';
    append_uint(out, *i.max_supply);
    out += '"';
  } else {
    out += "null";
  }
  out += ",\"minted\":\"";
  append_uint(out, i.minted);
  out += "\",\"paused\":";
  out += i.paused ? "true" : "false";
  out += ",\"creator\":\"";
  out += hex_id(i.creator);
  // The built-ins have no creator (an all-zero key): no address.
  if (i.creator == decltype(i.creator){}) {
    out += "\",\"creator_address\":null";
  } else {
    out += "\",\"creator_address\":\"";
    out += tier::core::address_from_id(i.creator);
    out += '"';
  }
  out += ",\"mint_authority\":";
  append_authority(out, i.mint_authority);
  out += ",\"freeze_authority\":";
  append_authority(out, i.freeze_authority);
  out += ",\"update_authority\":";
  append_authority(out, i.update_authority);
  out += ",\"nonce\":";
  append_uint(out, i.nonce);
  out += '}';
}

inline void append_head(std::string& out, const WitnessInfo& info, std::uint64_t now_unix) {
  out += "{\"schema\":1,\"network\":";
  append_escaped(out, info.network);
  out += ",\"generated_unix\":";
  append_uint(out, now_unix);
  out += ",\"witness\":\"";
  out += hex_id(info.self);
  out += '"';
}

}  // namespace witness_json_detail

// The asset id in a GET /assets/<address> path tail, or nullopt.
inline std::optional<tier::codec::AssetId> parse_asset_id(std::string_view tail) {
  return tier::core::asset_id_from_address(tail);
}

inline std::string render_asset(const WitnessInfo& info, std::uint64_t now_unix,
                                const tier::modules::assets::Asset& i) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  std::string out;
  out.reserve(760);
  append_head(out, info, now_unix);
  out += ",\"asset\":";
  append_asset(out, i);
  out += "}\n";
  return out;
}

// ---- Asset list (GET /assets) ----
//
// The network's assets from this node's registry shard replica, in asset id
// order, the built-ins (BYTE, TIER) first; each entry is the object of
// GET /assets/<address>. Paged forward only: `after=<asset address>` (the
// last asset of the previous page) and `limit` (1..1000, 100 by default);
// `more` says whether another asset lies beyond the page:
//   { "schema": 1, "network": "...", "generated_unix": N, "witness": "<hex>",
//     "assets": [ { "address": "...", "ticker": "...", ... }, ... ],
//     "more": false }
// Errors: 400 for a bad query, 404 for a node that does not run the registry
// shard, 500 for a corrupt registry record.
struct AssetPageQuery {
  std::optional<tier::codec::AssetId> after;
  std::size_t limit = kPageDefault;
  std::string error;  // non-empty = a bad request
};

// Parse the query string of GET /assets. Unknown keys are ignored.
inline AssetPageQuery parse_asset_page_query(std::string_view query) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  AssetPageQuery q;
  while (!query.empty()) {
    const std::size_t amp = query.find('&');
    const std::string_view pair = query.substr(0, amp);
    query = amp == std::string_view::npos ? std::string_view() : query.substr(amp + 1);
    const std::size_t eq = pair.find('=');
    const std::string_view key = pair.substr(0, eq);
    const std::string_view value =
        eq == std::string_view::npos ? std::string_view() : pair.substr(eq + 1);
    if (key == "after") {
      q.after = parse_asset_id(value);
      if (!q.after) {
        q.error = "after must be an asset address";
        return q;
      }
    } else if (key == "limit") {
      const auto n = parse_limit(value);
      if (!n) {
        q.error = "limit must be 1.." + std::to_string(kPageMax);
        return q;
      }
      q.limit = *n;
    }
  }
  return q;
}

inline std::string render_asset_page(const WitnessInfo& info, std::uint64_t now_unix,
                                     const tier::modules::assets::AssetPage& page) {
  using namespace witness_json_detail;  // NOLINT(google-build-using-namespace)
  std::string out;
  out.reserve(160 + (page.assets.size() * 760));
  append_head(out, info, now_unix);
  out += ",\"assets\":[";
  bool first = true;
  for (const auto& a : page.assets) {
    out += first ? "" : ",";
    first = false;
    append_asset(out, a);
  }
  out += "],\"more\":";
  out += page.more ? "true" : "false";
  out += "}\n";
  return out;
}

}  // namespace tier::node

#endif  // TIER_NODE_WITNESS_JSON_HPP
