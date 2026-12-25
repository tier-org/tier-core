// Witness role, transport-free parts: the allowlist and activation rule
// (tier::core), the prober state machine on a fake transport and clock, the
// [witness] config table, the JSON status document and the HTTP framing.
#include <chrono>
#include <cstdio>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "config.hpp"
#include "roles.hpp"
#include "tier/core/membership.hpp"
#include "tier/core/witness.hpp"
#include "tier/net/http_listener.hpp"
#include "tier/net/witness_prober.hpp"
#include "witness_json.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::core::PeerId;
using tier::core::PeerInfo;
using tier::core::Role;
using tier::core::role_bit;
using tier::core::RoleSet;
using tier::net::WitnessProber;
using Clock = WitnessProber::Clock;
using std::chrono::milliseconds;

PeerId id_of(std::uint8_t b) {
  PeerId id{};
  id.fill(b);
  return id;
}

std::string hex(const PeerId& id) {
  static const char* const digits = "0123456789abcdef";
  std::string out;
  for (const auto b : id) {
    out += digits[b >> 4];
    out += digits[b & 0x0F];
  }
  return out;
}

constexpr RoleSet kValidator = static_cast<RoleSet>(
    role_bit(Role::client) | role_bit(Role::validator) |
    role_bit(Role::transmitter) | role_bit(Role::communicator));

PeerInfo record(const PeerId& id, RoleSet roles,
                std::vector<std::string> addresses) {
  PeerInfo p;
  p.id = id;
  p.roles = roles;
  p.addresses = std::move(addresses);
  p.version = "0.6.0";
  p.incarnation = 3;
  return p;
}

// A transport that records dials and lets the test decide what completes.
struct FakeTransport {
  struct Dial {
    std::string ip;
    std::uint16_t port = 0;
    tier::net::ConnId conn = 0;
  };
  std::vector<Dial> dials;
  std::vector<tier::net::ConnId> abandoned;
  tier::net::ConnId next = 1;
  std::string refuse_ip;  // dial returns nullopt for this host

  WitnessProber::Transport make() {
    WitnessProber::Transport t;
    t.dial = [this](const std::string& ip,
                    std::uint16_t port) -> std::optional<tier::net::ConnId> {
      if (ip == refuse_ip) {
        return std::nullopt;
      }
      dials.push_back({ip, port, next});
      return next++;
    };
    t.abandon = [this](tier::net::ConnId c) { abandoned.push_back(c); };
    return t;
  }

  std::optional<tier::net::ConnId> conn_for(const std::string& ip) const {
    for (auto it = dials.rbegin(); it != dials.rend(); ++it) {
      if (it->ip == ip) {
        return it->conn;
      }
    }
    return std::nullopt;
  }
};

const WitnessProber::PeerStatus* find_peer(
    const std::vector<WitnessProber::PeerStatus>& all, const PeerId& id) {
  for (const auto& p : all) {
    if (p.id == id) {
      return &p;
    }
  }
  return nullptr;
}

const WitnessProber::AddressStatus* find_addr(
    const WitnessProber::PeerStatus& p, const std::string& address) {
  for (const auto& a : p.addresses) {
    if (a.address == address) {
      return &a;
    }
  }
  return nullptr;
}

void test_allowlist() {
  const PeerId a = id_of(0xa1);
  const PeerId b = id_of(0xb2);

  const auto two = tier::core::parse_witness_list(hex(a) + ", " + hex(b) + "," +
                                                  hex(a));
  check(two && two->size() == 2 && (*two)[0] == a && (*two)[1] == b,
        "allowlist: two ids parsed, duplicate kept once");
  const auto empty = tier::core::parse_witness_list("  ");
  check(empty && empty->empty(), "allowlist: blank spec is an empty list");
  check(!tier::core::parse_witness_list(hex(a).substr(1)),
        "allowlist: short id rejected");
  std::string upper = hex(a);
  upper[0] = 'A';
  check(!tier::core::parse_witness_list(upper), "allowlist: uppercase rejected");
  check(!tier::core::parse_witness_list(hex(a) + "zz"),
        "allowlist: garbage rejected");

  // The baked lists: mainnet carries the foundation's witnesses, testnet none,
  // a private network none.
  const auto mainnet = tier::core::network_witnesses("mainnet");
  check(mainnet.size() == 3, "allowlist: mainnet bakes three witnesses");
  check(tier::core::network_witnesses("testnet").empty(),
        "allowlist: testnet has none");
  check(tier::core::network_witnesses("my-private-net").empty(),
        "allowlist: private network has none");

  const std::vector<PeerId> list{a};
  const RoleSet with_witness =
      static_cast<RoleSet>(kValidator | role_bit(Role::witness));
  check(tier::core::effective_roles(list, a, with_witness) == with_witness,
        "effective roles: listed node keeps the witness bit");
  check(tier::core::effective_roles(list, b, with_witness) == kValidator,
        "effective roles: unlisted node loses the witness bit");
  check(tier::core::effective_roles(list, b, kValidator) == kValidator,
        "effective roles: other bits untouched");

  check(!tier::core::is_infrastructure(role_bit(Role::witness)),
        "witness bit alone is not infrastructure");
  check(tier::core::is_infrastructure(with_witness),
        "a validator with the witness bit stays infrastructure");
  check(tier::core::has_role(tier::core::kAllRoles, Role::witness),
        "ganesha (kAllRoles) includes witness");
  check(!tier::core::has_role(*tier::core::preset_roles("validator"),
                              Role::witness),
        "validator preset does not include witness");
}

void test_activation() {
  const PeerId self = id_of(0x11);
  const std::vector<PeerId> listed{self};
  const std::vector<PeerId> other{id_of(0x22)};
  const RoleSet all = tier::core::kAllRoles;
  const RoleSet without = static_cast<RoleSet>(all & ~role_bit(Role::witness));

  auto act = tier::core::witness_activation(all, true, listed, self);
  check(act.active && act.roles == all && act.reason.empty(),
        "activation: role + config + listed -> active");

  act = tier::core::witness_activation(all, false, listed, self);
  check(!act.active && act.roles == without && !act.reason.empty(),
        "activation: no [witness] section -> inactive, bit dropped, reason");

  act = tier::core::witness_activation(all, true, other, self);
  check(!act.active && act.roles == without && !act.reason.empty(),
        "activation: not listed -> inactive, bit dropped, reason");

  act = tier::core::witness_activation(kValidator, true, listed, self);
  check(!act.active && act.roles == kValidator && act.reason.empty(),
        "activation: role not requested -> inactive, nothing to report");
}

void test_prober_rounds() {
  const PeerId self = id_of(0x01);
  const PeerId v = id_of(0x40);
  FakeTransport ft;
  WitnessProber::Options o;
  o.interval = milliseconds(1000);
  o.timeout = milliseconds(200);
  o.sync_interval = milliseconds(0);
  o.retention = milliseconds(3000);
  WitnessProber prober(self, o, ft.make());

  std::vector<PeerInfo> view{
      record(v, kValidator, {"203.0.113.1:7777", "[2001:db8::1]:7777"}),
      record(id_of(0x50), role_bit(Role::client), {"198.51.100.9:7777"}),
      record(id_of(0x60), role_bit(Role::witness), {"198.51.100.8:7777"}),
      record(self, tier::core::kAllRoles, {"192.0.2.1:7777"}),
  };
  const auto records = [&view] { return view; };

  const auto t0 = Clock::now();
  prober.tick(t0, 1000, records);
  auto st = prober.status();
  check(st.size() == 1 && st[0].id == v,
        "prober: only backbone peers tracked (not clients, witness-only, self)");
  check(!st.empty() && st[0].first_seen_unix == 1000, "prober: first seen");

  // After one full interval the round is surely due: both addresses dialed.
  auto t = t0 + o.interval;
  prober.tick(t, 1001, records);
  check(ft.dials.size() == 2, "prober: one probe per address");
  check(prober.in_flight() == 2, "prober: both probes in flight");
  const auto c4 = ft.conn_for("203.0.113.1");
  const auto c6 = ft.conn_for("2001:db8::1");
  check(c4 && c6, "prober: v4 and v6 dialed (brackets stripped)");

  // v4 answers with the right identity; v6 never does.
  prober.on_outcome(1001, *c4, v, std::chrono::microseconds(41000),
                    std::chrono::microseconds(20000));
  t += milliseconds(250);
  prober.tick(t, 1002, records);
  check(!ft.abandoned.empty() && ft.abandoned.back() == *c6,
        "prober: timed-out probe abandoned");
  st = prober.status();
  const auto* p = find_peer(st, v);
  check(p && p->probed && p->reachable && p->ok == 1 && p->total == 1,
        "prober: round reachable when any address answered");
  const auto* a4 = p ? find_addr(*p, "203.0.113.1:7777") : nullptr;
  const auto* a6 = p ? find_addr(*p, "[2001:db8::1]:7777") : nullptr;
  check(a4 && a4->reachable && a4->ok == 1 && a4->total == 1 &&
            a4->handshake.count() == 41000 && a4->rtt.count() == 20000 &&
            a4->error.empty(),
        "prober: v4 address ok with timings");
  check(a6 && !a6->reachable && a6->ok == 0 && a6->total == 1 &&
            a6->error == "timeout",
        "prober: v6 address timed out");

  // Next round: v4 answers with someone else's identity, v6 refuses to dial.
  ft.refuse_ip = "2001:db8::1";
  t += o.interval;
  prober.tick(t, 1062, records);
  const auto c4b = ft.conn_for("203.0.113.1");
  check(c4b && *c4b != *c4, "prober: second round dialed");
  prober.on_outcome(1062, *c4b, id_of(0x99), {}, {});
  st = prober.status();
  p = find_peer(st, v);
  a4 = p ? find_addr(*p, "203.0.113.1:7777") : nullptr;
  a6 = p ? find_addr(*p, "[2001:db8::1]:7777") : nullptr;
  check(a4 && !a4->reachable && a4->error == "wrong_identity" && a4->ok == 1 &&
            a4->total == 2,
        "prober: wrong identity is a failure");
  check(a6 && a6->error == "dial_failed" && a6->total == 2,
        "prober: dial failure recorded");
  check(p && !p->reachable && p->ok == 1 && p->total == 2,
        "prober: round unreachable when no address answered");

  // An outcome for an unknown handle is ignored.
  prober.on_outcome(1063, 9999, v, {}, {});

  // The node leaves the view: still tracked (shown as gone) and probed at its
  // last addresses, then forgotten after the retention window.
  view.clear();
  t += milliseconds(10);
  prober.tick(t, 1063, records);
  st = prober.status();
  p = find_peer(st, v);
  check(p && !p->in_membership && p->addresses.size() == 2,
        "prober: departed node kept with its last addresses");
  t += o.retention + milliseconds(10);
  prober.tick(t, 1070, records);
  check(prober.status().empty(), "prober: departed node forgotten after retention");
  check(prober.in_flight() == 0, "prober: no probe left in flight for it");
}

void test_prober_bounds() {
  FakeTransport ft;
  WitnessProber::Options o;
  o.interval = milliseconds(1000);
  o.timeout = milliseconds(200);
  o.sync_interval = milliseconds(0);
  o.max_peers = 2;
  o.max_addresses = 1;
  o.max_in_flight = 1;
  WitnessProber prober(id_of(0x01), o, ft.make());
  std::vector<PeerInfo> view{
      record(id_of(0x10), kValidator, {"10.0.0.1:7777", "10.0.0.2:7777"}),
      record(id_of(0x20), kValidator, {"[::]:7777", "10.0.0.3:7777"}),
      record(id_of(0x30), kValidator, {"10.0.0.4:7777"}),
  };
  const auto records = [&view] { return view; };
  const auto t0 = Clock::now();
  prober.tick(t0, 1, records);
  const auto st = prober.status();
  check(st.size() == 2, "bounds: tracked peers capped");
  const auto* p1 = find_peer(st, id_of(0x10));
  const auto* p2 = find_peer(st, id_of(0x20));
  check(p1 && p1->addresses.size() == 1, "bounds: addresses per peer capped");
  check(p2 && p2->addresses.size() == 1 &&
            p2->addresses[0].address == "10.0.0.3:7777",
        "bounds: wildcard address skipped");
  prober.tick(t0 + o.interval, 2, records);
  check(prober.in_flight() == 1, "bounds: probes in flight capped");
}

void test_config() {
  std::string err;
  auto cfg = tier::node::parse_config(
      "preset = \"ganesha\"\n"
      "[witness]\n"
      "listen = \"0.0.0.0\"   # all IPv4\n"
      "port = 9090\n",
      err);
  check(cfg && cfg->preset && *cfg->preset == "ganesha",
        "config: top-level key before the table");
  check(cfg && cfg->witness && cfg->witness->listen == "0.0.0.0" &&
            cfg->witness->port == 9090,
        "config: [witness] listen and port");

  cfg = tier::node::parse_config("[witness]\n", err);
  check(cfg && cfg->witness && cfg->witness->listen == "::" &&
            cfg->witness->port == 7776,
        "config: empty [witness] enables with defaults");

  cfg = tier::node::parse_config("preset = \"client\"\n", err);
  check(cfg && !cfg->witness, "config: no table, no witness");

  const auto fails = [](const char* text) {
    std::string e;
    return !tier::node::parse_config(text, e).has_value();
  };
  check(fails("[keeper]\n"), "config: unknown table rejected");
  check(fails("[witness]\n[witness]\n"), "config: duplicate table rejected");
  check(fails("[witness\n"), "config: malformed header rejected");
  check(fails("[witness]\nport = 0\n"), "config: port 0 rejected");
  check(fails("[witness]\nport = 70000\n"), "config: port out of range");
  check(fails("[witness]\nport = \"80a\"\n"), "config: non-numeric port");
  check(fails("[witness]\nlisten = [\"::\"]\n"), "config: array listen rejected");
  check(fails("[witness]\nbogus = 1\n"), "config: unknown key in table");
  check(fails("[witness]\nport = 1\nport = 2\n"), "config: duplicate key in table");
  check(fails("[witness]\npreset = \"client\"\n"),
        "config: top-level key after a table belongs to the table");
}

void test_json() {
  tier::node::WitnessInfo info;
  info.network = "mainnet";
  info.self = id_of(0x01);
  info.version = "0.6.0";
  info.started_unix = 1700000000;
  info.allowlist = {id_of(0x01)};

  WitnessProber::PeerStatus p;
  p.id = id_of(0x40);
  p.roles = static_cast<RoleSet>(kValidator | role_bit(Role::witness));
  p.version = "0.6.0\"\n\x01";
  p.incarnation = 7;
  p.in_membership = true;
  p.first_seen_unix = 1700000001;
  p.probed = true;
  p.reachable = true;
  p.ok = 1;
  p.total = 3;
  p.last_ok_unix = 1700000060;
  WitnessProber::AddressStatus a;
  a.address = "203.0.113.1:7777";
  a.probed = true;
  a.reachable = true;
  a.ok = 1;
  a.total = 3;
  a.last_probe_unix = 1700000060;
  a.last_ok_unix = 1700000060;
  a.handshake = std::chrono::microseconds(41234);
  a.rtt = std::chrono::microseconds(20000);
  p.addresses.push_back(a);
  WitnessProber::AddressStatus b;
  b.address = "[2001:db8::1]:7777";
  b.probed = true;
  b.total = 3;
  b.last_probe_unix = 1700000060;
  b.error = "timeout";
  p.addresses.push_back(b);

  WitnessProber::Options o;
  const std::string json = tier::node::render_witness_status(
      info, 1700000061, o, std::vector<WitnessProber::PeerStatus>{p});
  const auto has = [&json](const char* s) {
    return json.find(s) != std::string::npos;
  };
  check(has("\"schema\":1"), "json: schema");
  check(has("\"network\":\"mainnet\""), "json: network");
  check(has("\"generated_unix\":1700000061"), "json: generated time");
  check(has(("\"witness\":{\"id\":\"" + hex(id_of(0x01)) + "\"").c_str()),
        "json: witness id");
  check(has("\"probe\":{\"interval_s\":60,\"timeout_s\":5}"), "json: probe");
  check(has("\"summary\":{\"nodes\":1,\"reachable\":1}"), "json: summary");
  check(has("\"roles\":[\"client\",\"validator\",\"transmitter\","
            "\"communicator\"]"),
        "json: unlisted node's witness bit not reported");
  check(has("\"version\":\"0.6.0\\\"\\n\\u0001\""),
        "json: network-supplied string escaped");
  check(has("\"uptime\":0.3333"), "json: uptime ratio");
  check(has("\"family\":\"ipv4\""), "json: ipv4 family");
  check(has("\"family\":\"ipv6\""), "json: ipv6 family");
  check(has("\"handshake_ms\":41.2,\"rtt_ms\":20.0,\"error\":null"),
        "json: timings on a reachable address");
  check(has("\"handshake_ms\":null,\"rtt_ms\":null,\"error\":\"timeout\""),
        "json: no timings before a success, error reported");
  check(has("\"last_ok_unix\":null"), "json: missing time is null");

  // Braces and brackets balance outside strings: a cheap well-formedness check.
  int depth = 0;
  bool in_str = false;
  bool escaped = false;
  bool balanced = true;
  for (const char c : json) {
    if (in_str) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        in_str = false;
      } else if (static_cast<unsigned char>(c) < 0x20) {
        balanced = false;  // raw control byte inside a string
      }
      continue;
    }
    if (c == '"') {
      in_str = true;
    } else if (c == '{' || c == '[') {
      ++depth;
    } else if (c == '}' || c == ']') {
      balanced = balanced && --depth >= 0;
    }
  }
  check(balanced && depth == 0 && !in_str, "json: well-formed nesting");

  const std::string none = tier::node::render_witness_status(
      info, 1700000061, o, std::vector<WitnessProber::PeerStatus>{});
  check(none.find("\"nodes\":[]") != std::string::npos, "json: empty node list");
}

void test_http_framing() {
  std::string method;
  std::string path;
  std::string query;
  check(tier::net::parse_http_request_line(
            "GET /status?x=1 HTTP/1.1\r\nHost: a\r\n", method, path, query) &&
            method == "GET" && path == "/status" && query == "x=1",
        "http: request line parsed, query split off");
  check(tier::net::parse_http_request_line("GET /a?b=1#frag HTTP/1.1", method, path,
                                           query) &&
            path == "/a" && query == "b=1",
        "http: fragment dropped");
  check(tier::net::parse_http_request_line("GET /a HTTP/1.1", method, path, query) &&
            path == "/a" && query.empty(),
        "http: no query -> empty");
  check(!tier::net::parse_http_request_line("GET status HTTP/1.1", method, path, query),
        "http: non-origin target rejected");
  check(!tier::net::parse_http_request_line("GET /", method, path, query),
        "http: missing version rejected");
  check(!tier::net::parse_http_request_line("garbage", method, path, query),
        "http: garbage rejected");

  const std::string ok = tier::net::render_http_response(
      {200, "application/json", "{}"}, false);
  check(ok.rfind("HTTP/1.1 200 OK\r\n", 0) == 0, "http: status line");
  check(ok.find("Content-Length: 2\r\n") != std::string::npos, "http: length");
  check(ok.find("Access-Control-Allow-Origin: *\r\n") != std::string::npos,
        "http: CORS header");
  check(ok.size() >= 2 && ok.substr(ok.size() - 2) == "{}", "http: body");
  const std::string head = tier::net::render_http_response(
      {200, "application/json", "{}"}, true);
  check(head.find("Content-Length: 2\r\n") != std::string::npos &&
            head.substr(head.size() - 4) == "\r\n\r\n",
        "http: HEAD keeps the length, drops the body");
}

void test_spent_query() {
  using tier::node::parse_spent_query;
  const std::string a64(64, 'a');
  const std::string b64 = std::string(62, '0') + "Ff";

  auto q = parse_spent_query("");
  check(q.error.empty() && !q.after && !q.before && q.limit == 100,
        "spent query: defaults");
  q = parse_spent_query("after=" + a64 + "&limit=5");
  check(q.error.empty() && q.after && (*q.after)[0] == 0xAA && !q.before && q.limit == 5,
        "spent query: after + limit");
  q = parse_spent_query("before=" + b64);
  check(q.error.empty() && q.before && (*q.before)[31] == 0xFF && (*q.before)[0] == 0,
        "spent query: before, mixed-case hex");
  q = parse_spent_query("limit=1000&x=1&t=123");
  check(q.error.empty() && q.limit == 1000, "spent query: max limit, unknown keys ignored");
  check(!parse_spent_query("limit=0").error.empty(), "spent query: limit 0 refused");
  check(!parse_spent_query("limit=1001").error.empty(), "spent query: limit over max refused");
  check(!parse_spent_query("limit=-1").error.empty(), "spent query: negative limit refused");
  check(!parse_spent_query("limit=").error.empty(), "spent query: empty limit refused");
  check(!parse_spent_query("after=abc").error.empty(), "spent query: short id refused");
  check(!parse_spent_query("after=" + std::string(64, 'g')).error.empty(),
        "spent query: non-hex id refused");
  check(!parse_spent_query("after=" + a64 + "&before=" + a64).error.empty(),
        "spent query: after and before together refused");
}

void test_spent_json() {
  tier::node::WitnessInfo info;
  info.network = "mainnet";
  info.self = id_of(0x01);
  tier::ledger::SpentPage page;
  tier::ledger::SpentEntry e;
  e.coin_id.fill(0xAB);
  e.tx_hash.fill(0xCD);
  page.entries.push_back(e);
  page.more = true;
  const std::string json = tier::node::render_spent_page(info, 1700000000, page);
  std::string coin;
  std::string tx;
  for (int i = 0; i < 32; ++i) {
    coin += "ab";
    tx += "cd";
  }
  check(json.rfind("{\"schema\":1,\"network\":\"mainnet\",\"generated_unix\":1700000000,", 0) == 0,
        "spent json: header");
  check(json.find("\"witness\":\"0101") != std::string::npos, "spent json: witness id");
  check(json.find("\"spent\":[{\"coin\":\"" + coin + "\",\"tx\":\"" + tx + "\"}],") !=
            std::string::npos,
        "spent json: coin and its spending tx");
  check(json.find("\"more\":true}") != std::string::npos, "spent json: more flag");
  page.entries.clear();
  page.more = false;
  const std::string empty = tier::node::render_spent_page(info, 1700000000, page);
  check(empty.find("\"spent\":[],\"more\":false}") != std::string::npos,
        "spent json: empty page");
}

}  // namespace

int main() {
  test_allowlist();
  test_activation();
  test_prober_rounds();
  test_prober_bounds();
  test_config();
  test_json();
  test_http_framing();
  test_spent_query();
  test_spent_json();
  if (g_failures == 0) {
    std::printf("witness: all checks passed\n");
  }
  return g_failures == 0 ? 0 : 1;
}
