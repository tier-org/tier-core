#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "tier/core/control.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/net/node.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

// Bind the wildcard so each node starts out advertising "0.0.0.0:port", which
// is not dialable: the test proves the node learns its real address from peers.
tier::net::Node make_node(tier::core::Role role) {
  return tier::net::Node(tier::crypto::NodeIdentity::generate(),
                         tier::core::role_bit(role), "0.0.0.0", 0);
}

void codec_roundtrip() {
  const auto enc = tier::core::encode_observed_addr("127.0.0.1:9101");
  const auto dec = tier::core::decode_observed_addr(enc);
  check(dec.has_value(), "observed_addr decodes");
  check(dec && dec->address == "127.0.0.1:9101", "observed_addr round-trips");
  check(tier::core::peek_control_type(enc) ==
            tier::core::ControlType::observed_addr,
        "observed_addr peeks as its type");

  // Truncated (length says 4 bytes, none follow) and trailing-garbage inputs
  // must both be rejected without crashing.
  const std::vector<std::uint8_t> truncated{
      static_cast<std::uint8_t>(tier::core::ControlType::observed_addr), 0x00,
      0x04};
  check(!tier::core::decode_observed_addr(truncated).has_value(),
        "truncated observed_addr rejected");
  std::vector<std::uint8_t> trailing = enc;
  trailing.push_back(0xFF);
  check(!tier::core::decode_observed_addr(trailing).has_value(),
        "observed_addr with trailing byte rejected");
}

// Our advertised address set from peers' observed_addr reports (№11): one peer,
// or many ids from one network, must not crowd the real addresses out of the
// signed record, and reports of gone peers must age out.
using Node = tier::net::Node;
using Report = Node::AddressReport;
using Reports = std::map<tier::core::PeerId, Report>;

tier::core::PeerId pid(unsigned n) {
  tier::core::PeerId id{};
  id[0] = static_cast<std::uint8_t>(n >> 8U);
  id[1] = static_cast<std::uint8_t>(n);
  return id;
}

Report v4_report(const std::string& from, const std::string& addr) {
  Report r;
  r.v4 = addr;
  r.v4_network = Node::address_network(from).value_or("");
  return r;
}

const std::string kReal = "203.0.113.7:7777";
const std::string kWildcard = "0.0.0.0:7777";

void address_selection() {
  // Networks: /24 for IPv4, /48 for IPv6; only IP literals with a valid port.
  check(Node::address_network("1.2.3.4:7777") == "4:010203", "IPv4 network is the /24");
  check(Node::address_network("1.2.3.250:1") == Node::address_network("1.2.3.4:7777"),
        "one /24 is one network");
  check(Node::address_network("1.2.4.4:7777") != Node::address_network("1.2.3.4:7777"),
        "another /24 is another network");
  check(Node::address_network("[2001:db8:1:ffff::1]:7777") == "6:20010db80001",
        "IPv6 network is the /48");
  check(!Node::address_network("example.org:7777").has_value(), "a host name is no network");
  check(!Node::address_network("1.2.3.4:0").has_value(), "port 0 is rejected");
  check(!Node::address_network("1.2.3.4").has_value(), "no port is rejected");

  // Bootstrap from a single seed: one report is enough.
  {
    Reports r{{pid(1), v4_report("198.51.100.1:7777", kReal)}};
    check(Node::advertised_addresses(r, kWildcard) == std::vector<std::string>{kReal},
          "one report is adopted at bootstrap");
  }
  // A real address confirmed from two networks drops a lie from a third.
  {
    Reports r{{pid(1), v4_report("198.51.100.1:7777", kReal)},
              {pid(2), v4_report("192.0.2.1:7777", kReal)},
              {pid(3), v4_report("100.64.0.1:7777", "1.1.1.1:1")}};
    check(Node::advertised_addresses(r, kWildcard) == std::vector<std::string>{kReal},
          "a lie from one network is dropped once the real address is confirmed");
  }
  // Many ids in one network, each naming a different address that sorts before
  // the real one, against a single honest peer: the network backs only one of
  // them, so the real address stays in the record.
  {
    Reports r{{pid(1), v4_report("198.51.100.1:7777", kReal)}};
    for (unsigned i = 0; i < 50; ++i) {
      r[pid(100 + i)] = v4_report("100.64.0." + std::to_string(i + 1) + ":7777",
                                  "1.0.0." + std::to_string(i + 1) + ":1");
    }
    const auto adv = Node::advertised_addresses(r, kWildcard);
    check(adv.size() == 2, "a sybil network backs one address");
    check(std::find(adv.begin(), adv.end(), kReal) != adv.end(),
          "sybils from one network do not crowd out the real address");
  }
  // Lies from many networks, none confirmed twice, the real one confirmed
  // twice: only the real one.
  {
    Reports r{{pid(1), v4_report("198.51.100.1:7777", kReal)},
              {pid(2), v4_report("192.0.2.1:7777", kReal)}};
    for (unsigned i = 0; i < 20; ++i) {
      r[pid(100 + i)] = v4_report("10." + std::to_string(i) + ".0.1:7777",
                                  "1.0.0." + std::to_string(i + 1) + ":1");
    }
    check(Node::advertised_addresses(r, kWildcard) == std::vector<std::string>{kReal},
          "unconfirmed lies from many networks are dropped");
  }
  // Unconfirmed addresses: at most kAddressesPerFamily, the configured bind first.
  {
    Reports r;
    for (unsigned i = 0; i < 10; ++i) {
      r[pid(i)] = v4_report("10." + std::to_string(i) + ".0.1:7777",
                            "1.0.0." + std::to_string(i + 1) + ":1");
    }
    const auto adv = Node::advertised_addresses(r, "9.9.9.9:7777");
    check(adv.size() == Node::kAddressesPerFamily, "at most kAddressesPerFamily per family");
    check(!adv.empty() && adv.front() == "9.9.9.9:7777", "the bind address leads");
  }
  // A dual-stack peer backs both families: IPv4 first, then IPv6.
  {
    Report rep = v4_report("198.51.100.1:7777", kReal);
    rep.v6 = "[2001:db8::7]:7777";
    rep.v6_network = "6:20010db80001";
    Reports r{{pid(1), rep}};
    check(Node::advertised_addresses(r, kWildcard) ==
              std::vector<std::string>({kReal, "[2001:db8::7]:7777"}),
          "a dual-stack peer backs both families");
  }
  // The IPv6 peers are gone, an IPv4 peer reports: IPv6 stays, from the kept
  // reports. The old IPv4 address of gone peers yields to the new live one at
  // once (an IP change), even though more networks backed the old one.
  {
    const auto t = std::chrono::steady_clock::now();
    Report g1 = v4_report("198.51.100.1:7777", "203.0.113.1:7777");
    g1.v6 = "[2001:db8::7]:7777";
    g1.v6_network = "6:20010db80001";
    g1.gone_since = t;
    Report g2 = v4_report("192.0.2.1:7777", "203.0.113.1:7777");
    g2.gone_since = t;
    Reports r{{pid(1), g1}, {pid(2), g2},
              {pid(3), v4_report("100.64.0.1:7777", kReal)}};
    check(Node::advertised_addresses(r, kWildcard) ==
              std::vector<std::string>({kReal, "[2001:db8::7]:7777"}),
          "a live report replaces the gone peers' address; gone IPv6 kept");
  }

  // Aging: a connected peer's report stays live; a disconnected one is marked,
  // kept for kAddressReportTtl, then dropped.
  {
    const auto t0 = std::chrono::steady_clock::now();
    Reports r{{pid(1), v4_report("198.51.100.1:7777", kReal)},
              {pid(2), v4_report("192.0.2.1:7777", kReal)}};
    const std::set<tier::core::PeerId> live{pid(1)};
    check(Node::age_address_reports(r, live, t0), "marking a report gone is a change");
    check(r.size() == 2 && !r[pid(1)].gone_since && r[pid(2)].gone_since == t0,
          "a disconnected peer's report is marked gone");
    check(!Node::age_address_reports(r, live,
                                     t0 + Node::kAddressReportTtl - std::chrono::seconds(1)),
          "nothing changes within the ttl");
    check(r.count(pid(2)) == 1, "a gone report is kept within the ttl");
    check(Node::age_address_reports(r, live, t0 + Node::kAddressReportTtl),
          "dropping a report is a change");
    check(r.count(pid(2)) == 0 && r.count(pid(1)) == 1, "a gone report is dropped after the ttl");
  }
  // Churned ids: at most kMaxGoneAddressReports gone reports, the oldest go.
  {
    const auto t0 = std::chrono::steady_clock::now();
    const std::size_t extra = 6;
    const std::size_t total = Node::kMaxGoneAddressReports + extra;
    Reports r;
    for (std::size_t i = 0; i < total; ++i) {
      Report rep = v4_report("10.0.0.1:7777", kReal);
      rep.gone_since = t0 + std::chrono::seconds(static_cast<long>(i));
      r[pid(static_cast<unsigned>(i))] = rep;
    }
    Node::age_address_reports(r, {}, t0 + std::chrono::seconds(static_cast<long>(total)));
    check(r.size() == Node::kMaxGoneAddressReports, "gone reports are capped");
    check(r.count(pid(0)) == 0 && r.count(pid(static_cast<unsigned>(extra) - 1)) == 0 &&
              r.count(pid(static_cast<unsigned>(extra))) == 1,
          "the oldest gone reports go first");
  }
}

}  // namespace

// Re-signing for a new address set is paced: a change that drops an
// advertised address, within the interval, is owed, not lost, and goes once
// the interval is over. A change that only adds addresses goes at once.
void address_pacing() {
  using Pacer = Node::AddressPacer;
  using Set = std::vector<std::string>;
  const auto t0 = std::chrono::steady_clock::now();
  const Set bind = {"0.0.0.0:7777"};
  const Set a = {"192.0.2.1:7777"};
  const Set b = {"198.51.100.1:7777"};
  const Set dual = {"192.0.2.1:7777", "[2001:db8::1]:7777"};
  Pacer p;
  check(p.try_now(t0, bind, a), "the first re-sign goes at once");
  check(!p.owed_due(t0), "nothing is owed after it");
  check(!p.try_now(t0 + std::chrono::seconds(1), a, b),
        "a replacement within the interval waits");
  check(!p.owed_due(t0 + Pacer::kInterval - std::chrono::seconds(1)),
        "the owed re-sign waits out the interval");
  check(p.owed_due(t0 + Pacer::kInterval), "and is due once it is over");
  check(p.try_now(t0 + Pacer::kInterval, a, b), "then it goes");
  check(!p.owed_due(t0 + Pacer::kInterval * 3), "and nothing is owed any more");
  // Startup on a dual-stack node: the second family, learned right after the
  // first, goes at once.
  Pacer s;
  check(s.try_now(t0, bind, a), "startup: the first family goes");
  check(s.try_now(t0 + std::chrono::milliseconds(200), a, dual),
        "startup: the second family goes at once too");
  check(!s.try_now(t0 + std::chrono::seconds(1), dual, a),
        "a drop right after is paced");
  // An addition also settles a pending owed change.
  check(s.try_now(t0 + std::chrono::seconds(2), a, dual), "an addition goes at once");
  check(!s.owed_due(t0 + Pacer::kInterval * 2), "and nothing is owed then");
  // A flipping reporter: many replacements in one interval make one re-sign.
  Pacer q;
  std::size_t signed_count = 0;
  const std::size_t flips = 50;
  for (std::size_t i = 0; i < flips; ++i) {
    const auto t = t0 + std::chrono::milliseconds(100 * static_cast<long>(i));
    const bool even = i % 2 == 0;
    if (q.try_now(t, even ? a : b, even ? b : a)) {
      ++signed_count;
    }
  }
  check(signed_count == 1, "flips within one interval make one re-sign");
  q.settle();
  check(!q.owed_due(t0 + Pacer::kInterval * 2), "a settled change is no longer owed");
}

int main() {
  using tier::core::Role;

  codec_roundtrip();
  address_selection();
  address_pacing();

  // Same star bootstrap as the gossip test - B and C only dial the seed A - but
  // here we require an actual full mesh: once B and C learn each other's real
  // (observed) address through A, they dial each other directly. Success means
  // every node holds a live connection to both others, i.e. transitive
  // discovery became transitive connectivity.
  //
  // All three are infrastructure (backbone) nodes, since only infrastructure
  // peers dial each other - two edge clients never form a direct connection
  // (docs/network.md). The edge asymmetry is covered by test_topology.
  tier::net::Node a = make_node(Role::validator);
  tier::net::Node b = make_node(Role::transmitter);
  tier::net::Node c = make_node(Role::transmitter);

  b.connect("127.0.0.1", a.local_port());
  c.connect("127.0.0.1", a.local_port());

  for (int i = 0; i < 40000 &&
                  !(a.connected_peers().size() == 2 &&
                    b.connected_peers().size() == 2 &&
                    c.connected_peers().size() == 2);
       ++i) {
    a.poll(2);
    b.poll(2);
    c.poll(2);
  }

  check(a.connected_peers().size() == 2, "A connected to both peers");
  check(b.connected_peers().size() == 2, "B connected to both peers");
  check(c.connected_peers().size() == 2, "C connected to both peers");

  // Each node must have replaced its wildcard address with a dialable one.
  for (const auto* n : {&a, &b, &c}) {
    const auto self = n->membership().find(n->peer_id());
    check(self.has_value(), "self entry present");
    bool has_loopback = false;
    bool has_wildcard = false;
    if (self) {
      for (const auto& addr : self->addresses) {
        if (addr.rfind("127.0.0.1:", 0) == 0) {
          has_loopback = true;
        }
        if (addr.rfind("0.0.0.0:", 0) == 0) {
          has_wildcard = true;
        }
      }
    }
    check(has_loopback, "advertised addresses include the observed loopback address");
    check(!has_wildcard, "wildcard address is no longer advertised");
  }

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
