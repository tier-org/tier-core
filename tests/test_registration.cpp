// Validator registry entries (tier/msg/registration.hpp): sign -> render ->
// parse -> verify round trip, what the signature covers and what it does not,
// address and field validation, and the admin reply codec. With a directory
// argument it also writes a fixture registry (one good tree, one bad tree) for
// the tierctl validator-verify tests registered next to it in CMake.
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "tier/core/admin.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/msg/registration.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

constexpr std::uint64_t kNow = 1800000000;

std::string hex(const tier::core::PeerId& id) {
  static const char* const digits = "0123456789abcdef";
  std::string out;
  for (const auto b : id) {
    out += digits[b >> 4];
    out += digits[b & 0x0F];
  }
  return out;
}

std::string verify_text(const std::string& text) {
  std::string error;
  const auto reg = tier::msg::parse_registration(text, error);
  if (!reg) {
    return "parse: " + error;
  }
  return tier::msg::verify_registration(*reg, kNow);
}

std::string replace(std::string s, const std::string& from,
                    const std::string& to) {
  const auto at = s.find(from);
  if (at != std::string::npos) {
    s.replace(at, from.size(), to);
  }
  return s;
}

void test_round_trip() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto reg = tier::msg::sign_registration(
      id, "mainnet",
      {"[2001:db8:1::10]:7777", "203.0.113.10:7777", "203.0.113.10:7777"},
      kNow - 10);
  check(reg.addresses.size() == 2 && reg.addresses[0] == "203.0.113.10:7777",
        "sign: addresses de-duplicated and sorted");
  check(tier::msg::verify_registration(reg, kNow).empty(), "sign: verifies");

  const std::string text = tier::msg::render_registration(reg);
  std::string error;
  const auto parsed = tier::msg::parse_registration(text, error);
  check(parsed.has_value(), "render -> parse");
  check(parsed && parsed->network == "mainnet" &&
            parsed->public_key == reg.public_key &&
            parsed->addresses == reg.addresses &&
            parsed->signed_at == reg.signed_at &&
            parsed->signature == reg.signature,
        "parse restores every signed field");
  check(text.find("node_id = \"" +
                  hex(tier::msg::registration_node_id(reg)) + "\"") !=
            std::string::npos,
        "render: node_id is SHA-256 of the key");
  check(verify_text(text).empty(), "rendered file verifies");

  // Optional fields are unsigned: editing them keeps the file valid, including
  // quotes and backslashes (TOML escapes).
  const std::string edited =
      replace(replace(text, "operator = \"\"", "operator = \"alice \\\"A\\\\\""),
              "contact = \"\"", "contact = \"alice@example.org\" # mail");
  check(verify_text(edited).empty(), "edited optional fields still verify");
  const auto ep = tier::msg::parse_registration(edited, error);
  check(ep && ep->operator_name == "alice \"A\\" &&
            ep->contact == "alice@example.org",
        "optional fields parsed with escapes");
  check(verify_text(tier::msg::render_registration(*ep)).empty(),
        "edited file re-renders to a valid file");

  // Signed fields cannot be changed.
  check(!verify_text(replace(text, "203.0.113.10:7777", "203.0.113.11:7777"))
             .empty(),
        "changed address breaks the signature");
  check(!verify_text(replace(text, "network = \"mainnet\"",
                             "network = \"testnet\""))
             .empty(),
        "changed network breaks the signature");
  check(!verify_text(replace(text, "signed_at = " + std::to_string(kNow - 10),
                             "signed_at = " + std::to_string(kNow - 11)))
             .empty(),
        "changed time breaks the signature");

  // A key swapped in with the old node_id no longer matches it.
  const auto other = tier::crypto::NodeIdentity::generate();
  const auto reg2 =
      tier::msg::sign_registration(other, "mainnet", {"203.0.113.10:7777"}, kNow);
  const std::string text2 = tier::msg::render_registration(reg2);
  const auto pk_line = [](const std::string& t) {
    const auto a = t.find("public_key = ");
    return t.substr(a, t.find('\n', a) - a);
  };
  check(!tier::msg::parse_registration(
             replace(text, pk_line(text), pk_line(text2)), error)
             .has_value(),
        "node_id must match the public key");
}

void test_validation() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto bad_addr = [&id](const std::string& a) {
    return !tier::msg::verify_registration(
                tier::msg::sign_registration(id, "mainnet", {a}, kNow), kNow)
                .empty();
  };
  check(bad_addr("10.1.2.3:7777"), "private IPv4 refused");
  check(bad_addr("192.168.1.1:7777"), "private IPv4 (192.168) refused");
  check(bad_addr("172.20.0.1:7777"), "private IPv4 (172.16/12) refused");
  check(bad_addr("100.64.0.1:7777"), "CGNAT refused");
  check(bad_addr("127.0.0.1:7777"), "loopback refused");
  check(bad_addr("0.0.0.0:7777"), "unspecified refused");
  check(bad_addr("[::1]:7777"), "IPv6 loopback refused");
  check(bad_addr("[fe80::1]:7777"), "IPv6 link-local refused");
  check(bad_addr("[fd00::1]:7777"), "IPv6 ULA refused");
  check(bad_addr("[::ffff:203.0.113.1]:7777"), "v4-mapped refused");
  check(bad_addr("203.0.113.1"), "missing port refused");
  check(bad_addr("203.0.113.1:0"), "port 0 refused");
  check(bad_addr("example.org:7777"), "host name refused");
  check(!bad_addr("172.32.0.1:7777"), "172.32 is public");
  check(!bad_addr("[2001:db8::1]:7777"), "public IPv6 accepted");

  check(!tier::msg::verify_registration(
             tier::msg::sign_registration(id, "mainnet", {}, kNow), kNow)
             .empty(),
        "no address refused");
  check(!tier::msg::verify_registration(
             tier::msg::sign_registration(id, "Main Net", {"203.0.113.1:7777"},
                                          kNow),
             kNow)
             .empty(),
        "invalid network name refused");
  check(!tier::msg::verify_registration(
             tier::msg::sign_registration(id, "mainnet", {"203.0.113.1:7777"},
                                          kNow + 2 * 86400),
             kNow)
             .empty(),
        "future signing time refused");
  auto reg = tier::msg::sign_registration(id, "mainnet", {"203.0.113.1:7777"},
                                          kNow);
  reg.operator_name = std::string(200, 'x');
  check(!tier::msg::verify_registration(reg, kNow).empty(),
        "overlong operator refused");

  const std::string text = tier::msg::render_registration(
      tier::msg::sign_registration(id, "mainnet", {"203.0.113.1:7777"}, kNow));
  std::string error;
  check(!tier::msg::parse_registration(text + "bogus = \"x\"\n", error),
        "unknown key refused");
  check(!tier::msg::parse_registration(text + "operator = \"x\"\n", error),
        "duplicate key refused");
  check(!tier::msg::parse_registration(replace(text, "\nsignature = ", "\n#signature = "),
                                       error),
        "missing signature refused");
  check(!tier::msg::parse_registration(
             replace(text, "operator = \"\"", "operator = \"a\\nb\""), error),
        "unsupported escape refused");
  check(!tier::msg::parse_registration("network = \"mainnet\n", error),
        "unterminated string refused");
  check(!tier::msg::parse_registration("", error), "empty file refused");
}

void test_admin_codec() {
  tier::core::AdminRegistration in;
  in.status = tier::core::RegisterStatus::ok;
  in.network = "mainnet";
  in.text = "network = \"mainnet\"\n";
  const auto bytes = tier::core::encode_admin_register_reply(in);
  const auto out = tier::core::decode_admin_register_reply(bytes);
  check(out && out->status == in.status && out->network == in.network &&
            out->text == in.text,
        "admin: register reply round trip");
  auto bad = bytes;
  bad[2] = 7;
  check(!tier::core::decode_admin_register_reply(bad), "admin: bad status");
  bad = bytes;
  bad.pop_back();
  check(!tier::core::decode_admin_register_reply(bad), "admin: truncated");
  const auto req =
      tier::core::encode_admin_request(tier::core::AdminOp::validator_register);
  const auto decoded = tier::core::decode_admin_request(req);
  check(decoded && decoded->op == tier::core::AdminOp::validator_register,
        "admin: register request round trip");
}

// Fixture registry for the tierctl validator-verify tests:
//   <dir>/good/mainnet/<id>.toml (two valid nodes)
//   <dir>/bad/...                 (one file per kind of mistake)
void write_fixtures(const std::filesystem::path& dir) {
  namespace fs = std::filesystem;
  fs::remove_all(dir);
  const auto write = [](const fs::path& p, const std::string& text) {
    fs::create_directories(p.parent_path());
    std::ofstream(p) << text;
  };
  // A fixed past time: tierctl checks against the real clock.
  constexpr std::uint64_t kPast = 1700000000;
  const auto a = tier::crypto::NodeIdentity::generate();
  const auto b = tier::crypto::NodeIdentity::generate();
  const auto ra =
      tier::msg::sign_registration(a, "mainnet", {"203.0.113.1:7777"}, kPast);
  const auto rb = tier::msg::sign_registration(
      b, "mainnet", {"203.0.113.2:7777", "[2001:db8::2]:7777"}, kPast);
  const std::string ida = hex(tier::msg::registration_node_id(ra));
  const std::string idb = hex(tier::msg::registration_node_id(rb));
  write(dir / "good" / "mainnet" / (ida + ".toml"),
        tier::msg::render_registration(ra));
  write(dir / "good" / "mainnet" / (idb + ".toml"),
        tier::msg::render_registration(rb));
  std::ofstream(dir / "good" / "README.md") << "not a registration\n";

  // Each bad tree holds exactly one mistake.
  write(dir / "bad-name" / "mainnet" / "wrong.toml",
        tier::msg::render_registration(ra));
  write(dir / "bad-network" / "testnet" / (ida + ".toml"),
        tier::msg::render_registration(ra));
  write(dir / "bad-signature" / "mainnet" / (ida + ".toml"),
        replace(tier::msg::render_registration(ra), "203.0.113.1:7777",
                "203.0.113.9:7777"));
  const auto rc =
      tier::msg::sign_registration(b, "mainnet", {"203.0.113.1:7777"}, kPast);
  write(dir / "bad-duplicate" / "mainnet" / (ida + ".toml"),
        tier::msg::render_registration(ra));
  write(dir / "bad-duplicate" / "mainnet" /
            (hex(tier::msg::registration_node_id(rc)) + ".toml"),
        tier::msg::render_registration(rc));
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2) {
    write_fixtures(argv[1]);
    return 0;
  }
  test_round_trip();
  test_validation();
  test_admin_codec();
  if (g_failures == 0) {
    std::printf("registration: all checks passed\n");
  }
  return g_failures == 0 ? 0 : 1;
}
