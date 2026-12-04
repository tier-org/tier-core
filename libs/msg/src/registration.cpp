#include "tier/msg/registration.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <system_error>
#include <utility>

#include "tier/core/seeds.hpp"
#include "tier/crypto/hash.hpp"

namespace tier::msg {
namespace {

constexpr std::string_view kDomain = "tier-validator-registration-v1";

std::string to_hex(const tier::crypto::Byte* data, std::size_t len) {
  static const char* const digits = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (std::size_t i = 0; i < len; ++i) {
    out += digits[data[i] >> 4];
    out += digits[data[i] & 0x0F];
  }
  return out;
}

int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

bool from_hex(std::string_view hex, std::vector<tier::crypto::Byte>& out) {
  if (hex.size() % 2 != 0) {
    return false;
  }
  out.clear();
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = hex_value(hex[i]);
    const int lo = hex_value(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out.push_back(static_cast<tier::crypto::Byte>((hi << 4) | lo));
  }
  return true;
}

std::string_view trim(std::string_view s) {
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

// A TOML basic string: opening quote at s[0]. Supports \" and \\ escapes.
// Sets `consumed` to the length up to and including the closing quote.
std::optional<std::string> parse_string(std::string_view s,
                                        std::size_t& consumed) {
  if (s.empty() || s.front() != '"') {
    return std::nullopt;
  }
  std::string out;
  for (std::size_t i = 1; i < s.size(); ++i) {
    const char c = s[i];
    if (c == '"') {
      consumed = i + 1;
      return out;
    }
    if (c == '\\') {
      if (i + 1 >= s.size() || (s[i + 1] != '"' && s[i + 1] != '\\')) {
        return std::nullopt;
      }
      out += s[++i];
      continue;
    }
    if (static_cast<unsigned char>(c) < 0x20) {
      return std::nullopt;
    }
    out += c;
  }
  return std::nullopt;  // unterminated
}

// Strip an optional trailing "# comment" after a complete value.
bool only_comment(std::string_view rest) {
  rest = trim(rest);
  return rest.empty() || rest.front() == '#';
}

void append_quoted(std::string& out, std::string_view s) {
  out += '"';
  for (const char c : s) {
    if (c == '"' || c == '\\') {
      out += '\\';
    }
    out += c;
  }
  out += '"';
}

// A concrete, public-looking IP literal with a port: what a validator must
// advertise. Unspecified, loopback, link-local, private and multicast
// addresses can never be reached from the internet and are refused.
std::string check_address_impl(const std::string& addr) {
  std::string host;
  std::string_view port;
  if (!addr.empty() && addr.front() == '[') {
    const auto close = addr.find(']');
    if (close == std::string::npos || close + 1 >= addr.size() ||
        addr[close + 1] != ':') {
      return "malformed address '" + addr + "'";
    }
    host = addr.substr(1, close - 1);
    port = std::string_view(addr).substr(close + 2);
  } else {
    const auto colon = addr.rfind(':');
    if (colon == std::string::npos) {
      return "address '" + addr + "' has no port";
    }
    host = addr.substr(0, colon);
    port = std::string_view(addr).substr(colon + 1);
  }
  unsigned value = 0;
  const auto res = std::from_chars(port.data(), port.data() + port.size(), value);
  if (res.ec != std::errc{} || res.ptr != port.data() + port.size() ||
      value == 0 || value > 65535) {
    return "address '" + addr + "' has an invalid port";
  }
  in6_addr v6{};
  in_addr v4{};
  if (addr.front() == '[') {
    if (::inet_pton(AF_INET6, host.c_str(), &v6) != 1) {
      return "address '" + addr + "' is not an IPv6 literal";
    }
    const std::uint8_t* b = v6.s6_addr;
    const bool unspecified = IN6_IS_ADDR_UNSPECIFIED(&v6);
    const bool loopback = IN6_IS_ADDR_LOOPBACK(&v6);
    const bool link_local = b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
    const bool ula = (b[0] & 0xfe) == 0xfc;
    const bool multicast = b[0] == 0xff;
    const bool mapped = IN6_IS_ADDR_V4MAPPED(&v6);
    if (unspecified || loopback || link_local || ula || multicast || mapped) {
      return "address '" + addr + "' is not a public IPv6 address";
    }
    return {};
  }
  if (::inet_pton(AF_INET, host.c_str(), &v4) != 1) {
    return "address '" + addr + "' is not an IPv4 literal";
  }
  const std::uint32_t ip = ntohl(v4.s_addr);
  const auto in = [ip](std::uint32_t net, int bits) {
    const std::uint32_t mask = bits == 0 ? 0 : ~std::uint32_t{0} << (32 - bits);
    return (ip & mask) == net;
  };
  if (in(0x00000000, 8) || in(0x0A000000, 8) || in(0x64400000, 10) ||
      in(0x7F000000, 8) || in(0xA9FE0000, 16) || in(0xAC100000, 12) ||
      in(0xC0A80000, 16) || in(0xE0000000, 4) || in(0xF0000000, 4)) {
    return "address '" + addr + "' is not a public IPv4 address";
  }
  return {};
}

std::vector<std::string> normalize_addresses(std::vector<std::string> in) {
  std::sort(in.begin(), in.end());
  in.erase(std::unique(in.begin(), in.end()), in.end());
  if (in.size() > kMaxRegistrationAddresses) {
    in.resize(kMaxRegistrationAddresses);
  }
  return in;
}

bool free_text_ok(std::string_view s) {
  if (s.size() > kMaxRegistrationFreeText) {
    return false;
  }
  return std::none_of(s.begin(), s.end(), [](char c) {
    return static_cast<unsigned char>(c) < 0x20;
  });
}

}  // namespace

std::string check_registration_address(const std::string& address) {
  return check_address_impl(address);
}

tier::core::PeerId registration_node_id(const ValidatorRegistration& reg) {
  return tier::crypto::sha256(reg.public_key);
}

std::vector<tier::crypto::Byte> registration_payload(
    const ValidatorRegistration& reg) {
  std::vector<tier::crypto::Byte> out;
  out.insert(out.end(), kDomain.begin(), kDomain.end());
  out.push_back(0);
  const std::size_t net_len = std::min<std::size_t>(reg.network.size(), 255);
  out.push_back(static_cast<tier::crypto::Byte>(net_len));
  out.insert(out.end(), reg.network.begin(),
             reg.network.begin() + static_cast<std::ptrdiff_t>(net_len));
  out.insert(out.end(), reg.public_key.begin(), reg.public_key.end());
  const std::size_t count = std::min<std::size_t>(reg.addresses.size(), 255);
  out.push_back(static_cast<tier::crypto::Byte>(count));
  for (std::size_t i = 0; i < count; ++i) {
    const std::string& a = reg.addresses[i];
    const std::size_t len = std::min<std::size_t>(a.size(), 255);
    out.push_back(static_cast<tier::crypto::Byte>(len));
    out.insert(out.end(), a.begin(), a.begin() + static_cast<std::ptrdiff_t>(len));
  }
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<tier::crypto::Byte>((reg.signed_at >> shift) & 0xFF));
  }
  return out;
}

ValidatorRegistration sign_registration(
    const tier::crypto::NodeIdentity& identity, std::string network,
    std::vector<std::string> addresses, std::uint64_t signed_at) {
  ValidatorRegistration reg;
  reg.network = std::move(network);
  reg.public_key = identity.public_key();
  reg.addresses = normalize_addresses(std::move(addresses));
  reg.signed_at = signed_at;
  const auto payload = registration_payload(reg);
  reg.signature = identity.signer().sign(
      tier::crypto::ByteSpan(payload.data(), payload.size()));
  return reg;
}

std::string render_registration(const ValidatorRegistration& reg) {
  const auto id = registration_node_id(reg);
  std::string out;
  out +=
      "# Tier validator registration, generated by `tierctl validator-register`.\n"
      "# The fields down to `signature` are signed by the node key: do not edit\n"
      "# them (re-run the command instead). The fields below are optional.\n";
  out += "network = ";
  append_quoted(out, reg.network);
  out += "\nnode_id = \"" + to_hex(id.data(), id.size()) + "\"\n";
  out += "public_key = \"" +
         to_hex(reg.public_key.data(), reg.public_key.size()) + "\"\n";
  out += "addresses = [";
  for (std::size_t i = 0; i < reg.addresses.size(); ++i) {
    if (i != 0) {
      out += ", ";
    }
    append_quoted(out, reg.addresses[i]);
  }
  out += "]\n";
  out += "signed_at = " + std::to_string(reg.signed_at) + "\n";
  out += "signature = \"" + to_hex(reg.signature.data(), reg.signature.size()) +
         "\"\n\n";
  out += "# Optional: who runs this node (e.g. your GitHub handle) and how to\n"
         "# reach you. Public.\n";
  out += "operator = ";
  append_quoted(out, reg.operator_name);
  out += "\ncontact = ";
  append_quoted(out, reg.contact);
  out += "\n";
  return out;
}

std::optional<ValidatorRegistration> parse_registration(std::string_view text,
                                                        std::string& error) {
  ValidatorRegistration reg;
  std::vector<std::string> seen;
  std::optional<std::string> node_id_hex;
  std::size_t line_no = 0;
  std::size_t pos = 0;
  const auto fail = [&](const std::string& msg) {
    error = "line " + std::to_string(line_no) + ": " + msg;
    return std::nullopt;
  };
  while (pos <= text.size()) {
    const std::size_t nl = text.find('\n', pos);
    const std::string_view raw = text.substr(
        pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
    pos = nl == std::string_view::npos ? text.size() + 1 : nl + 1;
    ++line_no;
    const std::string_view line = trim(raw);
    if (line.empty() || line.front() == '#') {
      continue;
    }
    const std::size_t eq = line.find('=');
    if (eq == std::string_view::npos) {
      return fail("expected key = value");
    }
    const std::string key(trim(line.substr(0, eq)));
    const std::string_view value = trim(line.substr(eq + 1));
    if (std::find(seen.begin(), seen.end(), key) != seen.end()) {
      return fail("duplicate key '" + key + "'");
    }
    seen.push_back(key);

    if (key == "addresses") {
      if (value.empty() || value.front() != '[') {
        return fail("addresses must be an array of strings");
      }
      std::size_t i = 1;
      for (;;) {
        while (i < value.size() && (value[i] == ' ' || value[i] == '\t')) {
          ++i;
        }
        if (i < value.size() && value[i] == ']') {
          ++i;
          break;
        }
        std::size_t used = 0;
        auto s = parse_string(value.substr(i), used);
        if (!s) {
          return fail("malformed addresses array");
        }
        reg.addresses.push_back(std::move(*s));
        i += used;
        while (i < value.size() && (value[i] == ' ' || value[i] == '\t')) {
          ++i;
        }
        if (i < value.size() && value[i] == ',') {
          ++i;
        } else if (i < value.size() && value[i] == ']') {
          ++i;
          break;
        } else {
          return fail("malformed addresses array");
        }
      }
      if (!only_comment(value.substr(i))) {
        return fail("unexpected text after addresses");
      }
      continue;
    }

    if (key == "signed_at") {
      std::size_t end = 0;
      while (end < value.size() && value[end] >= '0' && value[end] <= '9') {
        ++end;
      }
      std::uint64_t v = 0;
      const auto res = std::from_chars(value.data(), value.data() + end, v);
      if (end == 0 || res.ec != std::errc{} || !only_comment(value.substr(end))) {
        return fail("signed_at must be an integer");
      }
      reg.signed_at = v;
      continue;
    }

    std::size_t used = 0;
    auto s = parse_string(value, used);
    if (!s || !only_comment(value.substr(used))) {
      return fail("'" + key + "' must be a quoted string");
    }
    if (key == "network") {
      reg.network = std::move(*s);
    } else if (key == "node_id") {
      node_id_hex = std::move(*s);
    } else if (key == "public_key") {
      std::vector<tier::crypto::Byte> pk;
      if (!from_hex(*s, pk) || pk.size() != reg.public_key.size()) {
        return fail("public_key must be 64 lowercase hex digits");
      }
      std::copy(pk.begin(), pk.end(), reg.public_key.begin());
    } else if (key == "signature") {
      if (!from_hex(*s, reg.signature) ||
          reg.signature.size() != tier::crypto::kEd25519SignatureSize) {
        return fail("signature must be 128 lowercase hex digits");
      }
    } else if (key == "operator") {
      reg.operator_name = std::move(*s);
    } else if (key == "contact") {
      reg.contact = std::move(*s);
    } else {
      return fail("unknown key '" + key + "'");
    }
  }

  line_no = 0;
  for (const char* required : {"network", "node_id", "public_key", "addresses",
                               "signed_at", "signature"}) {
    if (std::find(seen.begin(), seen.end(), required) == seen.end()) {
      error = std::string("missing required field '") + required + "'";
      return std::nullopt;
    }
  }
  const auto id = registration_node_id(reg);
  if (*node_id_hex != to_hex(id.data(), id.size())) {
    error = "node_id does not match public_key (node_id = SHA-256 of the key)";
    return std::nullopt;
  }
  return reg;
}

std::string verify_registration(const ValidatorRegistration& reg,
                                std::uint64_t now_unix) {
  if (!tier::core::is_valid_network_name(reg.network)) {
    return "invalid network name '" + reg.network + "'";
  }
  if (reg.addresses.empty()) {
    return "no addresses";
  }
  if (reg.addresses.size() > kMaxRegistrationAddresses) {
    return "too many addresses (at most " +
           std::to_string(kMaxRegistrationAddresses) + ")";
  }
  if (!std::is_sorted(reg.addresses.begin(), reg.addresses.end()) ||
      std::adjacent_find(reg.addresses.begin(), reg.addresses.end()) !=
          reg.addresses.end()) {
    return "addresses must be sorted and unique (as generated)";
  }
  for (const std::string& a : reg.addresses) {
    if (std::string err = check_address_impl(a); !err.empty()) {
      return err;
    }
  }
  if (reg.signed_at == 0 || reg.signed_at > now_unix + 86400) {
    return "signed_at is not a plausible time";
  }
  if (!free_text_ok(reg.operator_name) || !free_text_ok(reg.contact)) {
    return "operator/contact must be at most " +
           std::to_string(kMaxRegistrationFreeText) +
           " characters without control characters";
  }
  const auto payload = registration_payload(reg);
  const tier::crypto::Ed25519Verifier verifier(reg.public_key);
  if (!verifier.verify(tier::crypto::ByteSpan(payload.data(), payload.size()),
                       tier::crypto::ByteSpan(reg.signature.data(),
                                              reg.signature.size()))) {
    return "signature does not verify against public_key";
  }
  return {};
}

}  // namespace tier::msg
