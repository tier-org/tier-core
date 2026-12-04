#pragma once

// Internal to tier_net: "ip:port" parsing shared by the node and the witness
// prober. Not installed.

#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace tier::net::detail {

// Split "ip:port" or "[ipv6]:port" into host and port. Returns std::nullopt on
// a malformed string or a port outside 1..65535.
inline std::optional<std::pair<std::string, std::uint16_t>> split_host_port(
    const std::string& addr) {
  std::string host;
  std::string_view port_sv;
  if (!addr.empty() && addr.front() == '[') {
    const auto close = addr.find(']');
    if (close == std::string::npos || close + 1 >= addr.size() ||
        addr[close + 1] != ':') {
      return std::nullopt;
    }
    host = addr.substr(1, close - 1);
    port_sv = std::string_view(addr).substr(close + 2);
  } else {
    const auto colon = addr.rfind(':');
    if (colon == std::string::npos || colon == 0) {
      return std::nullopt;
    }
    host = addr.substr(0, colon);
    port_sv = std::string_view(addr).substr(colon + 1);
  }
  unsigned value = 0;
  const auto* const end = port_sv.data() + port_sv.size();
  const auto res = std::from_chars(port_sv.data(), end, value);
  if (res.ec != std::errc{} || res.ptr != end || value == 0 || value > 65535) {
    return std::nullopt;
  }
  return std::make_pair(std::move(host), static_cast<std::uint16_t>(value));
}

}  // namespace tier::net::detail
