#include "tier/core/witness.hpp"

#include <algorithm>

#include "tier/core/networks_table.hpp"  // generated from the networks/ dir

namespace tier::core {
namespace {

int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

std::optional<PeerId> parse_id(std::string_view token) {
  PeerId id{};
  if (token.size() != id.size() * 2) {
    return std::nullopt;
  }
  for (std::size_t i = 0; i < id.size(); ++i) {
    const int hi = hex_value(token[2 * i]);
    const int lo = hex_value(token[(2 * i) + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    id[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return id;
}

}  // namespace

std::optional<std::vector<PeerId>> parse_witness_list(std::string_view spec) {
  std::vector<PeerId> out;
  std::size_t pos = 0;
  while (pos < spec.size()) {
    const auto is_sep = [](char c) {
      return c == ',' || c == ' ' || c == '\t';
    };
    while (pos < spec.size() && is_sep(spec[pos])) {
      ++pos;
    }
    std::size_t end = pos;
    while (end < spec.size() && !is_sep(spec[end])) {
      ++end;
    }
    if (end > pos) {
      const auto id = parse_id(spec.substr(pos, end - pos));
      if (!id) {
        return std::nullopt;
      }
      if (std::find(out.begin(), out.end(), *id) == out.end()) {
        out.push_back(*id);
      }
    }
    pos = end;
  }
  return out;
}

std::vector<PeerId> network_witnesses(std::string_view network) {
  for (const auto& p : generated::kNetworkPolicies) {
    if (p.name == network) {
      // The baked spec is validated by a build-time test, so it parses; fall
      // back to no witnesses (fail closed) if that ever fails to hold.
      if (auto list = parse_witness_list(p.witnesses)) {
        return std::move(*list);
      }
      return {};
    }
  }
  return {};
}

bool is_listed_witness(const std::vector<PeerId>& allowlist,
                       const PeerId& id) noexcept {
  return std::find(allowlist.begin(), allowlist.end(), id) != allowlist.end();
}

RoleSet effective_roles(const std::vector<PeerId>& allowlist, const PeerId& id,
                        RoleSet roles) noexcept {
  if (has_role(roles, Role::witness) && !is_listed_witness(allowlist, id)) {
    return static_cast<RoleSet>(roles & ~role_bit(Role::witness));
  }
  return roles;
}

WitnessActivation witness_activation(RoleSet requested, bool configured,
                                     const std::vector<PeerId>& allowlist,
                                     const PeerId& self) {
  WitnessActivation out;
  out.roles = static_cast<RoleSet>(requested & ~role_bit(Role::witness));
  if (!has_role(requested, Role::witness)) {
    return out;  // not requested: nothing to run, nothing to report
  }
  if (!is_listed_witness(allowlist, self)) {
    out.reason = "this node id is not on the network's witness allowlist";
    return out;
  }
  if (!configured) {
    out.reason = "no [witness] section in the config";
    return out;
  }
  out.active = true;
  out.roles = requested;
  return out;
}

}  // namespace tier::core
