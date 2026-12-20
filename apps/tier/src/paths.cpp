#include "paths.hpp"

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <system_error>

#include "tier/core/seeds.hpp"

namespace tier::client {
namespace {

std::string env_or_empty(const char* name) {
  const char* const v = std::getenv(name);
  return (v != nullptr) ? std::string(v) : std::string();
}

}  // namespace

std::string tier_home() {
  if (auto h = env_or_empty("TIER_HOME"); !h.empty()) {
    return h;
  }
  if (auto h = env_or_empty("HOME"); !h.empty()) {
    return h + "/.tier";
  }
  if (const passwd* pw = ::getpwuid(::getuid());
      pw != nullptr && pw->pw_dir != nullptr) {
    return std::string(pw->pw_dir) + "/.tier";
  }
  return ".tier";
}

std::string messenger_keystore_dir(const std::string& home) {
  return home + "/messenger/keystore";
}

std::string client_socket_path() {
  if (auto s = env_or_empty("TIER_CLIENT_SOCK"); !s.empty()) {
    return s;
  }
  return "/run/tierd/client.sock";
}

std::string network_name() {
  if (auto n = env_or_empty("TIER_NETWORK"); !n.empty()) {
    return n;
  }
  return std::string(tier::core::kDefaultNetwork);
}

bool ensure_private_dir(const std::string& dir) {
  namespace fs = std::filesystem;
  std::error_code ec;
  fs::path p;
  for (const auto& part : fs::path(dir)) {
    p /= part;
    if (fs::exists(p, ec)) {
      continue;
    }
    if (!fs::create_directory(p, ec) || ec) {
      return false;
    }
    if (::chmod(p.c_str(), 0700) != 0) {
      return false;
    }
  }
  return fs::is_directory(dir, ec);
}

}  // namespace tier::client
