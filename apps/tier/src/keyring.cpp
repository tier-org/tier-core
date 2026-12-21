#include "keyring.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>

#include "paths.hpp"
#include "tier/keystore/keystore.hpp"

namespace tier::client {
namespace {

std::optional<std::vector<std::uint8_t>> read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(in),
                                   std::istreambuf_iterator<char>());
}

// Create `path` exclusively with mode 0600 and write all of `data`.
bool write_new_private_file(const std::string& path,
                            const std::vector<std::uint8_t>& data) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                        0600);
  if (fd < 0) {
    return false;
  }
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t w = ::write(fd, data.data() + off, data.size() - off);
    if (w <= 0) {
      ::close(fd);
      ::unlink(path.c_str());
      return false;
    }
    off += static_cast<std::size_t>(w);
  }
  const bool ok = ::fsync(fd) == 0;
  ::close(fd);
  if (!ok) {
    ::unlink(path.c_str());
  }
  return ok;
}

}  // namespace

void secure_zero(void* p, std::size_t n) {
  auto* volatile v = static_cast<volatile std::uint8_t*>(p);
  for (std::size_t i = 0; i < n; ++i) {
    v[i] = 0;
  }
}

bool Keyring::valid_label(const std::string& label) {
  if (label.empty() || label.size() > 32) {
    return false;
  }
  return std::all_of(label.begin(), label.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
           c == '-';
  });
}

std::string Keyring::path_for(const std::string& label) const {
  return dir_ + "/" + label + ".json";
}

std::optional<tier::crypto::Ed25519PublicKey> Keyring::create(
    const std::string& label, const std::string& passphrase,
    std::string& err) const {
  return store(label, tier::crypto::NodeIdentity::generate(), passphrase, err);
}

std::optional<tier::crypto::Ed25519PublicKey> Keyring::import_seed(
    const std::string& label, tier::crypto::ByteSpan seed,
    const std::string& passphrase, std::string& err) const {
  if (seed.size() != 32) {
    err = "a seed is exactly 32 bytes";
    return std::nullopt;
  }
  return store(label, tier::crypto::NodeIdentity::from_seed(seed), passphrase,
               err);
}

std::optional<tier::crypto::Ed25519PublicKey> Keyring::store(
    const std::string& label, const tier::crypto::NodeIdentity& id,
    const std::string& passphrase, std::string& err) const {
  if (!valid_label(label)) {
    err = "label must be 1-32 chars of a-z, 0-9, '_' or '-'";
    return std::nullopt;
  }
  if (!ensure_private_dir(dir_)) {
    err = "cannot create keystore directory " + dir_;
    return std::nullopt;
  }
  const std::string path = path_for(label);
  std::error_code ec;
  if (std::filesystem::exists(path, ec)) {
    err = "identity '" + label + "' already exists";
    return std::nullopt;
  }
  const auto& seed = id.seed();
  const auto doc = tier::keystore::encrypt(
      label, tier::crypto::ByteSpan(seed.data(), seed.size()), passphrase);
  if (!write_new_private_file(path, doc)) {
    err = "cannot write " + path;
    return std::nullopt;
  }
  return id.public_key();
}

std::vector<KeyEntry> Keyring::list() const {
  std::vector<KeyEntry> out;
  std::error_code ec;
  for (const auto& de : std::filesystem::directory_iterator(dir_, ec)) {
    if (!de.is_regular_file(ec) || de.path().extension() != ".json") {
      continue;
    }
    const auto bytes = read_file(de.path().string());
    if (!bytes) {
      continue;
    }
    const auto hdr = tier::keystore::read_header(
        tier::crypto::ByteSpan(bytes->data(), bytes->size()));
    // The file name is the label; a header that disagrees was renamed or
    // tampered with, and decrypt would fail on it anyway (label is the AAD).
    if (!hdr || hdr->label != de.path().stem().string()) {
      continue;
    }
    out.push_back(KeyEntry{hdr->label, hdr->pubkey, de.path().string()});
  }
  std::sort(out.begin(), out.end(),
            [](const KeyEntry& a, const KeyEntry& b) { return a.label < b.label; });
  return out;
}

std::optional<KeyEntry> Keyring::find(const std::string& label) const {
  if (!valid_label(label)) {
    return std::nullopt;
  }
  for (auto& e : list()) {
    if (e.label == label) {
      return e;
    }
  }
  return std::nullopt;
}

std::optional<tier::crypto::NodeIdentity> Keyring::unlock(
    const std::string& label, const std::string& passphrase,
    std::string& err) const {
  if (!valid_label(label)) {
    err = "invalid label '" + label + "'";
    return std::nullopt;
  }
  const auto bytes = read_file(path_for(label));
  if (!bytes) {
    err = "no identity '" + label + "' in " + dir_;
    return std::nullopt;
  }
  auto seed = tier::keystore::decrypt(
      tier::crypto::ByteSpan(bytes->data(), bytes->size()), passphrase);
  if (!seed) {
    err = "wrong passphrase or damaged keystore file";
    return std::nullopt;
  }
  auto id = tier::crypto::NodeIdentity::from_seed(
      tier::crypto::ByteSpan(seed->data(), seed->size()));
  secure_zero(seed->data(), seed->size());
  return id;
}

}  // namespace tier::client
