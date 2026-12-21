#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"

namespace tier::client {

// One identity in a keystore directory: the cleartext header of
// <dir>/<label>.json. The secret seed stays encrypted in the file.
struct KeyEntry {
  std::string label;
  tier::crypto::Ed25519PublicKey pubkey{};
  std::string path;
};

// A directory of passphrase-encrypted identities (libs/keystore format), one
// file per label. The plaintext seed never touches disk: it exists only in
// memory between unlock() and the end of the returned identity's life.
class Keyring {
 public:
  explicit Keyring(std::string dir) : dir_(std::move(dir)) {}

  [[nodiscard]] const std::string& dir() const noexcept { return dir_; }

  // Labels are short file-safe names: [a-z0-9_-], 1..32 chars.
  [[nodiscard]] static bool valid_label(const std::string& label);

  // Generate a fresh identity, encrypt it under `passphrase` and write
  // <dir>/<label>.json (0600, never overwriting). Returns the public key, or
  // nullopt with `err` set (bad label, label exists, I/O failure).
  std::optional<tier::crypto::Ed25519PublicKey> create(
      const std::string& label, const std::string& passphrase,
      std::string& err) const;

  // Same, for an existing 32-byte Ed25519 seed (e.g. a key made with
  // `tierctl keygen` or a genesis key) instead of a fresh one.
  std::optional<tier::crypto::Ed25519PublicKey> import_seed(
      const std::string& label, tier::crypto::ByteSpan seed,
      const std::string& passphrase, std::string& err) const;

  // Every readable entry, sorted by label. Malformed files are skipped.
  [[nodiscard]] std::vector<KeyEntry> list() const;

  [[nodiscard]] std::optional<KeyEntry> find(const std::string& label) const;

  // Decrypt <label> and rebuild the full identity (signing + encryption keys).
  // nullopt with `err` set on an unknown label or a wrong passphrase.
  std::optional<tier::crypto::NodeIdentity> unlock(
      const std::string& label, const std::string& passphrase,
      std::string& err) const;

 private:
  [[nodiscard]] std::string path_for(const std::string& label) const;
  std::optional<tier::crypto::Ed25519PublicKey> store(
      const std::string& label, const tier::crypto::NodeIdentity& id,
      const std::string& passphrase, std::string& err) const;

  std::string dir_;
};

// Overwrite `n` bytes at `p` with zeros in a way the compiler will not elide.
void secure_zero(void* p, std::size_t n);

}  // namespace tier::client
