#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"

// Passphrase-encrypted Ed25519 seed store (libs/keystore), shared by the wallet
// and messenger clients. One entry = one file, an eth-style JSON object so it is
// inspectable: the public `label` and `pubkey` sit in the clear, while the
// 32-byte secret seed is sealed with ChaCha20-Poly1305 under a key derived from
// the passphrase via PBKDF2-HMAC-SHA256. The AEAD tag is the integrity check, so
// a wrong passphrase (or any tampering) fails `decrypt` with no separate MAC.
// The plaintext seed is NEVER written to disk - that is the whole point.
//
// This library only turns (seed, passphrase) <-> bytes. The runtime unlock
// policy lives in the clients: the wallet decrypts per signing operation and
// zeroizes immediately; the messenger keeps the seed in memory while unlocked.
// Callers own the returned seed and must zeroize it when done.
namespace tier::keystore {

using tier::crypto::Byte;
using tier::crypto::ByteSpan;
using tier::crypto::Ed25519PublicKey;
using tier::crypto::Ed25519Seed;

// PBKDF2 work factor for a human passphrase. Matches the stronger end of
// Ethereum's pbkdf2 keystore default; deliberately slow to resist brute force.
inline constexpr std::uint32_t kDefaultIterations = 262144;
// The most a keystore file may ask for (as the backup archive's bound): a
// file with more is refused, not left to spin the CPU for hours.
inline constexpr std::uint32_t kMaxIterations = 100000000;

// Public, cleartext metadata of a keystore entry - what a client records in its
// local index (DB) without ever unlocking the secret.
struct Header {
  std::string label;
  Ed25519PublicKey pubkey{};
};

// Serialize an encrypted keystore entry for `seed` (32 bytes) under
// `passphrase`. A fresh random salt and nonce are generated each call, so the
// same seed+passphrase never produces the same bytes. `label` and the derived
// public key are stored in the clear. Returns the JSON document bytes. Throws
// std::invalid_argument if `seed` is not 32 bytes.
[[nodiscard]] std::vector<Byte> encrypt(const std::string& label, ByteSpan seed,
                                        const std::string& passphrase);

// Read the public header (label, pubkey) WITHOUT the passphrase. nullopt if the
// document is malformed. Used to list/index identities.
[[nodiscard]] std::optional<Header> read_header(ByteSpan json);

// Decrypt and return the 32-byte seed, or nullopt on a wrong passphrase,
// tampering, or a malformed document. On success the recovered seed's public
// key is checked against the stored `pubkey` as a consistency guard.
[[nodiscard]] std::optional<Ed25519Seed> decrypt(ByteSpan json,
                                                 const std::string& passphrase);

}  // namespace tier::keystore
