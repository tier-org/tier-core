#pragma once

#include <cstddef>
#include <span>

#include "tier/crypto/primitives.hpp"

namespace tier::crypto {

// Fill `out` with cryptographically secure random bytes from the libcrypto
// CSPRNG. Throws std::runtime_error if the backend cannot supply randomness
// (never silently returns weak bytes). Used for salts, nonces and challenges.
void random_bytes(std::span<Byte> out);

}  // namespace tier::crypto
