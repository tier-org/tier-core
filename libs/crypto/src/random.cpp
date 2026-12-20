#include "tier/crypto/random.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <stdexcept>

#include <openssl/rand.h>

#include "openssl_backend.hpp"

namespace tier::crypto {

void random_bytes(std::span<Byte> out) {
  if (out.empty()) {
    return;
  }
  // RAND_bytes takes an int length; fill in chunks for spans larger than INT_MAX
  // (never expected here, but keep the contract total).
  std::size_t off = 0;
  while (off < out.size()) {
    const std::size_t chunk =
        std::min<std::size_t>(out.size() - off,
                              static_cast<std::size_t>(
                                  std::numeric_limits<int>::max()));
    if (RAND_bytes(out.data() + off, static_cast<int>(chunk)) != 1) {
      detail::throw_ossl("RAND_bytes");
    }
    off += chunk;
  }
}

}  // namespace tier::crypto
