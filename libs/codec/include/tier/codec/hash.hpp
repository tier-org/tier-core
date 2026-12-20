#pragma once

#include <string_view>

#include "tier/codec/defs.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

// The hash an object's signature covers: SHA-256(domain || 0x00 || encoding).
// The 0x00 separates the domain tag from the body so no object of one type can
// ever collide with a differently-tagged object. Each object type has its own
// tag (see the domain-tag table in payments-v0-design.md section 3.2).
[[nodiscard]] tier::crypto::Digest256 tagged_hash(std::string_view domain,
                                                  ByteSpan encoding);

}  // namespace tier::codec
