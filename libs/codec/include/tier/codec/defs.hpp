#pragma once

#include <stdexcept>

#include "tier/crypto/primitives.hpp"

// Canonical binary codec for signed/stored Tier objects (money and, later,
// module state). Pure format: no network, no storage, no interpretation of what
// the bytes mean. The strict-decoder discipline (one encoding, hard limits,
// reject trailing bytes / unknown versions / non-canonical order) is the whole
// point - these bytes are hashed and signed, so a second valid encoding of the
// same value would be a signature-malleability bug. See
// docs-internal/payments-v0-design.md section 3.
namespace tier::codec {

using Byte = tier::crypto::Byte;
using ByteSpan = tier::crypto::ByteSpan;

// Thrown by the primitive readers/writers on any rule violation: a short read,
// a value past a prefix width or a schema limit, a non-boolean bool, or trailing
// bytes. Object decoders (e.g. decode_committee_version) catch it at their
// boundary and return std::nullopt, so callers and fuzz targets never see it.
class CodecError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

}  // namespace tier::codec
