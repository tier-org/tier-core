#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>

#include "tier/codec/committee.hpp"

// The codec decodes signed objects from bytes a peer controls, so it must never
// crash or read out of bounds on any input. Drive the CommitteeVersion decoder
// and, on every input it accepts, assert the one-encoding invariant:
// encode(decode(x)) == x. A mismatch means a non-canonical encoding slipped
// through the decoder, which for a signed object is a malleability bug.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
  const std::span<const std::uint8_t> in(data, size);
  const auto cv = tier::codec::decode_committee_version(in);
  if (cv) {
    const auto re = tier::codec::encode_committee_version(*cv);
    if (re.size() != size ||
        std::memcmp(re.data(), data, size) != 0) {
      std::abort();  // decode accepted a non-canonical encoding
    }
  }
  return 0;
}
