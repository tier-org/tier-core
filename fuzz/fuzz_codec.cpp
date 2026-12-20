#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>

#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"

namespace {

// For every input a decoder accepts, assert the one-encoding invariant
// encode(decode(x)) == x. A mismatch means a non-canonical encoding slipped
// through, which for a signed object is a malleability bug.
template <typename T, typename Encode>
void check_round_trip(const std::optional<T>& decoded, Encode&& encode,
                      const std::uint8_t* data, std::size_t size) {
  if (!decoded) {
    return;
  }
  const std::vector<std::uint8_t> re = encode(*decoded);
  if (re.size() != size || std::memcmp(re.data(), data, size) != 0) {
    std::abort();
  }
}

}  // namespace

// The codec decodes signed objects from bytes a peer controls, so no decoder may
// crash or read out of bounds on any input. Drive each object decoder and check
// the canonical round-trip on anything it accepts.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
  const std::span<const std::uint8_t> in(data, size);
  check_round_trip(tier::codec::decode_committee_version(in),
                   tier::codec::encode_committee_version, data, size);
  check_round_trip(tier::codec::decode_vote(in), tier::codec::encode_vote, data,
                   size);
  check_round_trip(tier::codec::decode_certificate(in),
                   tier::codec::encode_certificate, data, size);
  check_round_trip(tier::codec::decode_transfer_body(in),
                   tier::codec::encode_transfer_body, data, size);
  return 0;
}
