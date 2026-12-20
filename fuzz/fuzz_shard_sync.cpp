#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

#include "tier/consensus/shard_sync.hpp"

namespace {

// For every input a decoder accepts, assert the one-encoding invariant
// encode(decode(x)) == x. A catch-up response is relayed between replicas, so a
// second valid encoding of the same content would be a malleability bug.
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

// The shard sync decoders parse bytes a peer controls during catch-up, so no
// decoder may crash or read out of bounds on any input. Drive each decoder, the
// type peek, and the canonical round-trip on anything accepted.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
  namespace cns = tier::consensus;
  const std::span<const std::uint8_t> in(data, size);
  (void)cns::peek_sync_type(in);
  check_round_trip(cns::decode_sync_request(in), cns::encode_sync_request, data,
                   size);
  check_round_trip(cns::decode_sync_response(in), cns::encode_sync_response, data,
                   size);
  return 0;
}
