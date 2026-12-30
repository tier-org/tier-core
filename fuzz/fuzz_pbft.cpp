#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

#include "tier/consensus/pbft_messages.hpp"

namespace {

// For every input a decoder accepts, assert the one-encoding invariant
// encode(decode(x)) == x. A PBFT message is signed and relayed, so a second
// valid encoding would be a malleability bug.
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

// The PBFT message decoders parse bytes another committee member controls, so no
// decoder may crash or read out of bounds on any input. Drive each decoder, the
// type peek, and the canonical round-trip on anything accepted.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
  namespace cns = tier::consensus;
  const std::span<const std::uint8_t> in(data, size);
  (void)cns::peek_msg_type(in);
  check_round_trip(cns::decode_preprepare(in), cns::encode_preprepare, data, size);
  check_round_trip(cns::decode_prepare(in), cns::encode_prepare, data, size);
  check_round_trip(cns::decode_commit(in), cns::encode_commit, data, size);
  check_round_trip(cns::decode_view_change(in), cns::encode_view_change, data, size);
  check_round_trip(cns::decode_new_view(in), cns::encode_new_view, data, size);
  check_round_trip(cns::decode_carried_request(in), cns::encode_carried_request, data, size);
  return 0;
}
