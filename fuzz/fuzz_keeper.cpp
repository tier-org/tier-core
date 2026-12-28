#include <cstddef>
#include <cstdint>

#include "tier/keeper/keeper.hpp"

// Keepers decode records, signed access requests and peer frames from anyone
// (clients through the gateway, other keepers through sync), and clients
// decode the pages and results keepers answer with. None may crash, hang or
// read out of bounds on any input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  namespace kp = tier::keeper;
  const kp::ByteSpan in(data, size);
  (void)kp::decode_record(in);
  (void)kp::decode_access("mainnet", in);
  (void)kp::decode_page(in);
  (void)kp::decode_changes(in);
  (void)kp::decode_bare_commit(in);
  (void)kp::decode_genesis_data(in);
  (void)kp::decode_result(in);
  if (const auto f = kp::parse_frame(in)) {
    const kp::ByteSpan body(f->body.data(), f->body.size());
    (void)kp::decode_record(body);
    (void)kp::decode_access("mainnet", body);
    (void)kp::decode_changes(body);
  }
  return 0;
}
