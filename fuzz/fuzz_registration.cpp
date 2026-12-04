#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "tier/msg/registration.hpp"

// Validator registry files arrive as pull requests from anyone, and CI parses
// and verifies every one of them (tierctl validator-verify), so the parser and
// the verifier must never crash or read out of bounds on any input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  std::string error;
  if (const auto reg = tier::msg::parse_registration(text, error)) {
    static_cast<void>(tier::msg::verify_registration(*reg, 1800000000));
    static_cast<void>(tier::msg::render_registration(*reg));
  }
  return 0;
}
