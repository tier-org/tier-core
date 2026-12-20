#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "tier/codec/defs.hpp"

namespace tier::codec {

// Strict cursor over a byte span. Every read is bounds-checked; any violation
// throws CodecError. The decoder never advances past the end and never trusts a
// length or count past the caller-supplied maximum. After reading an object,
// call expect_end() to reject trailing bytes - a core part of the one-encoding
// rule.
class Decoder {
 public:
  explicit Decoder(ByteSpan input) noexcept : in_(input) {}

  std::uint8_t u8();
  std::uint16_t u16();
  std::uint32_t u32();
  std::uint64_t u64();
  bool boolean();  // rejects any byte other than 0 or 1

  // Fill `out` with exactly out.size() bytes.
  void fixed(std::span<Byte> out);

  // Fixed-width field of compile-time size (hash32, pubkey32, sig64).
  template <std::size_t N>
  [[nodiscard]] std::array<Byte, N> fixed() {
    std::array<Byte, N> a{};
    fixed(std::span<Byte>(a));
    return a;
  }

  // Variable bytes with a length prefix; rejects a length above `max`.
  [[nodiscard]] std::vector<Byte> bytes_u8(std::size_t max);
  [[nodiscard]] std::vector<Byte> bytes_u16(std::size_t max);
  [[nodiscard]] std::vector<Byte> bytes_u32(std::size_t max);

  // List element count; rejects a count above `max`.
  [[nodiscard]] std::size_t count_u8(std::size_t max);
  [[nodiscard]] std::size_t count_u16(std::size_t max);
  [[nodiscard]] std::size_t count_u32(std::size_t max);

  // Consume and return all remaining bytes: an open-ended tail field with no
  // length prefix (e.g. a sealed inner payload that runs to the end of the
  // buffer). Must be the last field read; afterwards remaining() == 0. Never
  // throws (an empty tail yields an empty vector).
  [[nodiscard]] std::vector<Byte> rest();

  // Reject any remaining bytes.
  void expect_end();

  [[nodiscard]] std::size_t remaining() const noexcept {
    return in_.size() - pos_;
  }

 private:
  void need(std::size_t n);  // throws CodecError if fewer than n bytes remain

  ByteSpan in_;
  std::size_t pos_ = 0;
};

}  // namespace tier::codec
