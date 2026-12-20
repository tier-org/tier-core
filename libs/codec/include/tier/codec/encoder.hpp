#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include "tier/codec/defs.hpp"

namespace tier::codec {

// Append-only writer for the canonical format. Integers are big-endian,
// fixed-width. Length/count prefixes are u8 or u16 as the schema dictates; a
// value that does not fit the chosen prefix is a programmer error in our own
// object layout and throws CodecError (it is never driven by untrusted input).
class Encoder {
 public:
  void u8(std::uint8_t v);
  void u16(std::uint16_t v);
  void u32(std::uint32_t v);
  void u64(std::uint64_t v);
  void boolean(bool v);  // one byte, 0 or 1

  // Raw fixed-width field (hash32, pubkey32, sig64): no length prefix, the
  // width lives in the schema.
  void fixed(ByteSpan data);

  // Variable bytes/string with a length prefix. Throws if the length does not
  // fit the prefix width.
  void bytes_u8(ByteSpan data);
  void bytes_u16(ByteSpan data);
  void bytes_u32(ByteSpan data);  // large fields (e.g. a <=64 KiB blob)

  // List element-count prefix. Throws if the count does not fit the prefix
  // width. Elements follow, written by the caller.
  void count_u8(std::size_t n);
  void count_u16(std::size_t n);
  void count_u32(std::size_t n);

  [[nodiscard]] const std::vector<Byte>& bytes() const noexcept { return buf_; }
  [[nodiscard]] std::vector<Byte> take() noexcept { return std::move(buf_); }
  [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }

 private:
  std::vector<Byte> buf_;
};

}  // namespace tier::codec
