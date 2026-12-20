#include "tier/codec/encoder.hpp"

namespace tier::codec {

void Encoder::u8(std::uint8_t v) { buf_.push_back(v); }

void Encoder::u16(std::uint16_t v) {
  for (int s = 8; s >= 0; s -= 8) {
    buf_.push_back(static_cast<Byte>((static_cast<unsigned>(v) >> s) & 0xFFu));
  }
}

void Encoder::u32(std::uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) {
    buf_.push_back(static_cast<Byte>((v >> s) & 0xFFu));
  }
}

void Encoder::u64(std::uint64_t v) {
  for (int s = 56; s >= 0; s -= 8) {
    buf_.push_back(static_cast<Byte>((v >> s) & 0xFFu));
  }
}

void Encoder::boolean(bool v) { buf_.push_back(v ? Byte{1} : Byte{0}); }

void Encoder::fixed(ByteSpan data) {
  buf_.insert(buf_.end(), data.begin(), data.end());
}

void Encoder::bytes_u8(ByteSpan data) {
  if (data.size() > 0xFFu) {
    throw CodecError("bytes_u8: length exceeds u8 prefix");
  }
  u8(static_cast<std::uint8_t>(data.size()));
  fixed(data);
}

void Encoder::bytes_u16(ByteSpan data) {
  if (data.size() > 0xFFFFu) {
    throw CodecError("bytes_u16: length exceeds u16 prefix");
  }
  u16(static_cast<std::uint16_t>(data.size()));
  fixed(data);
}

void Encoder::bytes_u32(ByteSpan data) {
  if (data.size() > 0xFFFFFFFFu) {
    throw CodecError("bytes_u32: length exceeds u32 prefix");
  }
  u32(static_cast<std::uint32_t>(data.size()));
  fixed(data);
}

void Encoder::count_u8(std::size_t n) {
  if (n > 0xFFu) {
    throw CodecError("count_u8: count exceeds u8 prefix");
  }
  u8(static_cast<std::uint8_t>(n));
}

void Encoder::count_u16(std::size_t n) {
  if (n > 0xFFFFu) {
    throw CodecError("count_u16: count exceeds u16 prefix");
  }
  u16(static_cast<std::uint16_t>(n));
}

void Encoder::count_u32(std::size_t n) {
  if (n > 0xFFFFFFFFu) {
    throw CodecError("count_u32: count exceeds u32 prefix");
  }
  u32(static_cast<std::uint32_t>(n));
}

}  // namespace tier::codec
