#include "tier/codec/decoder.hpp"

#include <algorithm>

namespace tier::codec {

void Decoder::need(std::size_t n) {
  if (remaining() < n) {
    throw CodecError("short read");
  }
}

std::uint8_t Decoder::u8() {
  need(1);
  return in_[pos_++];
}

std::uint16_t Decoder::u16() {
  need(2);
  std::uint16_t v = 0;
  for (std::size_t i = 0; i < 2; ++i) {
    v = static_cast<std::uint16_t>((v << 8) | in_[pos_ + i]);
  }
  pos_ += 2;
  return v;
}

std::uint32_t Decoder::u32() {
  need(4);
  std::uint32_t v = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    v = (v << 8) | static_cast<std::uint32_t>(in_[pos_ + i]);
  }
  pos_ += 4;
  return v;
}

std::uint64_t Decoder::u64() {
  need(8);
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<std::uint64_t>(in_[pos_ + i]);
  }
  pos_ += 8;
  return v;
}

bool Decoder::boolean() {
  const std::uint8_t b = u8();
  if (b > 1) {
    throw CodecError("non-canonical bool");
  }
  return b == 1;
}

void Decoder::fixed(std::span<Byte> out) {
  need(out.size());
  std::copy_n(in_.begin() + static_cast<ByteSpan::difference_type>(pos_),
              out.size(), out.begin());
  pos_ += out.size();
}

std::vector<Byte> Decoder::bytes_u8(std::size_t max) {
  const std::size_t len = u8();
  if (len > max) {
    throw CodecError("bytes_u8: length exceeds schema limit");
  }
  std::vector<Byte> v(len);
  fixed(std::span<Byte>(v));
  return v;
}

std::vector<Byte> Decoder::bytes_u16(std::size_t max) {
  const std::size_t len = u16();
  if (len > max) {
    throw CodecError("bytes_u16: length exceeds schema limit");
  }
  std::vector<Byte> v(len);
  fixed(std::span<Byte>(v));
  return v;
}

std::vector<Byte> Decoder::bytes_u32(std::size_t max) {
  const std::size_t len = u32();
  if (len > max) {
    throw CodecError("bytes_u32: length exceeds schema limit");
  }
  std::vector<Byte> v(len);
  fixed(std::span<Byte>(v));
  return v;
}

std::size_t Decoder::count_u8(std::size_t max) {
  const std::size_t n = u8();
  if (n > max) {
    throw CodecError("count_u8: count exceeds schema limit");
  }
  return n;
}

std::size_t Decoder::count_u16(std::size_t max) {
  const std::size_t n = u16();
  if (n > max) {
    throw CodecError("count_u16: count exceeds schema limit");
  }
  return n;
}

std::size_t Decoder::count_u32(std::size_t max) {
  const std::size_t n = u32();
  if (n > max) {
    throw CodecError("count_u32: count exceeds schema limit");
  }
  return n;
}

std::vector<Byte> Decoder::rest() {
  const auto begin =
      in_.begin() + static_cast<ByteSpan::difference_type>(pos_);
  std::vector<Byte> v(begin, in_.end());
  pos_ = in_.size();
  return v;
}

void Decoder::expect_end() {
  if (remaining() != 0) {
    throw CodecError("trailing bytes");
  }
}

}  // namespace tier::codec
