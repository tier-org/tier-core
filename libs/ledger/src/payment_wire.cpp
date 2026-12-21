#include "tier/ledger/payment_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "tier/core/control.hpp"

namespace tier::ledger {
namespace {

using tier::crypto::Byte;
using tier::crypto::ByteSpan;

constexpr Byte kSubmit = static_cast<Byte>(tier::core::ControlType::transfer_submit);
constexpr Byte kVote = static_cast<Byte>(tier::core::ControlType::transfer_vote);
constexpr Byte kCommit = static_cast<Byte>(tier::core::ControlType::transfer_commit);

// A payment control message must fit one transport frame (tier::net rejects
// frames over 65536 bytes). Reject anything larger before decoding.
constexpr std::size_t kMaxPaymentMessageBytes = 65536;

std::vector<Byte> tagged(Byte tag, const std::vector<Byte>& body) {
  std::vector<Byte> out;
  out.reserve(body.size() + 1);
  out.push_back(tag);
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

}  // namespace

std::vector<Byte> encode_transfer_submit(const Transfer& t) {
  return tagged(kSubmit, encode_transfer(t));
}

std::optional<Transfer> decode_transfer_submit(ByteSpan in) {
  if (in.empty() || in[0] != kSubmit || in.size() > kMaxPaymentMessageBytes) {
    return std::nullopt;
  }
  return decode_transfer(in.subspan(1));
}

std::vector<Byte> encode_transfer_vote(const tier::codec::Vote& v) {
  return tagged(kVote, tier::codec::encode_vote(v));
}

std::optional<tier::codec::Vote> decode_transfer_vote(ByteSpan in) {
  if (in.empty() || in[0] != kVote || in.size() > kMaxPaymentMessageBytes) {
    return std::nullopt;
  }
  return tier::codec::decode_vote(in.subspan(1));
}

std::vector<Byte> encode_transfer_refusal(const TransferRefusal& r) {
  std::vector<Byte> out;
  out.reserve(2 + 32 + 32 + 1 + 32);
  out.push_back(kVote);
  out.push_back(kRefusalFormat);
  out.insert(out.end(), r.tx_hash.begin(), r.tx_hash.end());
  out.insert(out.end(), r.member_key.begin(), r.member_key.end());
  out.push_back(static_cast<Byte>(r.reason));
  out.insert(out.end(), r.conflict_tx.begin(), r.conflict_tx.end());
  return out;
}

std::optional<TransferRefusal> decode_transfer_refusal(ByteSpan in) {
  constexpr std::size_t kLen = 2 + 32 + 32 + 1 + 32;
  if (in.size() != kLen || in[0] != kVote || in[1] != kRefusalFormat) {
    return std::nullopt;
  }
  TransferRefusal r;
  std::size_t pos = 2;
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(pos), 32, r.tx_hash.begin());
  pos += 32;
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(pos), 32,
              r.member_key.begin());
  pos += 32;
  const Byte reason = in[pos++];
  if (reason < static_cast<Byte>(VoteRefusal::invalid) ||
      reason > static_cast<Byte>(VoteRefusal::wrong_committee)) {
    return std::nullopt;
  }
  r.reason = static_cast<VoteRefusal>(reason);
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(pos), 32,
              r.conflict_tx.begin());
  return r;
}

std::vector<Byte> encode_transfer_commit(const Transfer& t,
                                         const tier::codec::Certificate& cert) {
  const auto body = encode_transfer(t);
  const auto cert_bytes = tier::codec::encode_certificate(cert);
  const auto tlen = static_cast<std::uint32_t>(body.size());
  std::vector<Byte> out;
  out.reserve(body.size() + cert_bytes.size() + 5);
  out.push_back(kCommit);
  out.push_back(static_cast<Byte>((tlen >> 24) & 0xFF));
  out.push_back(static_cast<Byte>((tlen >> 16) & 0xFF));
  out.push_back(static_cast<Byte>((tlen >> 8) & 0xFF));
  out.push_back(static_cast<Byte>(tlen & 0xFF));
  out.insert(out.end(), body.begin(), body.end());
  out.insert(out.end(), cert_bytes.begin(), cert_bytes.end());
  return out;
}

std::optional<CommitMessage> decode_transfer_commit(ByteSpan in) {
  constexpr std::size_t kHeader = 5;  // tag + u32 BE transfer length
  if (in.size() < kHeader || in[0] != kCommit || in.size() > kMaxPaymentMessageBytes) {
    return std::nullopt;
  }
  const auto tlen = (static_cast<std::uint32_t>(in[1]) << 24) |
                    (static_cast<std::uint32_t>(in[2]) << 16) |
                    (static_cast<std::uint32_t>(in[3]) << 8) |
                    static_cast<std::uint32_t>(in[4]);
  if (tlen > in.size() - kHeader) {
    return std::nullopt;
  }
  auto transfer = decode_transfer(in.subspan(kHeader, tlen));
  if (!transfer) {
    return std::nullopt;
  }
  auto cert = tier::codec::decode_certificate(in.subspan(kHeader + tlen));
  if (!cert) {
    return std::nullopt;
  }
  return CommitMessage{std::move(*transfer), std::move(*cert)};
}

}  // namespace tier::ledger
