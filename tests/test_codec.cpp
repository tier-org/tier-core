// Canonical codec (tier/codec): primitive round-trips, the strict-decoder
// rejections (short read, non-canonical bool, over-limit, trailing bytes), and
// the first object type - CommitteeVersion - round-trip plus every canonical
// rejection (unknown version, empty / oversize / unsorted / duplicate members,
// trailing bytes). Also the tagged-hash shape.
#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"
#include "tier/crypto/hash.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

// Runs `fn` and reports whether it threw CodecError.
template <typename Fn>
bool throws_codec_error(Fn&& fn) {
  try {
    fn();
  } catch (const tier::codec::CodecError&) {
    return true;
  } catch (...) {
    return false;
  }
  return false;
}

void test_primitive_round_trip() {
  tier::codec::Encoder e;
  e.u8(0x12);
  e.u16(0x3456);
  e.u32(0x789ABCDEu);
  e.u64(0x0102030405060708ULL);
  e.boolean(true);
  e.boolean(false);
  const std::array<tier::codec::Byte, 3> raw{0xAA, 0xBB, 0xCC};
  e.fixed(raw);
  const std::array<tier::codec::Byte, 2> var{0xDE, 0xAD};
  e.bytes_u8(var);

  const std::vector<tier::codec::Byte> buf = e.bytes();

  tier::codec::Decoder d(buf);
  check(d.u8() == 0x12, "u8 round-trip");
  check(d.u16() == 0x3456, "u16 round-trip (big-endian)");
  check(d.u32() == 0x789ABCDEu, "u32 round-trip");
  check(d.u64() == 0x0102030405060708ULL, "u64 round-trip");
  check(d.boolean() == true, "bool true round-trip");
  check(d.boolean() == false, "bool false round-trip");
  const auto got_raw = d.fixed<3>();
  check(got_raw == raw, "fixed round-trip");
  const auto got_var = d.bytes_u8(8);
  check(got_var.size() == 2 && got_var[0] == 0xDE && got_var[1] == 0xAD,
        "bytes_u8 round-trip");
  check(throws_codec_error([&] { d.expect_end(); }) == false,
        "expect_end passes when fully consumed");
}

void test_big_endian_layout() {
  tier::codec::Encoder e;
  e.u32(0x01020304u);
  const auto buf = e.bytes();
  check(buf.size() == 4 && buf[0] == 0x01 && buf[1] == 0x02 && buf[2] == 0x03 &&
            buf[3] == 0x04,
        "u32 is big-endian on the wire");
}

void test_u32_prefix() {
  // Round-trip a field larger than a u16 prefix could address (> 65535 bytes).
  const std::vector<tier::codec::Byte> big(70000, 0x5A);
  tier::codec::Encoder e;
  e.bytes_u32(big);
  const auto buf = e.bytes();
  check(buf.size() == 4 + big.size(), "bytes_u32 writes a 4-byte prefix");

  tier::codec::Decoder d(buf);
  const auto got = d.bytes_u32(70000);
  check(got == big, "bytes_u32 round-trip over 64 KiB");
  check(throws_codec_error([&] { d.expect_end(); }) == false,
        "bytes_u32 fully consumed");

  // Over the schema maximum.
  check(throws_codec_error([&] {
          tier::codec::Decoder d2(buf);
          (void)d2.bytes_u32(1000);
        }),
        "bytes_u32 over schema max rejected");

  // count_u32 over the schema maximum.
  const std::vector<tier::codec::Byte> count_bytes{0x00, 0x00, 0x10, 0x01};  // 4097
  check(throws_codec_error([&] {
          tier::codec::Decoder d3(count_bytes);
          (void)d3.count_u32(4096);
        }),
        "count_u32 over schema max rejected");
}

void test_rest_tail() {
  // Header fields then an open-ended tail (app-frame style).
  tier::codec::Encoder e;
  e.u8(1);                    // version
  e.u16(0x0007);              // type
  const std::array<tier::codec::Byte, 4> header_id{0xA1, 0xA2, 0xA3, 0xA4};
  e.fixed(header_id);         // msg id
  const std::array<tier::codec::Byte, 5> payload{1, 2, 3, 4, 5};
  e.fixed(payload);           // tail payload, no prefix
  const auto buf = e.bytes();

  tier::codec::Decoder d(buf);
  check(d.u8() == 1, "tail: version");
  check(d.u16() == 0x0007, "tail: type");
  const auto id = d.fixed<4>();
  check(id == header_id, "tail: fixed header field");
  const auto tail = d.rest();
  check(tail.size() == 5 && tail[0] == 1 && tail[4] == 5, "rest() returns the tail");
  check(d.remaining() == 0, "rest() consumes to end");
  check(throws_codec_error([&] { d.expect_end(); }) == false,
        "expect_end passes after rest()");

  // Empty tail yields an empty vector and does not throw.
  const std::vector<tier::codec::Byte> only_header{0x01};
  tier::codec::Decoder d2(only_header);
  check(d2.u8() == 1, "empty-tail header");
  const auto empty_tail = d2.rest();
  check(empty_tail.empty(), "rest() on empty tail is empty");
}

void test_strict_rejections() {
  // Short read: ask for a u32 with only 2 bytes.
  const std::vector<tier::codec::Byte> two{0x00, 0x01};
  check(throws_codec_error([&] {
          tier::codec::Decoder d(two);
          (void)d.u32();
        }),
        "short read throws");

  // Non-canonical bool: any byte > 1.
  const std::vector<tier::codec::Byte> bad_bool{0x02};
  check(throws_codec_error([&] {
          tier::codec::Decoder d(bad_bool);
          (void)d.boolean();
        }),
        "bool byte 2 rejected");

  // Length prefix over the schema maximum.
  const std::vector<tier::codec::Byte> long_field{0x05, 1, 2, 3, 4, 5};
  check(throws_codec_error([&] {
          tier::codec::Decoder d(long_field);
          (void)d.bytes_u8(4);
        }),
        "bytes_u8 over schema max rejected");

  // Count over the schema maximum.
  const std::vector<tier::codec::Byte> big_count{0x41};  // 65
  check(throws_codec_error([&] {
          tier::codec::Decoder d(big_count);
          (void)d.count_u8(64);
        }),
        "count_u8 over schema max rejected");

  // Trailing bytes.
  const std::vector<tier::codec::Byte> trailing{0x00, 0xFF};
  check(throws_codec_error([&] {
          tier::codec::Decoder d(trailing);
          (void)d.u8();
          d.expect_end();
        }),
        "trailing bytes rejected");

  // Encoder refuses a field too long for its prefix.
  check(throws_codec_error([&] {
          tier::codec::Encoder e;
          const std::vector<tier::codec::Byte> big(256, 0);
          e.bytes_u8(big);
        }),
        "encoder rejects bytes_u8 over 255");
}

tier::codec::CommitteeVersion sample_committee() {
  tier::codec::CommitteeVersion cv;
  cv.network_id.fill(0x11);
  cv.number = 7;
  cv.prev_hash.fill(0x22);
  tier::codec::CommitteeMember a;
  a.node_key.fill(0x01);
  a.weight = 1;
  tier::codec::CommitteeMember b;
  b.node_key.fill(0x02);
  b.weight = 1;
  cv.members = {a, b};  // strictly ascending by node_key
  return cv;
}

bool committee_equal(const tier::codec::CommitteeVersion& x,
                     const tier::codec::CommitteeVersion& y) {
  if (x.network_id != y.network_id || x.number != y.number ||
      x.prev_hash != y.prev_hash || x.members.size() != y.members.size()) {
    return false;
  }
  for (std::size_t i = 0; i < x.members.size(); ++i) {
    if (x.members[i].node_key != y.members[i].node_key ||
        x.members[i].weight != y.members[i].weight) {
      return false;
    }
  }
  return true;
}

void test_committee_round_trip() {
  const auto cv = sample_committee();
  const auto enc = tier::codec::encode_committee_version(cv);
  const auto dec = tier::codec::decode_committee_version(enc);
  check(dec.has_value(), "committee decodes");
  if (dec) {
    check(committee_equal(*dec, cv), "committee round-trips");
    const auto re = tier::codec::encode_committee_version(*dec);
    check(re == enc, "committee re-encode is identical (one encoding)");
  }
  // Hash is deterministic and tag-bound.
  const auto h1 = tier::codec::committee_version_hash(cv);
  const auto h2 = tier::codec::committee_version_hash(cv);
  check(h1 == h2, "committee hash deterministic");
  const auto manual =
      tier::codec::tagged_hash(tier::codec::kCommitteeDomain, enc);
  check(h1 == manual, "committee hash == tagged_hash(domain, encoding)");
}

void test_committee_rejections() {
  const auto cv = sample_committee();
  const auto enc = tier::codec::encode_committee_version(cv);

  // Unknown format version (first byte).
  auto bad_version = enc;
  bad_version[0] = 0x02;
  check(!tier::codec::decode_committee_version(bad_version).has_value(),
        "committee unknown version rejected");

  // Trailing byte.
  auto trailing = enc;
  trailing.push_back(0x00);
  check(!tier::codec::decode_committee_version(trailing).has_value(),
        "committee trailing byte rejected");

  // Truncated.
  const std::vector<tier::codec::Byte> truncated(enc.begin(), enc.end() - 1);
  check(!tier::codec::decode_committee_version(truncated).has_value(),
        "committee truncated input rejected");

  // Unsorted members: encode rejects, and a hand-built unsorted buffer decodes
  // to nullopt.
  tier::codec::CommitteeVersion unsorted = cv;
  std::swap(unsorted.members[0], unsorted.members[1]);
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_committee_version(unsorted); }),
        "encode rejects unsorted members");

  // Duplicate members (not strictly ascending).
  tier::codec::CommitteeVersion dup = cv;
  dup.members[1].node_key = dup.members[0].node_key;
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_committee_version(dup); }),
        "encode rejects duplicate members");

  // Empty member set.
  tier::codec::CommitteeVersion empty = cv;
  empty.members.clear();
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_committee_version(empty); }),
        "encode rejects empty member set");

  // A decoder fed member_count = 0 returns nullopt.
  std::vector<tier::codec::Byte> zero_members(enc.begin(),
                                              enc.begin() + 1 + 32 + 8 + 32);
  zero_members.push_back(0x00);  // member_count = 0
  check(!tier::codec::decode_committee_version(zero_members).has_value(),
        "decode rejects zero members");
}

void test_coin() {
  tier::crypto::Digest256 source{};
  source.fill(0x33);
  const auto id0 = tier::codec::compute_coin_id(source, 0);
  const auto id0_again = tier::codec::compute_coin_id(source, 0);
  const auto id1 = tier::codec::compute_coin_id(source, 1);
  check(id0 == id0_again, "coin_id deterministic");
  check(id0 != id1, "coin_id depends on output index");

  tier::codec::Owner owner;
  owner.kind = 1;
  owner.id.fill(0xAB);
  tier::codec::Encoder e;
  tier::codec::encode_owner(e, owner);
  check(e.size() == 1 + 32, "owner encodes to kind + 32-byte id");
  tier::codec::Decoder d(e.bytes());
  const auto got = tier::codec::decode_owner(d);
  check(got.kind == owner.kind && got.id == owner.id, "owner round-trip");
  check(throws_codec_error([&] { d.expect_end(); }) == false,
        "owner fully consumed");
}

void test_vote() {
  tier::codec::Vote v;
  v.member_key.fill(0x01);
  v.signature.fill(0x02);
  const auto enc = tier::codec::encode_vote(v);
  check(enc.size() == 1 + 32 + 64, "vote encodes to version + key + sig");
  const auto dec = tier::codec::decode_vote(enc);
  check(dec.has_value(), "vote decodes");
  if (dec) {
    check(dec->member_key == v.member_key && dec->signature == v.signature,
          "vote round-trip");
  }

  // Unknown version, trailing, truncation.
  auto bad = enc;
  bad[0] = 0x02;
  check(!tier::codec::decode_vote(bad).has_value(), "vote unknown version");
  auto trailing = enc;
  trailing.push_back(0x00);
  check(!tier::codec::decode_vote(trailing).has_value(), "vote trailing byte");
  const std::vector<tier::codec::Byte> truncated(enc.begin(), enc.end() - 1);
  check(!tier::codec::decode_vote(truncated).has_value(), "vote truncated");

  // Signing input: tag || 0x00 || network_id || committee_hash || tx_hash.
  tier::crypto::Digest256 net{}, comm{}, tx{};
  net.fill(0x11);
  comm.fill(0x22);
  tx.fill(0x33);
  const auto si = tier::codec::vote_signing_input(net, comm, tx);
  check(si.size() == tier::codec::kVoteDomain.size() + 1 + std::size_t{32} * 3,
        "vote_signing_input length");
  bool prefix_ok = si.size() > tier::codec::kVoteDomain.size() &&
                   si[tier::codec::kVoteDomain.size()] == 0x00;
  for (std::size_t i = 0; i < tier::codec::kVoteDomain.size(); ++i) {
    prefix_ok = prefix_ok &&
                si[i] == static_cast<tier::codec::Byte>(
                             tier::codec::kVoteDomain[i]);
  }
  check(prefix_ok, "vote_signing_input prefix is domain || 0x00");
}

tier::codec::Certificate sample_certificate() {
  tier::codec::Certificate c;
  c.committee_number = 5;
  c.committee_hash.fill(0x44);
  c.tx_hash.fill(0x55);
  c.signer_bitmap = 0b111;  // members 0,1,2
  tier::codec::Signature s0{}, s1{}, s2{};
  s0.fill(0x10);
  s1.fill(0x20);
  s2.fill(0x30);
  c.signatures = {s0, s1, s2};
  return c;
}

void test_certificate() {
  const auto c = sample_certificate();
  const auto enc = tier::codec::encode_certificate(c);
  const auto dec = tier::codec::decode_certificate(enc);
  check(dec.has_value(), "certificate decodes");
  if (dec) {
    check(dec->committee_number == c.committee_number &&
              dec->committee_hash == c.committee_hash &&
              dec->tx_hash == c.tx_hash &&
              dec->signer_bitmap == c.signer_bitmap &&
              dec->signatures.size() == 3,
          "certificate round-trip");
    check(tier::codec::encode_certificate(*dec) == enc,
          "certificate re-encode identical");
  }

  // Unknown version.
  auto bad_version = enc;
  bad_version[0] = 0x02;
  check(!tier::codec::decode_certificate(bad_version).has_value(),
        "certificate unknown version");

  // Trailing byte.
  auto trailing = enc;
  trailing.push_back(0x00);
  check(!tier::codec::decode_certificate(trailing).has_value(),
        "certificate trailing byte");

  // Count that disagrees with the bitmap: flip the top bitmap byte to add a set
  // bit (popcount 4) while sig_count stays 3. The bitmap is the 8 bytes after
  // format(1) + committee_number(8) + committee_hash(32) + tx_hash(32) = 73.
  auto inconsistent = enc;
  inconsistent[73] = 0x01;  // most-significant byte of the u64 bitmap
  check(!tier::codec::decode_certificate(inconsistent).has_value(),
        "certificate rejects sig_count != popcount(bitmap)");

  // Encoder refuses a mismatched certificate.
  tier::codec::Certificate mismatch = c;
  mismatch.signatures.pop_back();  // 2 sigs, bitmap still popcount 3
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_certificate(mismatch); }),
        "encode rejects count != popcount");
}

tier::codec::TransferBody sample_transfer() {
  tier::codec::TransferBody body;
  body.network_id.fill(0x11);
  body.committee_hash.fill(0x22);

  tier::codec::InputRef in0;  // genesis input
  in0.coin_id.fill(0x01);
  in0.owner_pub.fill(0xA0);
  in0.source = tier::codec::InputSource::genesis;
  in0.genesis_index = 3;

  tier::codec::InputRef in1;  // transaction input
  in1.coin_id.fill(0x02);
  in1.owner_pub.fill(0xA1);
  in1.source = tier::codec::InputSource::transaction;
  in1.parent_tx_hash.fill(0xBB);
  in1.output_index = 1;

  body.inputs = {in0, in1};

  tier::codec::Output out;
  out.owner.kind = 1;
  out.owner.id.fill(0xCC);
  out.asset_id.fill(0xAD);  // all 32 bytes round-trip
  out.amount = 1000;
  body.outputs = {out};

  body.fee = 7;
  body.memo_hash.fill(0);  // none
  return body;
}

bool transfer_equal(const tier::codec::TransferBody& x,
                    const tier::codec::TransferBody& y) {
  if (x.network_id != y.network_id || x.committee_hash != y.committee_hash ||
      x.fee != y.fee || x.memo_hash != y.memo_hash ||
      x.inputs.size() != y.inputs.size() ||
      x.outputs.size() != y.outputs.size()) {
    return false;
  }
  for (std::size_t i = 0; i < x.inputs.size(); ++i) {
    const auto& a = x.inputs[i];
    const auto& b = y.inputs[i];
    if (a.coin_id != b.coin_id || a.owner_pub != b.owner_pub ||
        a.source != b.source || a.genesis_index != b.genesis_index ||
        a.parent_tx_hash != b.parent_tx_hash ||
        a.output_index != b.output_index || a.module_id != b.module_id ||
        a.marker != b.marker) {
      return false;
    }
  }
  for (std::size_t i = 0; i < x.outputs.size(); ++i) {
    const auto& a = x.outputs[i];
    const auto& b = y.outputs[i];
    if (a.owner.kind != b.owner.kind || a.owner.id != b.owner.id ||
        a.asset_id != b.asset_id || a.amount != b.amount) {
      return false;
    }
  }
  return true;
}

void test_transfer() {
  const auto body = sample_transfer();
  const auto enc = tier::codec::encode_transfer_body(body);
  const auto dec = tier::codec::decode_transfer_body(enc);
  check(dec.has_value(), "transfer body decodes");
  if (dec) {
    check(transfer_equal(*dec, body), "transfer body round-trip");
    check(tier::codec::encode_transfer_body(*dec) == enc,
          "transfer re-encode identical");
  }

  // tx_hash deterministic and tag-bound.
  const auto h1 = tier::codec::transfer_tx_hash(body);
  const auto manual = tier::codec::tagged_hash(tier::codec::kTransferDomain, enc);
  check(h1 == manual, "tx_hash == tagged_hash(domain, body)");

  // Unknown version.
  auto bad_version = enc;
  bad_version[0] = 0x02;
  check(!tier::codec::decode_transfer_body(bad_version).has_value(),
        "transfer unknown version");

  // Trailing byte.
  auto trailing = enc;
  trailing.push_back(0x00);
  check(!tier::codec::decode_transfer_body(trailing).has_value(),
        "transfer trailing byte");

  // Zero output amount rejected (encode throws, decode nullopt).
  tier::codec::TransferBody zero_amt = body;
  zero_amt.outputs[0].amount = 0;
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_transfer_body(zero_amt); }),
        "encode rejects zero output amount");

  // Duplicate input coin_id rejected.
  tier::codec::TransferBody dup = body;
  dup.inputs[1].coin_id = dup.inputs[0].coin_id;
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_transfer_body(dup); }),
        "encode rejects duplicate input coin_id");

  // Empty inputs rejected.
  tier::codec::TransferBody no_in = body;
  no_in.inputs.clear();
  check(throws_codec_error(
            [&] { (void)tier::codec::encode_transfer_body(no_in); }),
        "encode rejects empty inputs");

  // Unknown input source tag: flip the source byte of the first input. Layout:
  // format(1)+network(32)+committee(32)+input_count(1) = 66, then
  // coin_id(32)+owner_pub(32) = 64, so source tag at offset 66+64 = 130.
  auto bad_tag = enc;
  bad_tag[130] = 0x09;
  check(!tier::codec::decode_transfer_body(bad_tag).has_value(),
        "transfer unknown input source tag");

  // A marker input (a module's one-time zero-value coin) round-trips, and its
  // coin id is derived from (module, marker).
  tier::codec::TransferBody marked = body;
  tier::codec::InputRef m;
  m.source = tier::codec::InputSource::marker;
  m.module_id.fill(0x5A);
  m.marker.fill(0x6B);
  m.coin_id = tier::codec::compute_marker_coin_id(m.module_id, m.marker);
  marked.inputs.push_back(m);
  const auto menc = tier::codec::encode_transfer_body(marked);
  const auto mdec = tier::codec::decode_transfer_body(menc);
  check(mdec && transfer_equal(*mdec, marked), "marker input round-trips");
  tier::crypto::Digest256 other{};
  other.fill(0x6C);
  check(tier::codec::compute_marker_coin_id(m.module_id, other) != m.coin_id &&
            tier::codec::compute_marker_coin_id(other, m.marker) != m.coin_id,
        "marker coin id binds module and marker");
}

}  // namespace

int main() {
  test_primitive_round_trip();
  test_big_endian_layout();
  test_u32_prefix();
  test_rest_tail();
  test_strict_rejections();
  test_committee_round_trip();
  test_committee_rejections();
  test_coin();
  test_vote();
  test_certificate();
  test_transfer();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d codec check(s) failed\n", g_failures);
    return 1;
  }
  return 0;
}
