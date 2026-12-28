// Keepers (libs/keeper): record ids and codecs, rendezvous placement, signed
// access, the bare commit, peer frames, and the SQLite store (put / get pages /
// ack / spent / expire / tombstones / keeper-to-keeper changes / cursors).
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <set>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/core/control.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/keeper/keeper.hpp"
#include "tier/keeper/store.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

namespace kp = tier::keeper;
using kp::Byte;
using kp::ByteSpan;
using kp::Digest256;
using tier::crypto::Ed25519PublicKey;
using tier::crypto::NodeIdentity;

Digest256 filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

kp::Record rec(kp::RecordType t, Byte who, Byte tag, std::uint64_t expires = 0) {
  kp::Record r;
  r.type = t;
  r.recipient = filled(who);
  r.expires = expires;
  r.data = {tag, tag, tag};
  return r;
}

void test_records() {
  const auto r = rec(kp::RecordType::message, 1, 7, 100);
  auto r2 = r;
  r2.expires = 200;
  r2.payer = filled(9);
  check(kp::record_id(r) == kp::record_id(r2), "the id ignores expiry and payer");
  auto r3 = r;
  r3.type = kp::RecordType::proposal;
  check(kp::record_id(r) != kp::record_id(r3), "the id binds the type");
  const auto enc = kp::encode_record(r2);
  const auto dec = kp::decode_record(ByteSpan(enc.data(), enc.size()));
  check(dec && dec->expires == 200 && dec->payer == filled(9) && dec->data == r.data,
        "record round-trips");
  auto bad = enc;
  bad[0] = 9;
  check(!kp::decode_record(ByteSpan(bad.data(), bad.size())), "unknown record type refused");

  const auto g = kp::encode_genesis_data(513);
  check(kp::decode_genesis_data(ByteSpan(g.data(), g.size())) == std::optional<std::uint16_t>(513),
        "genesis data round-trips");
}

void test_responsible() {
  std::vector<Ed25519PublicKey> keepers;
  for (int i = 0; i < 20; ++i) {
    keepers.push_back(NodeIdentity::generate().public_key());
  }
  const auto a = kp::responsible(keepers, filled(1));
  check(a.size() == kp::kReplicas, "kReplicas keepers per recipient");
  auto shuffled = keepers;
  std::reverse(shuffled.begin(), shuffled.end());
  check(kp::responsible(shuffled, filled(1)) == a, "placement does not depend on order");
  check(std::set<Ed25519PublicKey>(a.begin(), a.end()).size() == a.size(), "distinct keepers");
  // Removing a keeper outside the set does not move the set.
  auto fewer = keepers;
  fewer.erase(std::find_if(fewer.begin(), fewer.end(), [&](const Ed25519PublicKey& k) {
    return std::find(a.begin(), a.end(), k) == a.end();
  }));
  check(kp::responsible(fewer, filled(1)) == a, "a keeper leaving elsewhere moves nothing");
  // Removing one inside moves one slot only.
  auto minus = keepers;
  minus.erase(std::find(minus.begin(), minus.end(), a[2]));
  const auto b = kp::responsible(minus, filled(1));
  std::size_t kept = 0;
  for (const auto& k : b) {
    if (std::find(a.begin(), a.end(), k) != a.end()) {
      ++kept;
    }
  }
  check(kept == kp::kReplicas - 1, "a responsible keeper leaving replaces one");
  const std::vector<Ed25519PublicKey> few(keepers.begin(), keepers.begin() + 3);
  check(kp::responsible(few, filled(1)).size() == 3, "fewer keepers: all of them");
  check(kp::responsible(keepers, filled(2)) != a, "another recipient, other keepers");
}

void test_access() {
  const auto id = NodeIdentity::generate();
  kp::Access a;
  a.op = kp::kAccessAck;
  a.recipient = filled(3);
  a.ids = {filled(4), filled(5)};
  a.ts = 1'700'000'000;
  const auto s = kp::sign_access("mainnet", a, id);
  check(s.key == id.public_key(), "signed by the identity");
  const auto enc = kp::encode_access(s);
  const auto dec = kp::decode_access("mainnet", ByteSpan(enc.data(), enc.size()));
  check(dec && dec->ids.size() == 2 && dec->recipient == filled(3) && dec->ts == a.ts,
        "access round-trips");
  auto bad = enc;
  bad[bad.size() - 1] ^= 1;
  check(!kp::decode_access("mainnet", ByteSpan(bad.data(), bad.size())),
        "bad signature refused");
  check(!kp::decode_access("testnet", ByteSpan(enc.data(), enc.size())),
        "access signed for another network refused");
}

void test_bare_commit_and_frames() {
  tier::codec::TransferBody body;
  body.network_id = filled(0x4E);
  body.inputs.emplace_back();
  body.inputs.back().coin_id = filled(0x11);
  body.outputs.push_back(tier::codec::Output{{tier::codec::kOwnerKindSingleKey, filled(1)}, tier::codec::kByteAsset, 5});
  tier::codec::Certificate cert;
  cert.tx_hash = tier::codec::transfer_tx_hash(body);
  const auto enc = kp::encode_bare_commit(body, cert);
  check(!enc.empty() && enc[0] == kp::kBareCommitTag, "bare commit tag");
  const auto dec = kp::decode_bare_commit(ByteSpan(enc.data(), enc.size()));
  check(dec && dec->body.outputs.size() == 1 && dec->cert.tx_hash == cert.tx_hash,
        "bare commit round-trips");

  const std::vector<Byte> body_bytes{1, 2, 3};
  const auto f = kp::frame(kp::Kind::kGet, 0x0102030405060708ULL,
                           ByteSpan(body_bytes.data(), body_bytes.size()));
  check(f[0] == static_cast<Byte>(tier::core::ControlType::keeper_message), "frame control byte");
  const auto p = kp::parse_frame(ByteSpan(f.data(), f.size()));
  check(p && p->kind == kp::Kind::kGet && p->nonce == 0x0102030405060708ULL && p->body == body_bytes,
        "frame round-trips");
  const std::vector<Byte> junk{static_cast<Byte>(tier::core::ControlType::keeper_message), 99, 0, 0, 0, 0, 0, 0, 0, 0};
  check(!kp::parse_frame(ByteSpan(junk.data(), junk.size())), "unknown kind refused");

  const auto r = kp::encode_result(false, "full");
  const auto rd = kp::decode_result(ByteSpan(r.data(), r.size()));
  check(rd && !rd->ok && rd->text == "full", "result round-trips");

  kp::Page page;
  page.next = 9;
  page.more = true;
  page.records = {rec(kp::RecordType::utxo, 1, 1), rec(kp::RecordType::proposal, 1, 2, 50)};
  const auto pe = kp::encode_page(page);
  const auto pd = kp::decode_page(ByteSpan(pe.data(), pe.size()));
  check(pd && pd->next == 9 && pd->more && pd->records.size() == 2 && pd->records[1].expires == 50,
        "page round-trips");

  kp::Changes ch;
  ch.next = 4;
  ch.changes.push_back(kp::Change{3, false, rec(kp::RecordType::message, 2, 3), {}, {}});
  ch.changes.push_back(kp::Change{4, true, {}, filled(7), filled(2)});
  const auto ce = kp::encode_changes(ch);
  const auto cd = kp::decode_changes(ByteSpan(ce.data(), ce.size()));
  check(cd && cd->next == 4 && cd->changes.size() == 2 && !cd->changes[0].deleted &&
            cd->changes[1].deleted && cd->changes[1].id == filled(7),
        "changes round-trip");
}

void test_store() {
  auto opened = kp::Store::open("");
  check(opened.has_value(), "in-memory store opens");
  if (!opened) {
    return;
  }
  kp::Store& s = *opened;
  const std::uint64_t now = 1000;
  using PR = kp::Store::PutResult;

  const auto m1 = rec(kp::RecordType::message, 1, 1, 2000);
  const auto m2 = rec(kp::RecordType::message, 1, 2, 1500);
  const auto u1 = rec(kp::RecordType::utxo, 1, 3);
  const auto other = rec(kp::RecordType::message, 2, 4, 2000);
  check(s.put(m1, {}, now) == PR::stored, "message stored");
  check(s.put(m1, {}, now) == PR::duplicate, "duplicate detected");
  check(s.put(m2, {}, now) == PR::stored, "second message stored");
  check(s.put(u1, {filled(0xA1), filled(0xA2)}, now) == PR::stored, "utxo stored");
  check(s.put(other, {}, now) == PR::stored, "another recipient stored");
  check(s.put(rec(kp::RecordType::message, 1, 5, 900), {}, now) == PR::deleted,
        "an already expired record refused");
  check(s.size() == 4 && s.has(kp::record_id(u1)), "four records");
  check(s.usage(filled(1)) == 6, "usage counts messages and proposals only");

  auto page = s.get(filled(1), 0, now);
  check(page.records.size() == 3 && !page.more, "the recipient's records");
  const auto after = s.get(filled(1), page.next, now);
  check(after.records.empty(), "nothing after the last");

  // Coins: a record goes when all its coins are spent.
  s.spent({filled(0xA1)}, now);
  check(s.has(kp::record_id(u1)), "one coin left: kept");
  s.spent({filled(0xA2)}, now);
  check(!s.has(kp::record_id(u1)), "all coins spent: gone");
  check(s.put(u1, {filled(0xA1)}, now) == PR::deleted, "a deleted record does not come back");

  // Ack by the recipient only.
  check(s.ack(filled(2), {kp::record_id(m1)}, now) == 0, "ack under another recipient ignored");
  check(s.ack(filled(1), {kp::record_id(m1)}, now) == 1, "ack deletes");
  check(s.put(m1, {}, now) == PR::deleted, "an acked record does not come back");

  // Expiry.
  s.expire(1600);
  check(!s.has(kp::record_id(m2)) && s.has(kp::record_id(other)), "expired records go");
  check(s.get(filled(1), 0, 1600).records.empty(), "nothing left for recipient 1");

  // Changes for sync: stores and deletes, filtered by recipient.
  const auto all = s.changes_after(0, 1600, [](const Digest256&) { return true; });
  bool saw_delete = false;
  bool saw_other = false;
  for (const auto& c : all.changes) {
    saw_delete = saw_delete || (c.deleted && c.id == kp::record_id(m1));
    saw_other = saw_other || (!c.deleted && kp::record_id(c.record) == kp::record_id(other));
  }
  check(saw_delete && saw_other, "changes carry stores and deletes");
  const auto only2 =
      s.changes_after(0, 1600, [](const Digest256& r) { return r == filled(2); });
  bool only = !only2.changes.empty();
  for (const auto& c : only2.changes) {
    only = only && (c.deleted ? c.recipient : c.record.recipient) == filled(2);
  }
  check(only && only2.next == all.next, "the filter skips others but moves the cursor");
  const auto none = s.changes_after(all.next, 1600, [](const Digest256&) { return true; });
  check(none.changes.empty(), "no changes after the last");

  // A deletion learned from another keeper.
  auto fresh = kp::Store::open("");
  if (fresh) {
    check(fresh->put(other, {}, now) == PR::stored, "peer store has the record");
    fresh->apply_delete(kp::record_id(other), other.recipient, now);
    check(!fresh->has(kp::record_id(other)) && fresh->put(other, {}, now) == PR::deleted,
          "a synced deletion leaves a tombstone");
    const auto g = rec(kp::RecordType::genesis, 3, 1);
    check(fresh->put(g, {filled(0xB1)}, now) == PR::stored, "genesis record stored");
    const auto ch = fresh->changes_after(0, now, [](const Digest256&) { return true; });
    bool has_genesis = false;
    for (const auto& c : ch.changes) {
      has_genesis = has_genesis || (!c.deleted && c.record.type == kp::RecordType::genesis);
    }
    check(!has_genesis, "genesis records are not synced (each keeper makes them)");
  }

  // Cursors.
  const auto peer = NodeIdentity::generate().public_key();
  check(s.cursor(peer) == 0, "no cursor yet");
  s.set_cursor(peer, 42);
  check(s.cursor(peer) == 42, "cursor kept");

}

}  // namespace

int main() {
  test_records();
  test_responsible();
  test_access();
  test_bare_commit_and_frames();
  test_store();
  if (g_failures == 0) {
    std::puts("keeper: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
