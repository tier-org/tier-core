// Keepers (libs/keeper): record ids and codecs, rendezvous placement, signed
// access, the bare commit, peer frames, and the SQLite store (put / get pages /
// ack / spent / expire / tombstones / keeper-to-keeper changes with deletion
// proofs / cursors).
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <set>
#include <string>
#include <vector>

#include <sqlite3.h>
#include <unistd.h>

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

  // What expiry a client may ask for.
  const std::uint64_t now = 1000000;
  const auto ok = [&](kp::RecordType t, std::uint64_t expires) {
    auto x = r;
    x.type = t;
    x.expires = expires;
    return *kp::expiry_error(x, now) == '\0';
  };
  check(ok(kp::RecordType::utxo, 0), "a utxo record kept until spent is taken");
  check(!ok(kp::RecordType::utxo, now + 60), "a utxo record with an expiry is refused");
  check(!ok(kp::RecordType::utxo, now + kp::kMaxTtl), "even a long one");
  check(ok(kp::RecordType::message, now + kp::kMaxTtl) && ok(kp::RecordType::proposal, now + 1),
        "a message / proposal expiring within 30 days is taken");
  check(!ok(kp::RecordType::message, 0) && !ok(kp::RecordType::proposal, now) &&
            !ok(kp::RecordType::message, now + kp::kMaxTtl + 1),
        "a message / proposal without an expiry, expired, or past 30 days is refused");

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

  // An ack as a deletion proof: it names the record under its recipient.
  const ByteSpan p(enc.data(), enc.size());
  check(kp::ack_proof("mainnet", p, filled(5), filled(3)).has_value(),
        "an ack proves the deletion of a record it names");
  check(!kp::ack_proof("mainnet", p, filled(6), filled(3)),
        "an ack does not prove a record it does not name");
  check(!kp::ack_proof("mainnet", p, filled(5), filled(7)),
        "an ack does not prove a record under another recipient");
  check(!kp::ack_proof("testnet", p, filled(5), filled(3)),
        "an ack for another network proves nothing");
  check(!kp::ack_proof("mainnet", ByteSpan(bad.data(), bad.size()), filled(5), filled(3)),
        "a badly signed ack proves nothing");
  kp::Access get = a;
  get.op = kp::kAccessGet;
  const auto get_enc = kp::encode_access(kp::sign_access("mainnet", get, id));
  check(!kp::ack_proof("mainnet", ByteSpan(get_enc.data(), get_enc.size()), filled(5), filled(3)),
        "a read access proves no deletion");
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
  ch.changes.push_back(kp::Change{4, true, {}, filled(7), filled(2), 0});
  ch.proofs.push_back({9, 9, 9});
  const auto ce = kp::encode_changes(ch);
  const auto cd = kp::decode_changes(ByteSpan(ce.data(), ce.size()));
  check(cd && cd->next == 4 && cd->changes.size() == 2 && !cd->changes[0].deleted &&
            cd->changes[1].deleted && cd->changes[1].id == filled(7) &&
            cd->changes[1].proof == 0 && cd->proofs.size() == 1 && cd->proofs[0] == ch.proofs[0],
        "changes round-trip with their proofs");
  ch.changes[1].proof = 1;
  const auto bad_index = kp::encode_changes(ch);
  check(!kp::decode_changes(ByteSpan(bad_index.data(), bad_index.size())),
        "a deletion pointing past the proofs refused");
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
  // Whoever put a record first does not choose how long it is kept: a later
  // put of the same record with a longer expiry extends it, a shorter one
  // does not cut it.
  {
    auto q = kp::Store::open("");
    if (q) {
      const auto early = rec(kp::RecordType::message, 6, 6, 1001);
      const auto late = rec(kp::RecordType::message, 6, 6, 3000);
      check(kp::record_id(early) == kp::record_id(late), "the expiry is not in the id");
      check(q->put(early, {}, now) == PR::stored, "a short-lived copy stored first");
      check(q->put(late, {}, now) == PR::duplicate, "the sender's put is a duplicate");
      check(q->put(early, {}, now) == PR::duplicate, "a shorter put again");
      q->expire(2000);
      check(q->has(kp::record_id(late)), "the longer expiry holds");
      q->expire(3000);
      check(!q->has(kp::record_id(late)), "and it still expires");
    }
  }
  check(s.put(m2, {}, now) == PR::stored, "second message stored");
  check(s.put(u1, {filled(0xA1), filled(0xA2)}, now) == PR::stored, "utxo stored");
  check(s.put(other, {}, now) == PR::stored, "another recipient stored");
  check(s.put(rec(kp::RecordType::message, 1, 5, 900), {}, now) == PR::deleted,
        "an already expired record refused");
  check(s.size() == 4 && s.has(kp::record_id(u1)), "four records");
  check(s.usage(filled(1), kp::RecordType::message) == 6, "usage counts the messages");
  check(s.usage(filled(1), kp::RecordType::utxo) == 0, "utxo records are not charged");
  // Proposals have a quota of their own; an uncharged one (a payout marker)
  // is not counted.
  {
    auto q = kp::Store::open("");
    if (q) {
      const auto pm = rec(kp::RecordType::message, 5, 5, 2000);
      const auto p1 = rec(kp::RecordType::proposal, 5, 6, 2000);
      auto p2 = rec(kp::RecordType::proposal, 5, 7, 2000);
      p2.data.push_back(7);
      check(q->put(pm, {}, now) == PR::stored && q->put(p1, {}, now) == PR::stored &&
                q->put(p2, {}, now, false) == PR::stored,
            "a message and proposals stored, one uncharged");
      check(q->usage(filled(5), kp::RecordType::proposal) == 3,
            "proposals counted apart, the uncharged one not at all");
      check(q->usage(filled(5), kp::RecordType::message) == 3,
            "messages counted apart from proposals");
    }
  }
  {
    // A multisig's proposals charged per member: one member filling its share
    // leaves the others' untouched.
    auto q = kp::Store::open("");
    if (q) {
      const Digest256 mda = filled(6);
      const auto key_a = filled(0xAA);
      const auto key_b = filled(0xBB);
      const ByteSpan a(key_a.data(), key_a.size());
      const ByteSpan b(key_b.data(), key_b.size());
      std::uint32_t n = 0;
      const auto big = [&]() {
        kp::Record r;
        r.type = kp::RecordType::proposal;
        r.recipient = mda;
        r.expires = 2000;
        r.data.assign(kp::kMaxRecordData, 0);
        for (int i = 0; i < 4; ++i) {
          r.data[static_cast<std::size_t>(i)] = static_cast<Byte>((n >> (8 * i)) & 0xFF);
        }
        ++n;
        return r;
      };
      const std::uint64_t fits = kp::Store::kMaxSignerBytes / kp::kMaxRecordData;
      bool stored_all = true;
      for (std::uint64_t i = 0; i < fits; ++i) {
        stored_all = stored_all && q->put(big(), {}, now, true, a) == PR::stored;
      }
      check(stored_all, "a member's records up to its share stored");
      check(q->put(big(), {}, now, true, a) == PR::full, "past its share: full");
      check(q->put(big(), {}, now, true, b) == PR::stored, "another member is unaffected");
      check(q->put(big(), {}, now) == PR::stored, "the multisig's own pool is unaffected");
      check(q->usage(mda, kp::RecordType::proposal, a) == fits * kp::kMaxRecordData &&
                q->usage(mda, kp::RecordType::proposal, b) == kp::kMaxRecordData,
            "usage per member");
    }
  }

  auto page = s.get(filled(1), 0, now);
  check(page.records.size() == 3 && !page.more, "the recipient's records");
  const auto after = s.get(filled(1), page.next, now);
  check(after.records.empty(), "nothing after the last");

  // Coins: a record goes when all its coins are spent.
  const std::vector<Byte> spend_proof{0xB1, 1, 2};
  const ByteSpan sp(spend_proof.data(), spend_proof.size());
  s.spent({filled(0xA1)}, now, sp);
  check(s.has(kp::record_id(u1)), "one coin left: kept");
  s.spent({filled(0xA2)}, now, sp);
  check(!s.has(kp::record_id(u1)), "all coins spent: gone");
  check(s.put(u1, {filled(0xA1)}, now) == PR::deleted, "a deleted record does not come back");

  // Ack by the recipient only.
  const std::vector<Byte> ack_proof{2, 7, 7};
  const ByteSpan ap(ack_proof.data(), ack_proof.size());
  check(s.ack(filled(2), {kp::record_id(m1)}, now, ap) == 0,
        "ack under another recipient ignored");
  check(s.ack(filled(1), {kp::record_id(m1)}, now, ap) == 1, "ack deletes");
  check(s.put(m1, {}, now) == PR::deleted, "an acked record does not come back");

  // Expiry.
  s.expire(1600);
  check(!s.has(kp::record_id(m2)) && s.has(kp::record_id(other)), "expired records go");
  check(s.put(rec(kp::RecordType::message, 1, 2, 3000), {}, 1600) == PR::deleted,
        "an expired record leaves a tombstone (it does not come back)");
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
  // Each deletion carries its proof; an expiry (m2) has none and is not synced.
  bool proofs_ok = true;
  bool saw_expired = false;
  for (const auto& c : all.changes) {
    if (!c.deleted) {
      continue;
    }
    saw_expired = saw_expired || c.id == kp::record_id(m2);
    const auto want = c.id == kp::record_id(m1) ? ack_proof : spend_proof;
    proofs_ok = proofs_ok && c.proof < all.proofs.size() && all.proofs[c.proof] == want;
  }
  check(proofs_ok, "a synced deletion carries its proof");
  bool saw_partial = false;
  for (const auto& c : all.changes) {
    saw_partial = saw_partial || (c.deleted && c.id == filled(0xA1) && c.recipient == filled(1));
  }
  check(saw_partial, "a spend that leaves the record is synced under the coin id");
  check(!saw_expired, "an expiry is not synced");
  check(all.proofs.size() == 2, "each proof travels once");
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
    fresh->apply_delete(kp::record_id(other), other.recipient, now, ap);
    check(!fresh->has(kp::record_id(other)) && fresh->put(other, {}, now) == PR::deleted,
          "a synced deletion leaves a tombstone");
    const auto passed = fresh->changes_after(0, now, [](const Digest256&) { return true; });
    check(passed.changes.size() == 1 && passed.changes[0].deleted &&
              passed.proofs.size() == 1 && passed.proofs[0] == ack_proof,
          "a synced deletion passes on with its proof");
    // A deletion proved for one recipient does not touch another's record:
    // a keeper may sync an ack it signed itself for a recipient of its own,
    // naming the id of someone else's record.
    const auto victim = rec(kp::RecordType::message, 7, 9, 2000);
    const auto vid = kp::record_id(victim);
    check(fresh->put(victim, {}, now) == PR::stored, "a victim's record stored");
    fresh->apply_delete(vid, filled(8), now, ap);
    check(fresh->has(vid), "a deletion under another recipient leaves the record");
    const auto victim2 = rec(kp::RecordType::message, 7, 10, 2000);
    const auto vid2 = kp::record_id(victim2);
    fresh->apply_delete(vid2, filled(8), now, ap);
    check(fresh->put(victim2, {}, now) == PR::stored,
          "a tombstone under another recipient does not bar the record");
    fresh->apply_delete(vid2, victim2.recipient, now, ap);
    check(!fresh->has(vid2), "a deletion under the record's own recipient removes it");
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

// A store made before tombstones kept proofs opens, keeps its old tombstone
// (not synced: it has no proof) and takes new ones with proofs.
// K1: recipient ids cost nothing, so the store as a whole bounds charged
// bytes: past it a charged put to a fresh recipient is full, uncharged ones
// (utxo) still go in, and room comes back once records go.
void test_store_global_cap() {
  auto opened = kp::Store::open("");
  check(opened.has_value(), "cap: in-memory store opens");
  if (!opened) {
    return;
  }
  kp::Store& s = *opened;
  using PR = kp::Store::PutResult;
  const std::uint64_t now = 1000;
  const std::size_t one = rec(kp::RecordType::message, 1, 1, 2000).data.size();
  s.set_max_charged_bytes(3 * one);
  for (Byte who = 1; who <= 3; ++who) {
    check(s.put(rec(kp::RecordType::message, who, who, 2000), {}, now) == PR::stored,
          "cap: a message to each of three recipients");
  }
  check(s.put(rec(kp::RecordType::message, 9, 9, 2000), {}, now) == PR::full,
        "cap: a fourth recipient's message is refused: the store is full");
  check(s.put(rec(kp::RecordType::utxo, 9, 10), {filled(0xB1)}, now) == PR::stored,
        "cap: an uncharged record still goes in");
  s.expire(2000);
  check(s.put(rec(kp::RecordType::message, 9, 9, 5000), {}, now + 2000) == PR::stored,
        "cap: room comes back once records go");

  // One recipient filling the store on purpose does not shut it for the rest:
  // a recipient under its equal share pushes out the largest holder's oldest
  // messages. Full-size records: only recipients holding a full record's
  // worth count toward the share.
  const auto big = [](kp::RecordType t, Byte who, Byte tag) {
    auto r = rec(t, who, tag, 2000);
    r.data.assign(kp::kMaxRecordData, tag);
    return r;
  };
  const std::uint64_t full = kp::kMaxRecordData;
  {
    auto fresh = kp::Store::open("");
    check(fresh.has_value(), "cap: a second store opens");
    if (!fresh) {
      return;
    }
    kp::Store& f = *fresh;
    f.set_max_charged_bytes(3 * full);
    for (Byte tag = 1; tag <= 3; ++tag) {
      check(f.put(big(kp::RecordType::message, 1, tag), {}, now) == PR::stored,
            "cap: one recipient fills the store");
    }
    check(f.put(big(kp::RecordType::message, 5, 50), {}, now) == PR::stored,
          "cap: another recipient's message still goes in");
    check(!f.has(kp::record_id(big(kp::RecordType::message, 1, 1))) &&
              f.has(kp::record_id(big(kp::RecordType::message, 1, 3))),
          "cap: the largest holder's oldest message made the room");
    check(f.put(big(kp::RecordType::message, 1, 4), {}, now) == PR::full,
          "cap: the large holder, past its share, gets no more");
    check(f.put(big(kp::RecordType::message, 5, 51), {}, now) == PR::full,
          "cap: nor does the other past its own share");
  }
  {
    // Many recipients holding a few bytes each do not shrink the share: the
    // large holder still gives room to one under it.
    auto st = kp::Store::open("");
    check(st.has_value(), "cap: a third store opens");
    if (!st) {
      return;
    }
    kp::Store& f = *st;
    const std::size_t tiny = rec(kp::RecordType::message, 1, 1, 2000).data.size();
    f.set_max_charged_bytes(3 * full + 50 * tiny);
    for (Byte tag = 1; tag <= 3; ++tag) {
      (void)f.put(big(kp::RecordType::message, 1, tag), {}, now);
    }
    for (Byte who = 100; who < 150; ++who) {
      check(f.put(rec(kp::RecordType::message, who, 1, 2000), {}, now) == PR::stored,
            "cap: a tiny record under a fresh id");
    }
    check(f.put(big(kp::RecordType::message, 5, 50), {}, now) == PR::stored,
          "cap: fresh ids with a few bytes each do not shut the store");
  }
  {
    // A multisig's proposals (signed by its members) are never pushed out.
    auto st = kp::Store::open("");
    check(st.has_value(), "cap: a fourth store opens");
    if (!st) {
      return;
    }
    kp::Store& f = *st;
    f.set_max_charged_bytes(3 * full);
    const std::vector<Byte> member(32, 7);
    for (Byte tag = 1; tag <= 3; ++tag) {
      check(f.put(big(kp::RecordType::proposal, 1, tag), {}, now, true,
                  ByteSpan(member.data(), member.size())) == PR::stored,
            "cap: proposals fill the store");
    }
    check(f.put(big(kp::RecordType::message, 5, 50), {}, now) == PR::full &&
              f.has(kp::record_id(big(kp::RecordType::proposal, 1, 1))),
          "cap: a message does not push out a proposal");
  }
}

void test_store_upgrade() {
  const std::string path = "/tmp/tier-keeper-upgrade-" + std::to_string(getpid()) + ".db";
  (void)std::remove(path.c_str());
  sqlite3* db = nullptr;
  check(sqlite3_open(path.c_str(), &db) == SQLITE_OK, "old store created");
  const int rc = sqlite3_exec(
      db,
      "CREATE TABLE meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);"
      "INSERT INTO meta(k, v) VALUES('seq', 1);"
      "CREATE TABLE tombs(id BLOB PRIMARY KEY, seq INTEGER NOT NULL UNIQUE,"
      "  recipient BLOB NOT NULL, until INTEGER NOT NULL);"
      "INSERT INTO tombs VALUES(zeroblob(32), 1, zeroblob(32), 999999);"
      "CREATE TABLE records(id BLOB PRIMARY KEY, seq INTEGER NOT NULL UNIQUE,"
      "  type INTEGER NOT NULL, recipient BLOB NOT NULL, expires INTEGER NOT NULL,"
      "  payer BLOB NOT NULL, data BLOB NOT NULL);"
      "INSERT INTO records VALUES(x'01', 0, 3, zeroblob(32), 5000, zeroblob(32), x'0102');",
      nullptr, nullptr, nullptr);
  check(rc == SQLITE_OK, "old tombs table filled");
  sqlite3_close(db);
  {
    auto s = kp::Store::open(path);
    check(s.has_value(), "an old store opens");
    if (s) {
      check(s->usage(filled(0), kp::RecordType::proposal) == 2,
            "an old record stays charged");
      const auto m = rec(kp::RecordType::message, 1, 1, 2000);
      // The old record is counted toward the store-wide bound from the start.
      s->set_max_charged_bytes(m.data.size() + 1);
      check(s->put(m, {}, 1000) == kp::Store::PutResult::full,
            "an old store's charged bytes are counted when it opens");
      s->set_max_charged_bytes(kp::Store::kMaxChargedBytes);
      check(s->put(m, {}, 1000) == kp::Store::PutResult::stored, "old store takes a record");
      const std::vector<Byte> proof{2, 1};
      check(s->ack(filled(1), {kp::record_id(m)}, 1000, ByteSpan(proof.data(), proof.size())) == 1,
            "old store acks");
      const auto ch = s->changes_after(0, 1000, [](const Digest256&) { return true; });
      check(ch.changes.size() == 1 && ch.changes[0].id == kp::record_id(m) &&
                ch.proofs.size() == 1 && ch.proofs[0] == proof,
            "old store syncs the new deletion with its proof, not the old one");
    }
  }
  {
    auto again = kp::Store::open(path);
    check(again.has_value(), "an upgraded store opens again");
    if (again) {
      // The acked record went from the tally too: exactly the old 2 bytes.
      const auto m2 = rec(kp::RecordType::message, 1, 2, 2000);
      again->set_max_charged_bytes(m2.data.size() + 1);
      check(again->put(m2, {}, 1000) == kp::Store::PutResult::full,
            "tally: the old record still counts after a reopen");
      again->set_max_charged_bytes(m2.data.size() + 2);
      check(again->put(m2, {}, 1000) == kp::Store::PutResult::stored,
            "tally: a deleted record no longer counts");
    }
  }
  (void)std::remove(path.c_str());
  (void)std::remove((path + "-wal").c_str());
  (void)std::remove((path + "-shm").c_str());
}

}  // namespace

// Synced records refused as full are asked for again later, a bounded number
// of times, and no more once taken.
void test_sync_retries() {
  kp::SyncRetries r;
  Ed25519PublicKey a{};
  Ed25519PublicKey b{};
  b[0] = 1;
  const std::uint64_t t = 1000;
  check(!r.due(a, t).has_value(), "retries: none at first");
  r.refused(a, 7, t);
  r.refused(a, 9, t);
  check(r.pending(a, 7) && !r.pending(b, 7) && !r.due(a, t).has_value(),
        "retries: refused ones wait, per peer");
  check(r.due(a, t + kp::SyncRetries::kDelay) == std::optional<std::uint64_t>(6),
        "retries: due after the delay, asked from just before the first");
  r.done(a, 7);
  check(!r.pending(a, 7) &&
            r.due(a, t + kp::SyncRetries::kDelay) == std::optional<std::uint64_t>(8),
        "retries: a taken one is not asked for again");
  // Refused again each time it is due: later each time, then dropped.
  std::uint64_t now = t;
  unsigned tries = 1;
  while (r.pending(a, 9) && tries < 100) {
    now += kp::SyncRetries::kDelay * tries;
    check(r.due(a, now).has_value(), "retries: due again");
    r.refused(a, 9, now);
    ++tries;
  }
  check(!r.pending(a, 9) && tries == kp::SyncRetries::kMaxTries + 1,
        "retries: given up after kMaxTries refusals");
  // A reply to a retry that does not bring a waiting record (gone at the peer)
  // settles it; one it brought, or beyond what it covered, still waits.
  r.refused(a, 20, t);
  r.refused(a, 21, t);
  r.refused(a, 40, t);
  r.settle(a, 19, 30, {21});
  check(!r.pending(a, 20) && r.pending(a, 21) && r.pending(a, 40),
        "retries: one missing from a reply covering it is dropped");
  r.settle(a, 19, std::numeric_limits<std::uint64_t>::max(), {});
  check(!r.pending(a, 21) && !r.pending(a, 40) && !r.due(a, t + 100000).has_value(),
        "retries: the peer's last page covers everything after it");
  for (std::uint64_t seq = 1; seq <= kp::SyncRetries::kMaxPerPeer + 10; ++seq) {
    r.refused(b, seq, t);
  }
  check(r.pending(b, kp::SyncRetries::kMaxPerPeer) &&
            !r.pending(b, kp::SyncRetries::kMaxPerPeer + 1),
        "retries: at most kMaxPerPeer per peer");
}

int main() {
  test_records();
  test_sync_retries();
  test_responsible();
  test_access();
  test_bare_commit_and_frames();
  test_store();
  test_store_global_cap();
  test_store_upgrade();
  if (g_failures == 0) {
    std::puts("keeper: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
