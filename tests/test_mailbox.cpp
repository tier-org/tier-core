// apps/node mailbox: sealed messages queue per recipient in FIFO order, survive
// a reopen, ack removes exactly one, and recipients are isolated from each other.
#include <array>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <string>
#include <vector>

#include "mailbox.hpp"
#include "sqlite3.h"

namespace {

constexpr std::uint32_t kUid = 1000;  // the local user putting records

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::node::MailboxStore;

std::array<std::uint8_t, 32> pk(std::uint8_t b) {
  std::array<std::uint8_t, 32> a{};
  a.fill(b);
  return a;
}

std::vector<std::uint8_t> blob(std::initializer_list<std::uint8_t> v) {
  return std::vector<std::uint8_t>(v);
}

void run() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_mailbox_test.db").string();
  std::filesystem::remove(path);
  std::filesystem::remove(path + "-wal");
  std::filesystem::remove(path + "-shm");

  const auto a = pk(0xAA);
  const auto b = pk(0xBB);

  {
    auto mb = MailboxStore::open(path);
    check(mb.has_value(), "open mailbox");
    if (!mb) {
      return;
    }
    const auto q1 = mb->enqueue(a, blob({1, 1, 1}));
    const auto q2 = mb->enqueue(a, blob({2, 2}));
    check(q1.has_value() && q2.has_value(), "enqueue within the default limits");
    if (!q1 || !q2) {
      return;
    }
    const auto id1 = *q1;
    const auto id2 = *q2;
    (void)mb->enqueue(b, blob({9}));

    check(mb->count(a) == 2, "two queued for A");
    check(mb->count(b) == 1, "one queued for B");

    const auto pend = mb->pending(a);
    check(pend.size() == 2, "pending A size");
    if (pend.size() == 2) {
      check(pend[0].id == id1 && pend[0].sealed == blob({1, 1, 1}),
            "FIFO order: first enqueued first");
      check(pend[1].id == id2 && pend[1].sealed == blob({2, 2}),
            "FIFO order: second enqueued second");
    }

    // ack removes exactly the one, leaves the other and B untouched.
    check(mb->ack(a, id1), "ack id1");
    check(!mb->ack(a, id1), "second ack of id1 is false");
    check(mb->count(a) == 1, "A has one left");
    check(mb->count(b) == 1, "B untouched");
    const auto pend2 = mb->pending(a);
    check(pend2.size() == 1 && pend2[0].id == id2, "id2 remains");

    // ack with a wrong recipient does not remove B's message via A.
    check(!mb->ack(a, mb->pending(b)[0].id), "cross-recipient ack is false");
    check(mb->count(b) == 1, "B still has its message");

    // Published client records: absent until put, replaced on a second put.
    check(!mb->get_record(a).has_value(), "no record before put");
    check(mb->put_record(a, blob({7, 7}), kUid), "put record A");
    check(mb->put_record(a, blob({8, 8, 8}), kUid), "replace record A");
    const auto rec = mb->get_record(a);
    check(rec.has_value() && *rec == blob({8, 8, 8}), "record A replaced");
    check(!mb->get_record(b).has_value(), "B has no record");
  }

  // Reopen: the remaining messages persisted.
  {
    auto mb = MailboxStore::open(path);
    check(mb.has_value(), "reopen mailbox");
    if (mb) {
      check(mb->count(a) == 1, "A persisted across reopen");
      check(mb->count(b) == 1, "B persisted across reopen");
      const auto rec = mb->get_record(a);
      check(rec.has_value() && *rec == blob({8, 8, 8}),
            "record A persisted across reopen");
      const auto keys = mb->record_pubkeys();
      check(keys.size() == 1 && keys[0] == a, "record_pubkeys lists A only");
    }
  }

  std::filesystem::remove(path);
  std::filesystem::remove(path + "-wal");
  std::filesystem::remove(path + "-shm");
}

// The limits: a full queue refuses the new message and keeps the old ones,
// per recipient; records and delegations stop at max_clients but a replace
// fits; purge_expired drops only what is older than the ttl.
void run_limits() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_mailbox_limits.db").string();
  const auto wipe = [&] {
    std::filesystem::remove(path);
    std::filesystem::remove(path + "-wal");
    std::filesystem::remove(path + "-shm");
  };
  wipe();
  auto mb = MailboxStore::open(path);
  check(mb.has_value(), "open limits mailbox");
  if (!mb) {
    return;
  }
  const auto a = pk(0xA1);
  const auto b = pk(0xB2);
  const auto c = pk(0xC3);
  // Each its own local user here: these checks are about max_clients itself.
  const auto uid_of = [](const auto& key) { return static_cast<std::uint32_t>(key[0]); };

  tier::node::MailboxLimits lim;
  lim.max_messages = 2;
  lim.max_bytes = 10;
  lim.max_clients = 2;
  lim.ttl_seconds = 100;
  mb->set_limits(lim);

  // Messages: the third is refused, the first two stay.
  check(mb->enqueue(a, blob({1})).has_value(), "message 1 of 2 queued");
  check(mb->enqueue(a, blob({2})).has_value(), "message 2 of 2 queued");
  check(!mb->enqueue(a, blob({3})).has_value(), "message 3 refused: max_messages");
  check(mb->count(a) == 2, "the queued two kept");
  const auto first = mb->pending(a);
  check(first.size() == 2 && first[0].sealed == blob({1}), "the oldest is not pushed out");
  // Another recipient has its own quota.
  check(mb->enqueue(b, std::vector<std::uint8_t>(10, 7)).has_value(),
        "B fills max_bytes exactly");
  check(!mb->enqueue(b, blob({1})).has_value(), "one byte more refused: max_bytes");
  check(!mb->enqueue(c, std::vector<std::uint8_t>(11, 7)).has_value(),
        "a message larger than max_bytes refused");
  // An ack makes room again.
  check(mb->ack(a, first[0].id), "ack frees a slot");
  check(mb->enqueue(a, blob({4})).has_value(), "queued again after the ack");

  // Records and delegations: two pubkeys, a replace of one still fits.
  check(mb->put_record(a, blob({1}), uid_of(a)) && mb->put_record(b, blob({2}), uid_of(b)), "two records kept");
  check(!mb->has_record_room(c, uid_of(c)) && !mb->put_record(c, blob({3}), uid_of(c)),
        "a third record refused: max_clients");
  check(mb->has_record_room(a, uid_of(a)) && mb->put_record(a, blob({9}), uid_of(a)), "a record replace fits");
  check(mb->get_record(a) == blob({9}) && !mb->get_record(c).has_value(),
        "replaced, and the refused one not kept");
  check(mb->put_delegation(a, blob({1}), uid_of(a)) && mb->put_delegation(b, blob({2}), uid_of(b)),
        "two delegations kept");
  check(!mb->has_delegation_room(c, uid_of(c)) && !mb->put_delegation(c, blob({3}), uid_of(c)),
        "a third delegation refused: max_clients");
  check(mb->put_delegation(b, blob({5}), uid_of(b)), "a delegation replace fits");
  check(mb->delegations().size() == 2, "still two delegations");

  // Expiry: everything queued now is younger than the ttl, gone past it.
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  check(mb->purge_expired(now) == 0, "nothing expired yet");
  check(mb->count(a) == 2 && mb->count(b) == 1, "all kept before the ttl");
  check(mb->purge_expired(now + 101) == 3, "all three dropped past the ttl");
  check(mb->count(a) == 0 && mb->count(b) == 0, "queues empty after the purge");
  check(mb->get_record(a).has_value() && mb->delegations().size() == 2,
        "the purge leaves records and delegations");

  // Idle clients: past the ttl with nothing put and nothing queued. A message
  // waiting for B keeps B (the message lives its own ttl); once it is gone, B
  // is idle too, and forgetting B frees its slot on the full node.
  check(mb->idle_clients(now).empty(), "no client idle before the ttl");
  check(mb->enqueue(b, blob({1})).has_value(), "a message waits for B");
  const auto later = now + 101;
  const auto idle = mb->idle_clients(later);
  check(idle.size() == 1 && idle[0] == a, "only A idle: a message still waits for B");
  check(mb->count(b) == 1, "the message for B is kept");
  check(mb->purge_expired(later) == 1 && mb->idle_clients(later).size() == 2,
        "B idle once its message expired");
  mb->forget_client(b);
  check(!mb->get_record(b).has_value() && mb->delegations().size() == 1,
        "a forgotten client's record and delegation are gone");
  check(mb->has_record_room(c, uid_of(c)) && mb->put_record(c, blob({3}), uid_of(c)) &&
            mb->has_delegation_room(c, uid_of(c)) && mb->put_delegation(c, blob({3}), uid_of(c)),
        "its slot takes a new client");
  check(mb->get_record(a).has_value(), "the other client is kept");

  // Per local user: a tenth of max_clients (here 20 -> 2). A third pubkey of
  // the same uid is refused while the node has room; another uid still fits,
  // and a replace by the user that put it always does.
  lim.max_clients = 20;
  mb->set_limits(lim);
  const auto d = pk(0xD4);
  const auto e = pk(0xE5);
  check(mb->put_record(d, blob({1}), 7) && mb->put_record(e, blob({1}), 7),
        "user 7 keeps two records");
  check(!mb->has_record_room(pk(0xF6), 7) && !mb->put_record(pk(0xF6), blob({1}), 7),
        "a third record of user 7 refused: max_clients_per_user");
  check(mb->put_record(pk(0xF6), blob({1}), 8), "another user's record fits");
  check(mb->put_record(d, blob({2}), 7), "a replace by the same user fits");
  check(!mb->put_record(pk(0xF6), blob({3}), 7),
        "user 7 cannot take over another user's record past its share");
  wipe();
}

// A mailbox written before records kept their uid opens: the column is added,
// the old record stays and counts for no user, and new ones go in.
void run_old_schema() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_mailbox_old.db").string();
  const auto wipe = [&] {
    std::filesystem::remove(path);
    std::filesystem::remove(path + "-wal");
    std::filesystem::remove(path + "-shm");
  };
  wipe();
  sqlite3* db = nullptr;
  check(sqlite3_open(path.c_str(), &db) == SQLITE_OK &&
            sqlite3_exec(db,
                         "CREATE TABLE client_records(pubkey BLOB PRIMARY KEY, "
                         "record BLOB NOT NULL, ts INTEGER NOT NULL);"
                         "CREATE TABLE client_delegations(pubkey BLOB PRIMARY KEY, "
                         "credential BLOB NOT NULL, ts INTEGER NOT NULL);"
                         "INSERT INTO client_records VALUES(zeroblob(32), x'01', 1);",
                         nullptr, nullptr, nullptr) == SQLITE_OK,
        "old schema: written");
  sqlite3_close(db);
  auto mb = MailboxStore::open(path);
  check(mb.has_value(), "old schema: opens");
  if (mb) {
    check(mb->get_record(pk(0x00)) == blob({1}), "old schema: the old record kept");
    check(mb->put_record(pk(0x01), blob({2}), kUid) &&
              mb->put_delegation(pk(0x01), blob({3}), kUid),
          "old schema: new records and delegations go in");
  }
  wipe();
}

// The node's mailbox as a whole is bounded too: past max_total_bytes a
// message to any recipient is refused, and an ack makes room.
void run_total_limit() {
  const std::string path =
      (std::filesystem::temp_directory_path() / "tier_mailbox_total.db").string();
  for (const char* suffix : {"", "-wal", "-shm"}) {
    std::filesystem::remove(path + suffix);
  }
  auto mb = tier::node::MailboxStore::open(path);
  check(mb.has_value(), "open total-limit mailbox");
  if (!mb) {
    return;
  }
  tier::node::MailboxLimits lim;
  lim.max_bytes = 100;
  lim.max_total_bytes = 200;  // 100 open to anyone, 100 reserved
  mb->set_limits(lim);
  check(lim.guaranteed_bytes(4) == 25 && lim.guaranteed_bytes(0) == 100,
        "total: the reserved half split over the registered recipients");
  const auto a = pk(0xA1);
  const auto b = pk(0xB2);
  const auto c = pk(0xC3);
  const auto d = pk(0xD4);
  const auto e = pk(0xE5);
  // Two registered recipients: a 50-byte share each of the reserve.
  check(mb->put_record(c, blob({1}), 1) && mb->put_record(d, blob({2}), 2),
        "total: two recipients registered");
  // Two mailboxes filled on purpose take the open half.
  check(mb->enqueue(a, std::vector<std::uint8_t>(60, 1)).has_value() &&
            mb->enqueue(b, std::vector<std::uint8_t>(40, 2)).has_value(),
        "total: two recipients fill the open half");
  check(!mb->enqueue(a, std::vector<std::uint8_t>(1, 1)).has_value(),
        "total: past the open half an unregistered mailbox takes no more");
  // A registered recipient still gets mail, up to its share.
  check(mb->enqueue(c, std::vector<std::uint8_t>(30, 3)).has_value() &&
            mb->enqueue(c, std::vector<std::uint8_t>(20, 3)).has_value(),
        "total: a registered recipient still gets its share");
  check(!mb->enqueue(c, std::vector<std::uint8_t>(1, 3)).has_value(),
        "total: and no more than its share");
  check(!mb->enqueue(e, std::vector<std::uint8_t>(1, 5)).has_value(),
        "total: an unregistered one has no share");
  // Never past the whole bound: d's share is 50, but only 50 bytes are left.
  check(mb->enqueue(d, std::vector<std::uint8_t>(50, 4)).has_value() &&
            mb->put_record(e, blob({3}), 3),
        "total: the reserve taken; a third recipient registers");
  check(!mb->enqueue(e, std::vector<std::uint8_t>(1, 5)).has_value(),
        "total: the whole bound holds whatever the shares");
  // Once the open half has room again, anyone's mail goes there.
  check(mb->ack(a, mb->pending(a).front().id) && mb->ack(d, mb->pending(d).front().id),
        "total: two messages taken");
  check(mb->enqueue(b, std::vector<std::uint8_t>(10, 2)).has_value(),
        "total: with room in the open half, anyone's mail again");
}

}  // namespace

int main() {
  run();
  run_limits();
  run_total_limit();
  run_old_schema();
  if (g_failures == 0) {
    std::puts("mailbox: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
