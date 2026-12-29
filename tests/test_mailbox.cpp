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

namespace {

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
    check(mb->put_record(a, blob({7, 7})), "put record A");
    check(mb->put_record(a, blob({8, 8, 8})), "replace record A");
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
  check(mb->put_record(a, blob({1})) && mb->put_record(b, blob({2})), "two records kept");
  check(!mb->has_record_room(c) && !mb->put_record(c, blob({3})),
        "a third record refused: max_clients");
  check(mb->has_record_room(a) && mb->put_record(a, blob({9})), "a record replace fits");
  check(mb->get_record(a) == blob({9}) && !mb->get_record(c).has_value(),
        "replaced, and the refused one not kept");
  check(mb->put_delegation(a, blob({1})) && mb->put_delegation(b, blob({2})),
        "two delegations kept");
  check(!mb->has_delegation_room(c) && !mb->put_delegation(c, blob({3})),
        "a third delegation refused: max_clients");
  check(mb->put_delegation(b, blob({5})), "a delegation replace fits");
  check(mb->delegations().size() == 2, "still two delegations");

  // Expiry: everything queued now is younger than the ttl, gone past it.
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  check(mb->purge_expired(now) == 0, "nothing expired yet");
  check(mb->count(a) == 2 && mb->count(b) == 1, "all kept before the ttl");
  check(mb->purge_expired(now + 101) == 3, "all three dropped past the ttl");
  check(mb->count(a) == 0 && mb->count(b) == 0, "queues empty after the purge");
  check(mb->get_record(a).has_value() && mb->delegations().size() == 2,
        "the purge leaves records and delegations");
  wipe();
}

}  // namespace

int main() {
  run();
  run_limits();
  if (g_failures == 0) {
    std::puts("mailbox: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
