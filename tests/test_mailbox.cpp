// apps/node mailbox: sealed messages queue per recipient in FIFO order, survive
// a reopen, ack removes exactly one, and recipients are isolated from each other.
#include <array>
#include <cstdint>
#include <cstdio>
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
    const auto id1 = mb->enqueue(a, blob({1, 1, 1}));
    const auto id2 = mb->enqueue(a, blob({2, 2}));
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

}  // namespace

int main() {
  run();
  if (g_failures == 0) {
    std::puts("mailbox: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
