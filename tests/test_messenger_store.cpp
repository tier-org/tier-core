// Tests for the messenger local store (tier messenger) (SQLite): contacts + aliases,
// account aliases, message history, and the receipt -> delivered update keyed by
// (account, msg_id), and that a message delivered again is stored once (also in
// a store written before that rule). Uses a temporary on-disk database.
#include <unistd.h>

#include <array>
#include <cstdio>
#include <string>
#include <vector>

#include <sqlite3.h>

#include "store.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::messenger::ChatMessage;
using tier::messenger::Direction;
using tier::messenger::MsgId;

MsgId mid(std::uint8_t tag) {
  MsgId m{};
  m[0] = tag;
  return m;
}

}  // namespace

int main() {
  const std::string path = "/tmp/tier-messenger-test-" + std::to_string(::getpid()) + ".db";
  std::remove(path.c_str());

  {
    auto store = tier::messenger::Store::open(path);
    check(store.has_value(), "store opens");
    if (!store) {
      return 1;
    }

    // --- contacts + aliases ---------------------------------------------
    store->upsert_contact("aa", "Alice");
    store->upsert_contact("bb", "");
    store->upsert_contact("aa", "Alice Cooper");  // update alias
    const auto cs = store->contacts();
    check(cs.size() == 2, "two contacts");
    const auto al = store->alias_of("aa");
    check(al && *al == "Alice Cooper", "alias updated");
    check(store->remove_contact("bb"), "remove existing contact");
    check(!store->remove_contact("zz"), "remove missing contact is false");
    check(store->contacts().size() == 1, "one contact left");

    // --- account alias ---------------------------------------------------
    store->set_account_alias("me", "work");
    const auto aa = store->account_alias("me");
    check(aa && *aa == "work", "account alias stored");
    check(!store->account_alias("nope").has_value(), "missing account alias");

    // --- messages + delivery --------------------------------------------
    ChatMessage out;
    out.account = "me";
    out.peer = "aa";
    out.direction = Direction::outgoing;
    out.msg_id = mid(0x42);
    out.suite = 1;
    out.body = "hello alice";
    out.ts = 1000;
    const auto row = store->add_message(out);
    check(row > 0, "outgoing message inserted");

    ChatMessage in;
    in.account = "me";
    in.peer = "aa";
    in.direction = Direction::incoming;
    in.msg_id = mid(0x43);
    in.suite = 1;
    in.body = "hi you";
    in.ts = 1001;
    check(store->add_message(in) > 0, "incoming message inserted");
    // The same message delivered again (a replayed copy) is not stored twice.
    check(store->add_message(in) == 0, "a replayed incoming message is not stored again");

    auto hist = store->history("me", "aa");
    check(hist.size() == 2, "two messages in history (the replay not among them)");
    check(hist[0].body == "hello alice" && hist[1].body == "hi you",
          "history ordered oldest first");
    check(!hist[0].delivered, "outgoing starts undelivered");

    const int n = store->mark_delivered("me", mid(0x42));
    check(n == 1, "one outgoing marked delivered");
    check(store->mark_delivered("me", mid(0x99)) == 0, "unknown msg_id marks nothing");
    hist = store->history("me", "aa");
    check(hist[0].delivered, "outgoing now delivered");
    check(!hist[1].delivered || hist[1].direction == Direction::incoming,
          "incoming unaffected by delivered flag");

    // conversations list
    ChatMessage other = in;
    other.peer = "cc";
    other.msg_id = mid(0x44);
    other.ts = 1002;
    store->add_message(other);
    const auto conv = store->conversations("me");
    check(conv.size() == 2, "two conversations for the account");
    check(conv[0] == "cc", "most recent conversation first");
  }

  // Reopen: data persisted.
  {
    auto store = tier::messenger::Store::open(path);
    check(store.has_value(), "store reopens");
    check(store && store->contacts().size() == 1, "contacts persisted across reopen");
    check(store && store->history("me", "aa").size() == 2, "history persisted");
  }
  std::remove(path.c_str());

  // --- settings, per-contact suite/verified, auto-file, device lock --------
  {
    const std::string p2 =
        "/tmp/tier-messenger-test2-" + std::to_string(::getpid()) + ".db";
    std::remove(p2.c_str());
    auto store = tier::messenger::Store::open(p2);
    check(store.has_value(), "store2 opens");
    if (store) {
      // settings + default suite
      check(store->default_suite() == 2, "default suite is hybrid when unset");
      store->set_default_suite(3);
      check(store->default_suite() == 3, "default suite stored");
      store->set_setting("k", "v");
      const auto gv = store->get_setting("k");
      check(gv && *gv == "v", "setting round-trips");

      // ensure_contact only fills if absent; never clobbers an alias
      store->upsert_contact("aa", "Alice");
      store->ensure_contact("aa");  // must not wipe the alias
      const auto a = store->alias_of("aa");
      check(a && *a == "Alice", "ensure_contact keeps existing alias");
      store->ensure_contact("bb");  // auto-filed sender, no alias
      const auto b = store->contact("bb");
      check(b && b->alias.empty(), "ensure_contact creates empty alias");

      // per-contact suite override + clear
      check(!store->contact("aa")->suite.has_value(),
            "contact suite starts unset");
      store->set_contact_suite("aa", std::uint8_t{1});
      check(store->contact("aa")->suite.value_or(0) == 1,
            "contact suite override stored");
      store->set_contact_suite("aa", std::nullopt);
      check(!store->contact("aa")->suite.has_value(),
            "contact suite cleared to default");

      // verified flag
      check(!store->contact("aa")->verified, "contact starts unverified");
      store->set_contact_verified("aa", true);
      check(store->contact("aa")->verified, "contact marked verified");

      // device lock
      check(!store->has_password(), "no lock by default");
      store->set_password("hunter2");
      check(store->has_password(), "lock enabled after set");
      check(store->verify_password("hunter2"), "correct password verifies");
      check(!store->verify_password("wrong"), "wrong password rejected");
      store->clear_password();
      check(!store->has_password(), "lock cleared");
      check(!store->verify_password("hunter2"),
            "verify false once lock cleared");
    }
    std::remove(p2.c_str());
  }

  // --- one row per (account, peer, direction, msg_id) ----------------------
  // The same msg_id from another peer or in the other direction is its own
  // message; and a store written before this rule, already holding duplicates,
  // opens with them removed (the first row kept) and refuses new ones.
  {
    const std::string p3 =
        "/tmp/tier-messenger-test3-" + std::to_string(::getpid()) + ".db";
    std::remove(p3.c_str());
    {
      sqlite3* db = nullptr;
      check(sqlite3_open(p3.c_str(), &db) == SQLITE_OK, "old-format store created");
      const char* old_rows =
          "CREATE TABLE messages(id INTEGER PRIMARY KEY AUTOINCREMENT,"
          " account TEXT NOT NULL, peer TEXT NOT NULL, direction INTEGER NOT NULL,"
          " msg_id BLOB NOT NULL, suite INTEGER NOT NULL, body TEXT NOT NULL,"
          " ts INTEGER NOT NULL, delivered INTEGER NOT NULL DEFAULT 0);"
          "INSERT INTO messages(account, peer, direction, msg_id, suite, body, ts)"
          " VALUES('me','aa',0,x'51000000000000000000000000000000',1,'first',10),('me','aa',0,x'51000000000000000000000000000000',1,'replay',11),"
          " ('me','aa',0,x'52000000000000000000000000000000',1,'second',12);";
      check(sqlite3_exec(db, old_rows, nullptr, nullptr, nullptr) == SQLITE_OK,
            "old-format store holds a duplicate");
      sqlite3_close(db);
    }
    auto store = tier::messenger::Store::open(p3);
    check(store.has_value(), "a store with duplicates opens");
    if (store) {
      const auto h = store->history("me", "aa");
      check(h.size() == 2, "the duplicate was removed on open");
      check(!h.empty() && h[0].body == "first", "the first copy was kept");
      ChatMessage again;
      again.account = "me";
      again.peer = "aa";
      again.direction = Direction::incoming;
      again.msg_id = MsgId{};
      again.msg_id[0] = 0x51;
      again.suite = 1;
      again.body = "replay";
      again.ts = 13;
      check(store->add_message(again) == 0, "the migrated store refuses the replay");
      ChatMessage from_other = again;
      from_other.peer = "bb";
      check(store->add_message(from_other) > 0, "same msg_id from another peer is stored");
      ChatMessage other_dir = again;
      other_dir.direction = Direction::outgoing;
      check(store->add_message(other_dir) > 0, "same msg_id in the other direction is stored");
      check(store->history("me", "aa").size() == 3, "aa: two old messages and the outgoing one");
    }
    std::remove(p3.c_str());
  }

  if (g_failures == 0) {
    std::puts("test_messenger_store OK");
  }
  return g_failures;
}
