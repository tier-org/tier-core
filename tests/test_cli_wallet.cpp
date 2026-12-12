// Tests for the tierctl wallet store (SQLite): network binding, idempotent coin
// ingest, spendable selection order, mark_spent, u64 amount round-trip, and the
// outgoing parcel queue. Uses a temporary on-disk database.
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <string>

#include "wallet_store.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::cli::OutgoingParcel;
using tier::cli::WalletCoin;
using tier::cli::WalletStore;

WalletCoin genesis_coin(const std::string& id, std::uint64_t amount,
                        std::uint16_t gidx) {
  WalletCoin c;
  c.coin_id = id;
  c.owner_id = "aa";
  c.asset_id = 0;
  c.amount = amount;
  c.source = 0;
  c.genesis_index = gidx;
  c.status = 0;
  return c;
}

}  // namespace

int main() {
  const std::string path =
      "/tmp/tier-wallet-test-" + std::to_string(::getpid()) + ".db";
  std::remove(path.c_str());

  {
    auto store = WalletStore::open(path);
    check(store.has_value(), "wallet opens");
    if (!store) {
      return 1;
    }
    check(store->bind_network("localnet", "abcd"), "binds network first time");
    check(store->bind_network("localnet", "abcd"), "re-binds same network_id");
    check(!store->bind_network("localnet", "ef01"),
          "rejects a different network_id");

    // u64 amount beyond 2^53 round-trips (blob storage, not SQLite INTEGER).
    const std::uint64_t big = 0xFFFFFFFFFFFF0001ULL;
    store->add_coin(genesis_coin("c1", big, 0));
    store->add_coin(genesis_coin("c2", 500, 1));
    store->add_coin(genesis_coin("c3", 100, 2));
    // Idempotent: a second insert of c1 with a different amount is ignored.
    store->add_coin(genesis_coin("c1", 7, 0));

    const auto c1 = store->coin("c1");
    check(c1.has_value() && c1->amount == big, "u64 amount round-trips, ignore dup");

    const auto sp = store->spendable("aa");
    check(sp.size() == 3, "three spendable coins");
    check(sp.size() == 3 && sp[0].coin_id == "c3" && sp[1].coin_id == "c2" &&
              sp[2].coin_id == "c1",
          "spendable sorted smallest amount first");

    store->mark_spent("c2", "deadbeef");
    check(store->spendable("aa").size() == 2, "spent coin leaves spendable set");
    const auto c2 = store->coin("c2");
    check(c2.has_value() && c2->status == 2 && c2->spent_tx == "deadbeef",
          "mark_spent records status and tx");

    // Outgoing queue.
    OutgoingParcel p;
    p.msg_id = "m1";
    p.to_user = "bob";
    p.parcel = {0x01, 0x02, 0x03};
    p.ts = 123;
    store->add_outgoing(p);
    check(store->pending_outgoing().size() == 1, "one pending parcel");
    store->mark_delivered("m1");
    check(store->pending_outgoing().empty(), "delivered parcel drops from pending");
  }

  // Reopen: coins persist and the network binding is still enforced.
  {
    auto store = WalletStore::open(path);
    check(store.has_value(), "wallet reopens");
    if (store) {
      check(store->coins().size() == 3, "coins persisted across reopen");
      check(store->bind_network("localnet", "abcd"),
            "binding persisted across reopen");
      check(!store->bind_network("localnet", "ffff"),
            "still rejects wrong network after reopen");
    }
  }

  std::remove(path.c_str());
  if (g_failures == 0) {
    std::puts("cli_wallet: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
