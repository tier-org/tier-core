// Tests for the tierctl wallet store (SQLite): network binding, idempotent coin
// ingest, spendable selection order, mark_spent, u64 amount round-trip, and the
// outgoing parcel queue. Uses a temporary on-disk database.
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <string>

#include "tier/codec/certificate.hpp"
#include "tier/codec/coin.hpp"
#include "tier/ledger/payment_client.hpp"
#include "tier/ledger/payment_wire.hpp"
#include "tier/ledger/spend.hpp"
#include "wallet_pay.hpp"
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
using tier::cli::WalletIdentity;
using tier::cli::WalletMultisig;
using tier::cli::WalletStore;

WalletCoin genesis_coin(const std::string& id, std::uint64_t amount,
                        std::uint16_t gidx) {
  WalletCoin c;
  c.coin_id = id;
  c.owner_id = "aa";
  c.asset_id[31] = 1;  // TIER
  c.amount = amount;
  c.source = 0;
  c.genesis_index = gidx;
  c.status = 0;
  return c;
}

std::string hex32(const tier::crypto::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  for (const auto b : d) {
    out.push_back(kHex[(b >> 4) & 0xF]);
    out.push_back(kHex[b & 0xF]);
  }
  return out;
}

// A spend of genesis coin `coin_id` (owned by `owner`): `pay` to another owner,
// `change` back to `owner`. Unsigned: the wallet's protocol does not verify.
tier::ledger::Transfer spend_of(const tier::crypto::Digest256& coin_id,
                                const tier::crypto::Digest256& owner, std::uint64_t pay,
                                std::uint64_t change) {
  tier::ledger::Transfer t;
  tier::codec::InputRef in;
  in.coin_id = coin_id;
  in.source = tier::codec::InputSource::genesis;
  t.body.inputs.push_back(in);
  tier::codec::AssetId tier_asset{};
  tier_asset[31] = 1;
  tier::crypto::Digest256 other{};
  other[0] = 0x77;
  t.body.outputs.push_back(tier::codec::Output{tier::codec::Owner{1, other}, tier_asset, pay});
  t.body.outputs.push_back(tier::codec::Output{tier::codec::Owner{1, owner}, tier_asset, change});
  t.witnesses.assign(1, tier::ledger::Signature{});
  return t;
}

// tierctl wallet pay's unconfirmed-spend protocol: a spend is kept, its coin
// reserved, before it is sent; another spend of that coin is refused; the
// commit records the change and drops the pending entry.
void test_pay_protocol(const std::string& path) {
  std::remove(path.c_str());
  auto store = WalletStore::open(path);
  check(store.has_value(), "pay: wallet opens");
  if (!store) {
    return;
  }
  tier::crypto::Digest256 owner{};
  owner[0] = 0x11;
  tier::crypto::Digest256 coin_id{};
  coin_id[0] = 0x22;
  WalletCoin c = genesis_coin(hex32(coin_id), 150, 0);
  c.owner_id = hex32(owner);
  store->add_coin(c);
  tier::crypto::Digest256 coin2{};
  coin2[0] = 0x33;
  WalletCoin c2 = genesis_coin(hex32(coin2), 500, 1);
  c2.owner_id = hex32(owner);
  store->add_coin(c2);

  const auto first = spend_of(coin_id, owner, 100, 50);
  check(tier::cli::reserve_own_spend(*store, owner, first, {std::string(64, 'b')}),
        "pay: the spend is kept before it is sent");
  const auto pending = store->pending_spends(hex32(owner));
  check(pending.size() == 1 && pending[0].recipients.size() == 1,
        "pay: one unconfirmed spend, with its recipient");
  const auto again = pending.empty() ? std::nullopt : tier::cli::pending_transfer(pending[0]);
  check(again && tier::ledger::transfer_hash(*again) == tier::ledger::transfer_hash(first),
        "pay: the kept spend decodes to the same transfer");
  const auto free_coins = store->spendable(hex32(owner));
  check(free_coins.size() == 1 && free_coins[0].coin_id == hex32(coin2),
        "pay: its coin is reserved (not spendable)");
  // A retry with another amount is another spend of the same coin: refused.
  const auto other = spend_of(coin_id, owner, 90, 60);
  check(!tier::cli::reserve_own_spend(*store, owner, other, {}),
        "pay: a different spend of a reserved coin is refused");
  check(tier::cli::reserve_own_spend(*store, owner, first, {std::string(64, 'b')}),
        "pay: the same spend again is fine");

  tier::codec::Certificate cert;
  cert.tx_hash = tier::ledger::transfer_hash(first);
  const auto parcel = tier::cli::record_own_commit(*store, owner, first, cert);
  check(!parcel.empty(), "pay: the commit parcel is returned");
  check(store->pending_spends(hex32(owner)).empty(), "pay: committed, the spend is no longer kept");
  const auto spent = store->coin(hex32(coin_id));
  check(spent && spent->status == 2, "pay: the coin is spent");
  const auto owned = tier::ledger::scan_owned_outputs(first.body, owner);
  const auto change =
      owned.size() == 1 ? store->coin(hex32(owned[0].coin_id)) : std::nullopt;
  check(change && change->status == 0 && change->amount == 50 && change->proof == parcel,
        "pay: the change is spendable, the commit its proof");
  // Taken in twice (a resend after a crash past the quorum): nothing doubles.
  (void)tier::cli::record_own_commit(*store, owner, first, cert);
  check(store->spendable(hex32(owner)).size() == 2, "pay: a second record changes nothing");

  // wallet abandon: only a pending spend of this owner, in either case; its
  // coin is spendable again, and another spend of it can then be kept.
  const auto stuck = spend_of(coin2, owner, 400, 100);
  check(tier::cli::reserve_own_spend(*store, owner, stuck, {}), "abandon: a spend is kept");
  const std::string stuck_hex = hex32(tier::ledger::transfer_hash(stuck));
  tier::crypto::Digest256 stranger{};
  stranger[0] = 0x99;
  check(!tier::cli::abandon_own_spend(*store, stranger, stuck_hex),
        "abandon: another key cannot abandon it");
  check(store->pending_spends(hex32(owner)).size() == 1, "abandon: it is still kept");
  check(!tier::cli::abandon_own_spend(*store, owner, std::string(64, 'e')),
        "abandon: an unknown spend is reported");
  std::string upper = stuck_hex;
  for (char& ch : upper) {
    if (ch >= 'a' && ch <= 'f') {
      ch = static_cast<char>(ch - 'a' + 'A');
    }
  }
  check(tier::cli::abandon_own_spend(*store, owner, upper),
        "abandon: the owner abandons it (hash in upper case)");
  check(store->pending_spends(hex32(owner)).empty(), "abandon: it is no longer kept");
  const auto kept = store->abandoned_spend(stuck_hex);
  check(kept && kept->transfer == tier::ledger::encode_transfer_submit(stuck),
        "abandon: the signed spend stays in the wallet");
  const auto freed = store->coin(hex32(coin2));
  check(freed && freed->status == 0, "abandon: its coin is spendable again");
  const auto replacement = spend_of(coin2, owner, 300, 200);
  check(tier::cli::reserve_own_spend(*store, owner, replacement, {}),
        "abandon: a new spend of the freed coin is kept");
  check(!tier::cli::abandon_own_spend(*store, owner, stuck_hex),
        "abandon: abandoning twice reports nothing");
  std::remove(path.c_str());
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
    check(c1.has_value() && c1->asset_id == genesis_coin("x", 1, 0).asset_id,
          "32-byte asset id round-trips");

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

    // Identity keyring: add, dup-reject, list, active selection, remove.
    WalletIdentity a;
    a.label = "alice";
    a.pubkey = std::string(64, 'a');
    a.seed_path = "alice.key";
    a.created_at = 1;
    WalletIdentity b;
    b.label = "bob";
    b.pubkey = std::string(64, 'b');
    b.seed_path = "bob.key";
    b.created_at = 2;
    check(store->add_identity(a), "add identity alice");
    check(store->add_identity(b), "add identity bob");
    check(!store->add_identity(a), "duplicate label rejected");
    check(store->identities().size() == 2, "two identities listed");
    const auto got = store->identity("bob");
    check(got && got->pubkey == b.pubkey && got->seed_path == "bob.key",
          "identity fields round-trip");
    check(!store->active_identity().has_value(), "no active identity initially");
    check(!store->set_active_identity("nope"), "cannot activate unknown label");
    check(store->set_active_identity("bob"), "activate bob");
    check(store->active_identity() == std::string("bob"), "bob is active");
    // Removing the active identity clears the active selection.
    check(store->remove_identity("bob"), "remove bob");
    check(!store->active_identity().has_value(),
          "active cleared when the active identity is removed");
    check(!store->remove_identity("bob"), "removing a gone identity is false");
    check(store->identities().size() == 1, "one identity remains");

    // Multisig instances: add, dup-reject, members round-trip (order preserved).
    WalletMultisig m;
    m.label = "foundation";
    m.salt = std::string(64, '5');
    m.threshold = 2;
    m.members = {std::string(64, '1'), std::string(64, '2'),
                 std::string(64, '3'), std::string(64, '4')};
    m.mda = std::string(64, 'f');
    check(store->add_multisig(m), "add multisig");
    check(!store->add_multisig(m), "duplicate multisig label rejected");
    const auto got_m = store->multisig("foundation");
    check(got_m && got_m->threshold == 2 && got_m->mda == m.mda,
          "multisig fields round-trip");
    check(got_m && got_m->members.size() == 4 &&
              got_m->members[0] == std::string(64, '1') &&
              got_m->members[3] == std::string(64, '4'),
          "multisig members round-trip in order");
    check(store->multisigs().size() == 1, "one multisig listed");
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
      check(store->identities().size() == 1, "identities persisted across reopen");
      check(store->multisigs().size() == 1, "multisigs persisted across reopen");
    }
  }

  std::remove(path.c_str());
  test_pay_protocol(path + "-pay");
  if (g_failures == 0) {
    std::puts("cli_wallet: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
