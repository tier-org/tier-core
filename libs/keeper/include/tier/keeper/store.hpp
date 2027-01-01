#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "tier/keeper/keeper.hpp"

struct sqlite3;

namespace tier::keeper {

// A keeper's records (SQLite). Every stored and every deleted record takes the
// next number of one sequence, so another keeper syncs by asking for the
// changes after the last number it saw. A deleted record leaves a tombstone
// for longer than any record lives, so a sync from a keeper that has not
// deleted it yet does not bring it back. A tombstone keeps the proof of its
// deletion (see Change), each proof stored once; a tombstone with none (an
// expiry) is not synced.
class Store {
 public:
  // A recipient's messages, and apart from them its proposals: spam of one kind
  // does not crowd out the other. Records stored uncharged do not count (utxo
  // and genesis, which go when their coins are spent, and a keeper's own
  // payout markers). A stand-in for paid storage.
  static constexpr std::uint64_t kMaxRecipientBytes = std::uint64_t{256} << 20;
  // A multisig's proposal records are charged to the member who signed each
  // (`quota_key`), this much per member: a stolen member key fills its own
  // share only.
  static constexpr std::uint64_t kMaxSignerBytes = std::uint64_t{32} << 20;
  // All charged records together, whatever their recipients: recipient ids
  // cost nothing to make (a message record is not authenticated), so the
  // per-recipient quota alone does not bound the disk. Past it, a recipient
  // holding less than an equal share (this over the recipients with charged
  // records, counting only those holding a full record's worth) makes room by
  // pushing out the oldest messages of the recipient holding the most
  // messages, while that one holds more than its share; one at or past its
  // share is refused. A multisig's proposals (signed by its members) are
  // never pushed out. Records stuffed in on purpose then cannot shut the
  // store for everyone else.
  static constexpr std::uint64_t kMaxChargedBytes = std::uint64_t{4} << 30;
  static constexpr std::uint64_t kTombstoneTtl = kMaxTtl + std::uint64_t{24} * 3600;

  // "" opens a private in-memory database (tests).
  static std::optional<Store> open(const std::string& path);
  Store(Store&& o) noexcept;
  Store& operator=(Store&& o) noexcept;
  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;
  ~Store();

  enum class PutResult : std::uint8_t { stored, duplicate, deleted, full, error };
  // Store `r`; `coins` are the coin ids it holds for its recipient (utxo,
  // genesis), pruned by spent(). An uncharged record is not held to the
  // quota, nor counted in it. With a `quota_key` (a multisig member's key) a
  // charged record counts against that key's kMaxSignerBytes under the
  // recipient, else against the recipient's kMaxRecipientBytes.
  PutResult put(const Record& r, const std::vector<Digest256>& coins, std::uint64_t now,
                bool charged = true, ByteSpan quota_key = {});
  [[nodiscard]] bool has(const Digest256& id) const;
  // Lower the store-wide bound on charged bytes (tests; kMaxChargedBytes by
  // default).
  void set_max_charged_bytes(std::uint64_t max) noexcept { max_charged_ = max; }

  // The recipient's live records after sequence number `from`, one page.
  [[nodiscard]] Page get(const Digest256& recipient, std::uint64_t from,
                         std::uint64_t now) const;
  // Delete the recipient's records among `ids`, `proof` (the recipient's signed
  // ack) on their tombstones; returns how many went.
  std::size_t ack(const Digest256& recipient, const std::vector<Digest256>& ids,
                  std::uint64_t now, ByteSpan proof);
  // These coins were spent: a record whose coins are all spent goes, `proof`
  // (the certified transfer spending them, a bare commit) on its tombstone; a
  // held coin of a record that stays gets a tombstone of its own (under the
  // coin id) with the proof, so the spend syncs as well.
  void spent(const std::vector<Digest256>& coins, std::uint64_t now, ByteSpan proof);

  // A coin this store holds (not spent as far as it knows) and its record.
  struct HeldCoin {
    Digest256 coin_id{};
    Record record;
  };
  // Walk the held coins in coin_id order: ascending after `after` (exclusive;
  // from the start when unset) or, with `before`, descending below it
  // (exclusive). With `owner`, only the coins of records for that recipient
  // (the coins' owner), read through the recipient index. `visit` returns
  // false to stop.
  void for_each_coin(const std::optional<Digest256>& after,
                     const std::optional<Digest256>& before,
                     const std::optional<Digest256>& owner,
                     const std::function<bool(const HeldCoin&)>& visit) const;
  // Drop expired records and old tombstones.
  void expire(std::uint64_t now);

  // Changes after `from` whose recipient `wanted` accepts, one page (the
  // cursor moves past the ones it skips too).
  [[nodiscard]] Changes changes_after(std::uint64_t from, std::uint64_t now,
                                      const std::function<bool(const Digest256&)>& wanted) const;
  // Another keeper deleted this record (a stored one comes in through put()),
  // and the caller checked `proof`, which goes on the tombstone.
  void apply_delete(const Digest256& id, const Digest256& recipient, std::uint64_t now,
                    ByteSpan proof);

  [[nodiscard]] std::uint64_t cursor(const Ed25519PublicKey& peer) const;
  void set_cursor(const Ed25519PublicKey& peer, std::uint64_t seq);

  // The recipient's charged bytes of records of `type` charged to `quota_key`
  // (none: to the recipient itself).
  [[nodiscard]] std::uint64_t usage(const Digest256& recipient, RecordType type,
                                    ByteSpan quota_key = {}) const;
  [[nodiscard]] std::size_t size() const;

 private:
  explicit Store(sqlite3* db) : db_(db) {}
  std::uint64_t next_seq();
  void delete_record(const Digest256& id, const Digest256& recipient, std::uint64_t now,
                     ByteSpan proof);
  // A tombstone for `id` (a record, or a spent coin) with `proof`.
  void record_tomb(const Digest256& id, const Digest256& recipient, std::uint64_t now,
                   ByteSpan proof);
  // A meta counter (0 if missing).
  [[nodiscard]] std::uint64_t meta_value(const char* key) const;
  // Charged bytes held (kept exact by triggers, kChargedSchema).
  [[nodiscard]] std::uint64_t charged_total() const;
  // Charged bytes held for `recipient`.
  [[nodiscard]] std::uint64_t charged_of(const Digest256& recipient) const;
  // Free `need` bytes of charged records for `recipient` (see
  // kMaxChargedBytes); false if it holds its equal share already.
  bool make_room(const Digest256& recipient, std::uint64_t need);
  sqlite3* db_ = nullptr;
  std::uint64_t max_charged_ = kMaxChargedBytes;
};

// Records another keeper offered in a sync that this one refused as full (its
// recipient's quota, or the store's): the sync cursor moves on, so that one
// full moment does not hold up everything after it, and each such record is
// asked for again later, when room may have come (acks, expiry). Bounded: at
// most kMaxPerPeer per peer, each tried kMaxTries times, kDelay apart and
// longer each time; past that it is left to the other keeper replicas.
class SyncRetries {
 public:
  static constexpr std::size_t kMaxPerPeer = 64;
  static constexpr std::uint64_t kDelay = 60;  // seconds
  static constexpr unsigned kMaxTries = 5;

  // Refused as full at unix time `now`: (again) due later, or dropped.
  void refused(const Ed25519PublicKey& peer, std::uint64_t seq, std::uint64_t now);
  // Taken, or refused for another reason: not asked for again.
  void done(const Ed25519PublicKey& peer, std::uint64_t seq);
  // The sync cursor to ask `peer` from for the first record due, if any.
  [[nodiscard]] std::optional<std::uint64_t> due(const Ed25519PublicKey& peer,
                                                 std::uint64_t now) const;
  // Whether `seq` from `peer` is waiting to be asked for again.
  [[nodiscard]] bool pending(const Ed25519PublicKey& peer, std::uint64_t seq) const;
  // A reply to a retry from `after` brought `seen` and covered seqs up to
  // `upto` (all of them when it was the peer's last page): a waiting seq in
  // that range it did not bring is gone there (acked, expired, or not ours to
  // keep any more), so it is not asked for again.
  void settle(const Ed25519PublicKey& peer, std::uint64_t after, std::uint64_t upto,
              const std::set<std::uint64_t>& seen);

 private:
  struct Entry {
    unsigned tries = 0;
    std::uint64_t next = 0;  // due at this unix time
  };
  std::map<Ed25519PublicKey, std::map<std::uint64_t, Entry>> by_peer_;
};

}  // namespace tier::keeper
