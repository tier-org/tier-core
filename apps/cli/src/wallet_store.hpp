#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace tier::cli {

// One coin the wallet holds. A genesis coin carries its genesis_index and no
// proof (existence is the genesis file); a transaction coin carries its
// output_index and the committed parcel that created it (encode_transfer_commit:
// the creating transfer plus its certificate), which is exactly the input proof
// a later spend of this coin needs. amount is raw u64 base units.
struct WalletCoin {
  std::string coin_id;   // 64 hex
  std::string owner_id;  // 64 hex (sha256 of the owner pubkey)
  std::array<std::uint8_t, 32> asset_id{};  // tier::codec::AssetId
  std::uint64_t amount = 0;
  std::uint8_t source = 0;  // 0 genesis, 1 transaction
  std::optional<std::uint16_t> genesis_index;  // when source == genesis
  std::optional<std::uint16_t> output_index;   // when source == transaction
  std::vector<std::uint8_t> proof;  // commit bundle for a tx coin; empty for genesis
  std::uint8_t status = 0;          // 0 spendable, 1 in a spend not yet
                                    // committed, 2 spent
  std::string spent_tx;             // 64 hex when spent or in a spend, else empty
};

// A spend of our coins submitted (or about to be) but not known committed. Kept
// with its coins marked "in spend" (status 1) until it commits: a spend that
// missed quorum may still hold locks on some validators, and a DIFFERENT spend
// of the same coin could then split the committee and freeze the coin for
// good. So the wallet only ever sends this same transfer again.
struct PendingSpend {
  std::string tx_hash;                // 64 hex
  std::string owner_id;               // 64 hex: our key's owner id, or a
                                      // multisig's MDA for its spends
  std::vector<std::uint8_t> transfer; // encode_transfer_submit bytes
  std::vector<std::string> recipients;  // 64-hex pubkeys to hand the parcel to
  std::int64_t ts = 0;                // unix seconds created
};

// A payment parcel awaiting delivery to its recipient. Persisted so delivery can
// be retried after a crash or while the recipient is offline (v0 has no keeper;
// the sender holds and retries - payments-v0-design.md section 7). Receipt of
// the coin is idempotent on the recipient (keyed by coin_id), so re-sending is
// safe.
struct OutgoingParcel {
  std::string msg_id;                // 32 hex (the 16-byte app frame msg_id)
  std::string to_user;               // 64 hex recipient user id
  std::vector<std::uint8_t> parcel;  // encode_transfer_commit bytes
  std::int64_t ts = 0;               // unix seconds created
  bool delivered = false;            // a receipt came back
};

// One identity in the wallet keyring: a labelled Ed25519 money/signing key. Only
// the PUBLIC key and a path to the seed file are recorded - the private seed is
// NEVER stored in the DB (it stays a 0600 file, as the money key always has), so
// the keyring is a non-secret registry the user can label and select from.
struct WalletIdentity {
  std::string label;      // unique, user-chosen
  std::string pubkey;     // 64 hex Ed25519 public key
  std::string seed_path;  // path to the 0600 seed file (the private key)
  std::int64_t created_at = 0;  // unix seconds
};

// A multisig instance the wallet knows about (created locally or imported). The
// address (mda) is derived from the random salt alone, so it is stable across
// signer-set rotations. `members`/`threshold` are the set as the wallet knows it
// (the initial set at creation; update if the on-chain set is later rotated).
struct WalletMultisig {
  std::string label;                 // unique, user-chosen
  std::string salt;                  // 64 hex (the MDA seed)
  std::uint16_t threshold = 0;
  std::vector<std::string> members;  // 64-hex member pubkeys, in order
  std::string mda;                   // 64 hex, derived from (type, salt)
};

// A multisig coordination item the wallet keeps (multisig-v2-design.md section
// 5): kind "P" a proposal, "C" a chunk of its payments (key: chunk index), "V"
// a vote (key: member index), "W" a withdrawal, "A" the committed anchor of a
// payout (a bare commit), "D" a part this wallet executed (key: part index,
// data: tx hash). `subject` is the 64-hex proposal subject. Items are signed
// objects; the wallet checks them when it uses them.
struct MultisigItem {
  std::string mda;      // 64 hex
  std::string kind;
  std::string subject;  // 64 hex
  std::string key;
  std::vector<std::uint8_t> data;
  std::int64_t ts = 0;
};

// The wallet's local persistent store (SQLite): the coins it owns with their
// proofs, outgoing parcels pending delivery, the identity keyring, and known
// multisig instances. Bound to one network. Mirrors tier::messenger::Store
// (move-only RAII, schema applied on open). The seed (the money key) is NEVER
// stored here; it stays a file the user passes per command - the keyring records
// only the public key and the path.
class WalletStore {
 public:
  // Open (creating and migrating if needed) the database at `path`. nullopt on
  // failure.
  static std::optional<WalletStore> open(const std::string& path);

  WalletStore(WalletStore&&) noexcept;
  WalletStore& operator=(WalletStore&&) noexcept;
  WalletStore(const WalletStore&) = delete;
  WalletStore& operator=(const WalletStore&) = delete;
  ~WalletStore();

  // Bind the DB to a network on first use; on later opens require the same
  // network_id. Returns false on a mismatch (a wallet file for another network).
  [[nodiscard]] bool bind_network(const std::string& network,
                                  const std::string& network_id_hex);

  // Insert a coin if its coin_id is new; leave an existing row untouched
  // (idempotent ingest - receiving the same parcel twice is harmless).
  void add_coin(const WalletCoin& c);
  [[nodiscard]] std::optional<WalletCoin> coin(const std::string& coin_id) const;
  [[nodiscard]] std::vector<WalletCoin> coins() const;  // all, coin_id order
  // Spendable coins owned by owner_id, smallest amount first (simple selection).
  [[nodiscard]] std::vector<WalletCoin> spendable(const std::string& owner_id) const;
  void mark_spent(const std::string& coin_id, const std::string& tx_hex);
  // Set a coin's status (0 spendable, 1 in a spend, 2 spent) and spend tx.
  void set_coin_status(const std::string& coin_id, std::uint8_t status,
                       const std::string& tx_hex);

  // Record `p` and mark `coin_ids` as in this spend (status 1), atomically.
  // Coins already in this same spend are fine (a resubmit); false (and nothing
  // changed) if a coin is spent or in another spend.
  [[nodiscard]] bool reserve_spend(const PendingSpend& p,
                                   const std::vector<std::string>& coin_ids);
  // Pending spends of `owner_id`, oldest first.
  [[nodiscard]] std::vector<PendingSpend> pending_spends(
      const std::string& owner_id) const;
  [[nodiscard]] std::optional<PendingSpend> pending_spend(
      const std::string& tx_hash) const;
  // The spend committed: forget it (its coins are marked spent separately).
  void drop_pending(const std::string& tx_hash);
  // Give up on a spend: its coins still in it become spendable again. Unsafe
  // if any validator holds a lock for it (see PendingSpend); callers warn.
  // The signed transfer is kept (abandoned_spend), not deleted; all of it in
  // one transaction. Returns whether it existed and was abandoned.
  [[nodiscard]] bool abandon_pending(const std::string& tx_hash);
  // A spend given up with abandon_pending, as it was kept.
  [[nodiscard]] std::optional<PendingSpend> abandoned_spend(const std::string& tx_hash) const;

  void add_outgoing(const OutgoingParcel& p);
  [[nodiscard]] std::vector<OutgoingParcel> pending_outgoing() const;
  void mark_delivered(const std::string& msg_id);

  // Identity keyring. add_identity inserts only if the label is new (returns
  // false if it already exists). remove_identity returns whether a row existed
  // (and clears the active selection if it pointed at the removed label). The
  // active identity is the default signer for commands that omit an explicit key.
  [[nodiscard]] bool add_identity(const WalletIdentity& id);
  [[nodiscard]] std::optional<WalletIdentity> identity(
      const std::string& label) const;
  [[nodiscard]] std::vector<WalletIdentity> identities() const;  // label order
  [[nodiscard]] bool remove_identity(const std::string& label);
  [[nodiscard]] std::optional<std::string> active_identity() const;
  [[nodiscard]] bool set_active_identity(const std::string& label);

  // Known multisig instances. add_multisig inserts only if the label is new.
  [[nodiscard]] bool add_multisig(const WalletMultisig& m);
  [[nodiscard]] std::optional<WalletMultisig> multisig(
      const std::string& label) const;
  [[nodiscard]] std::vector<WalletMultisig> multisigs() const;  // label order
  [[nodiscard]] std::optional<WalletMultisig> multisig_by_mda(
      const std::string& mda) const;

  // Multisig coordination items. put_ms_item: true if it was new (or, with
  // `replace`, written). ms_items: one kind of a multisig, all subjects when
  // `subject` is empty.
  bool put_ms_item(const MultisigItem& item, bool replace = false);
  [[nodiscard]] std::vector<MultisigItem> ms_items(const std::string& mda,
                                                   const std::string& kind,
                                                   const std::string& subject = "") const;
  // Keep `item` and, past `max` items of its kind, drop the oldest of them
  // (a bounded holding place). true if it was new.
  bool put_ms_item_bounded(const MultisigItem& item, std::size_t max);
  // Remove one item.
  void drop_ms_item(const MultisigItem& item);
  // The items of `kind` with `subject`, whatever their multisig.
  [[nodiscard]] std::vector<MultisigItem> ms_items_by_subject(const std::string& kind,
                                                              const std::string& subject) const;

 private:
  explicit WalletStore(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
};

}  // namespace tier::cli
