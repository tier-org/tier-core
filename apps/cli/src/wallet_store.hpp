#pragma once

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
  std::uint32_t asset_id = 0;
  std::uint64_t amount = 0;
  std::uint8_t source = 0;  // 0 genesis, 1 transaction
  std::optional<std::uint16_t> genesis_index;  // when source == genesis
  std::optional<std::uint16_t> output_index;   // when source == transaction
  std::vector<std::uint8_t> proof;  // commit bundle for a tx coin; empty for genesis
  std::uint8_t status = 0;          // 0 spendable, 2 spent
  std::string spent_tx;             // 64 hex when spent, else empty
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

  // Multisig spend bodies (encoded transfer bodies) by tx_hash, kept so any
  // approver can submit the spend after the shard authorized it. Insert-once.
  void put_module_tx(const std::string& tx_hash, const std::string& mda,
                     const std::vector<std::uint8_t>& body, std::int64_t ts);
  [[nodiscard]] std::optional<std::vector<std::uint8_t>> module_tx(
      const std::string& tx_hash) const;

 private:
  explicit WalletStore(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
};

}  // namespace tier::cli
