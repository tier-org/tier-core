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

// The wallet's local persistent store (SQLite): the coins it owns with their
// proofs, and outgoing parcels pending delivery. Bound to one network. Mirrors
// tier::messenger::Store (move-only RAII, schema applied on open). The seed (the
// money key) is NEVER stored here; it stays a file the user passes per command.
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

 private:
  explicit WalletStore(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
};

}  // namespace tier::cli
