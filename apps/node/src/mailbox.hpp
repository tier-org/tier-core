#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

struct sqlite3;

namespace tier::node {

inline constexpr std::size_t kMailIdLen = 16;
using MailId = std::array<std::uint8_t, kMailIdLen>;

// One queued sealed message awaiting delivery to a thin client.
struct MailItem {
  MailId id{};
  std::vector<std::uint8_t> sealed;  // the E2E-sealed body, opaque to the node
  std::int64_t ts = 0;               // enqueue time (unix seconds)
  std::int64_t seq = 0;              // queue position, increasing
};

// What one node keeps for its thin clients. Operator knobs, set from the
// [mailbox] table of the node config (tier::node::MailboxConfig); a new message
// that does not fit is refused, nothing queued earlier is pushed out.
struct MailboxLimits {
  // Queued bytes (sealed bodies) per recipient.
  std::uint64_t max_bytes = std::uint64_t{64} << 20;
  // Queued messages per recipient.
  std::uint64_t max_messages = 10000;
  // A queued message older than this is dropped (purge_expired).
  std::uint64_t ttl_seconds = std::uint64_t{30} * 24 * 3600;
  // Client records (Register), and separately delegations (Delegate), kept on
  // this node; one more for a pubkey already kept always fits (a replace).
  std::uint64_t max_clients = 10000;
};

// Persistent per-recipient mailbox (SQLite): when a thin client (wallet or
// messenger identity) is offline, sealed messages addressed to its public key
// queue here and survive a tierd restart. The node never reads the sealed
// bodies - they are end-to-end encrypted for the recipient; the mailbox only
// stores and orders them. Move-only RAII, mirrors tier::cli::WalletStore.
class MailboxStore {
 public:
  [[nodiscard]] static std::optional<MailboxStore> open(const std::string& path);

  MailboxStore(const MailboxStore&) = delete;
  MailboxStore& operator=(const MailboxStore&) = delete;
  MailboxStore(MailboxStore&& o) noexcept;
  MailboxStore& operator=(MailboxStore&& o) noexcept;
  ~MailboxStore();

  void set_limits(const MailboxLimits& limits) { limits_ = limits; }
  [[nodiscard]] const MailboxLimits& limits() const { return limits_; }

  // Queue `sealed` for `recipient` (a 32-byte pubkey). Generates and returns a
  // fresh random message id; nullopt if the recipient's queue would pass
  // max_messages or max_bytes (or the write fails).
  [[nodiscard]] std::optional<MailId> enqueue(std::span<const std::uint8_t> recipient,
                                              std::span<const std::uint8_t> sealed);

  // Drop the messages queued at or before `now` - ttl_seconds. Returns how many.
  std::size_t purge_expired(std::int64_t now);

  // Pending messages for `recipient` in FIFO (enqueue) order, up to `limit`,
  // those queued after `after_seq` (a MailItem::seq) only.
  [[nodiscard]] std::vector<MailItem> pending(
      std::span<const std::uint8_t> recipient, int limit = 64,
      std::int64_t after_seq = 0) const;

  // Remove one delivered message. Returns true if a row was removed.
  [[nodiscard]] bool ack(std::span<const std::uint8_t> recipient,
                         const MailId& id);

  // Drop every message queued for `recipient`; returns how many.
  std::size_t drop(std::span<const std::uint8_t> recipient);
  // Drop every message queued for a recipient that keeps neither a record nor
  // a delegation here (put_record, put_delegation): such a queue lives only
  // while its recipient is attached.
  std::size_t drop_unregistered();

  // How many messages are queued for `recipient`.
  [[nodiscard]] std::size_t count(std::span<const std::uint8_t> recipient) const;

  // Published client records (the opaque blob a client sent with Register,
  // normally its signed enc_keys announce), keyed by the client's 32-byte
  // pubkey. Kept here, beside the queue, so a client that registered once stays
  // resolvable and keeps receiving into its queue across a tierd restart.
  // put_record replaces any earlier record for the same pubkey; a new pubkey is
  // refused (false) once max_clients records are kept (see has_record_room).
  [[nodiscard]] bool has_record_room(std::span<const std::uint8_t> pubkey) const;
  bool put_record(std::span<const std::uint8_t> pubkey,
                  std::span<const std::uint8_t> record);
  [[nodiscard]] std::optional<std::vector<std::uint8_t>> get_record(
      std::span<const std::uint8_t> pubkey) const;
  // Every pubkey that has a published record.
  [[nodiscard]] std::vector<std::array<std::uint8_t, 32>> record_pubkeys() const;

  // Delegations: the device credential a client signed to let this node enroll
  // it in the network user directory (gateway Delegate). Kept so the node keeps
  // enrolling its clients - and stays their reachable home - across a restart,
  // also while they are offline. put_delegation replaces an earlier one; a new
  // pubkey is refused (false) once max_clients delegations are kept.
  [[nodiscard]] bool has_delegation_room(std::span<const std::uint8_t> pubkey) const;
  struct Delegation {
    std::array<std::uint8_t, 32> pubkey{};
    std::vector<std::uint8_t> credential;
  };
  bool put_delegation(std::span<const std::uint8_t> pubkey,
                      std::span<const std::uint8_t> credential);
  [[nodiscard]] std::vector<Delegation> delegations() const;

 private:
  explicit MailboxStore(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
  MailboxLimits limits_;
};

}  // namespace tier::node
