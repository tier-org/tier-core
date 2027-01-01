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
  // Queued bytes for all recipients together: anyone on the network can send
  // to a registered client, and there may be max_clients of them, so the
  // per-recipient bound alone does not bound the disk. Half of it is open to
  // any recipient; the other half is a guaranteed share (guaranteed_bytes) of
  // every registered recipient, so a few mailboxes filled on purpose cannot
  // shut the mailbox for the rest.
  std::uint64_t max_total_bytes = std::uint64_t{4} << 30;
  // What each registered recipient may queue however full the open half is:
  // the reserved half split over the `registered` recipients this node keeps
  // now (client records and delegations; registering takes a local user, at
  // most max_clients_per_user each).
  [[nodiscard]] std::uint64_t guaranteed_bytes(std::uint64_t registered) const {
    return (max_total_bytes / 2) / (registered > 0 ? registered : 1);
  }
  // A queued message older than this is dropped (purge_expired).
  std::uint64_t ttl_seconds = std::uint64_t{30} * 24 * 3600;
  // Client records (Register), and separately delegations (Delegate), kept on
  // this node; one more for a pubkey already kept always fits (a replace). A
  // client idle for ttl_seconds is forgotten (MailboxStore::idle_clients).
  // One local user (the uid that put it) keeps at most a tenth of them
  // (max_clients_per_user): any one user's keys leave room for ten.
  std::uint64_t max_clients = 10000;
  [[nodiscard]] std::uint64_t max_clients_per_user() const {
    return max_clients / 10 > 0 ? max_clients / 10 : 1;
  }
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

  // Clients whose record and delegation (whichever they keep) were last put
  // at or before `now` - ttl_seconds and that have nothing queued: a client
  // puts both on every session, so these have not attached for as long as a
  // message is kept, and every message for them has expired (purge_expired) or
  // was taken. max_clients counts the kept entries, and an idle one must not
  // hold a slot forever. forget_client removes a client's record and
  // delegation; its queue is left to its own TTL (empty for an idle client).
  [[nodiscard]] std::vector<std::array<std::uint8_t, 32>> idle_clients(std::int64_t now) const;
  void forget_client(std::span<const std::uint8_t> pubkey);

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
  // refused (false) once max_clients records are kept, or the local user `uid`
  // putting it keeps max_clients_per_user (see has_record_room). The record
  // counts for the uid that put it last.
  [[nodiscard]] bool has_record_room(std::span<const std::uint8_t> pubkey,
                                     std::uint32_t uid) const;
  bool put_record(std::span<const std::uint8_t> pubkey,
                  std::span<const std::uint8_t> record, std::uint32_t uid);
  [[nodiscard]] std::optional<std::vector<std::uint8_t>> get_record(
      std::span<const std::uint8_t> pubkey) const;
  // Every pubkey that has a published record.
  [[nodiscard]] std::vector<std::array<std::uint8_t, 32>> record_pubkeys() const;

  // Delegations: the device credential a client signed to let this node enroll
  // it in the network user directory (gateway Delegate). Kept so the node keeps
  // enrolling its clients - and stays their reachable home - across a restart,
  // also while they are offline. put_delegation replaces an earlier one; a new
  // pubkey is refused (false) once max_clients delegations are kept, or the
  // uid putting it keeps max_clients_per_user of them.
  [[nodiscard]] bool has_delegation_room(std::span<const std::uint8_t> pubkey,
                                         std::uint32_t uid) const;
  struct Delegation {
    std::array<std::uint8_t, 32> pubkey{};
    std::vector<std::uint8_t> credential;
  };
  bool put_delegation(std::span<const std::uint8_t> pubkey,
                      std::span<const std::uint8_t> credential, std::uint32_t uid);
  [[nodiscard]] std::vector<Delegation> delegations() const;

 private:
  explicit MailboxStore(sqlite3* db) : db_(db) {}
  // Bytes queued for everyone, summed at most once a minute and counted up on
  // each enqueue in between (what goes meanwhile shows at the next sum, so it
  // only over-counts).
  std::uint64_t total_bytes();
  sqlite3* db_ = nullptr;
  MailboxLimits limits_;
  std::optional<std::uint64_t> total_bytes_;
  std::int64_t total_bytes_at_ = 0;
};

}  // namespace tier::node
