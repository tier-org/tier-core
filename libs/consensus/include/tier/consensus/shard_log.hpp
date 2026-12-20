#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/defs.hpp"  // Byte, ByteSpan
#include "tier/crypto/primitives.hpp"

struct sqlite3;

// Durable, consensus-ordered shard log (design section 4): a SQLite database in
// WAL mode with synchronous=FULL, holding the append-only committed request log
// plus a single periodic state snapshot. The log is the source of truth - state
// is the deterministic fold of it - so losing or reordering one entry would move
// money; synchronous=FULL makes each append durable before it is acknowledged.
//
// On restart the owning shard replays this: it loads the latest snapshot into
// the instance, then re-applies the log tail after that snapshot's seq, reaching
// the exact committed state it left. The same tail-read serves a lagging peer a
// range during catch-up (design section 6).
namespace tier::consensus {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;

class ShardLog {
 public:
  // One committed, totally-ordered entry: the request, the result commitment the
  // shard certified, and the shard certificate over that commitment. The folded
  // output effects are NOT stored - they are recomputed by re-applying the
  // request during replay, and a module keeps any retained authorizations in its
  // own state (so the snapshot captures them).
  struct Entry {
    std::uint64_t seq = 0;
    std::vector<Byte> request;
    Digest256 result_digest{};
    tier::codec::Certificate certificate;
  };

  // The latest state snapshot: the folded state after applying every entry up to
  // and including `seq`.
  struct Snapshot {
    std::uint64_t seq = 0;
    std::vector<Byte> state;
  };

  // Open (creating if needed) the database at `path`. An empty path opens a
  // private in-memory database (tests). On first open the shard identity
  // (network_id + committee_hash + module_type) is recorded; a later open whose
  // identity differs is refused, so one shard's log is never replayed into
  // another's instance. Returns nullopt with *error set (when non-null) on any
  // failure.
  static std::optional<ShardLog> open(const std::string& path,
                                      const Digest256& network_id,
                                      const Digest256& committee_hash,
                                      std::uint16_t module_type,
                                      std::string* error);

  ShardLog(ShardLog&&) noexcept;
  ShardLog& operator=(ShardLog&&) noexcept;
  ShardLog(const ShardLog&) = delete;
  ShardLog& operator=(const ShardLog&) = delete;
  ~ShardLog();

  // Append one committed entry, durably. `entry.seq` must be exactly
  // last_seq() + 1 (strictly sequential, gapless); any other seq is a caller bug
  // and returns false without writing. Returns false on a storage error too.
  [[nodiscard]] bool append(const Entry& entry);

  // Record a state snapshot taken after applying up to and including `seq`,
  // replacing any previous snapshot (only the latest is kept). `seq` must be
  // <= last_seq(); returns false otherwise or on a storage error.
  [[nodiscard]] bool write_snapshot(std::uint64_t seq, ByteSpan state);

  // Highest entry seq in the log, or 0 when empty.
  [[nodiscard]] std::uint64_t last_seq() const;

  // The latest snapshot, or nullopt when none has been written.
  [[nodiscard]] std::optional<Snapshot> snapshot() const;

  // Entries with seq in (after, after + max], ascending by seq. Used for replay
  // (after = snapshot seq) and to serve a lagging peer a bounded range during
  // catch-up. A seq gap or a decode failure stops the scan, returning the
  // contiguous prefix read so far - a caller folding the result never skips a
  // seq.
  [[nodiscard]] std::vector<Entry> entries_after(std::uint64_t after,
                                                 std::size_t max) const;

 private:
  explicit ShardLog(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
};

}  // namespace tier::consensus
