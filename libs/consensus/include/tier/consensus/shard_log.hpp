#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/defs.hpp"  // Byte, ByteSpan
#include "tier/crypto/primitives.hpp"
#include "tier/state/kv.hpp"

struct sqlite3;

// Durable, consensus-ordered shard log and the module state it folds to
// (docs-internal/multisig-v2-design.md section 2): a SQLite database in WAL mode
// with synchronous=FULL holding the append-only committed request log, the
// module's key-value state and the head of the commitment chain. A commit adds
// the log entry, applies the request's writes and stores the new head in ONE
// transaction, so the state on disk is always exactly the fold of the log - no
// snapshots, no replay on restart. The same tail-read serves a lagging peer a
// range during catch-up (design section 6).
//
// The database records format 2. A database of the earlier blob format is
// refused (error kOldFormat) so the owner can move it aside.
namespace tier::consensus {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;

class ShardLog final : public tier::state::StateView {
 public:
  // One committed, totally-ordered entry: the request, the result commitment the
  // shard certified, and the shard certificate over that commitment. The output
  // effects are NOT stored; a module keeps whatever it must remember in state.
  struct Entry {
    std::uint64_t seq = 0;
    std::vector<Byte> request;
    Digest256 result_digest{};
    tier::codec::Certificate certificate;
  };

  // open() error text for a database written by the earlier (blob) format.
  static constexpr const char* kOldFormat =
      "shard log is in the old format (v1); move it aside to start fresh";
  // open() error text for a database of another shard (network, committee or
  // module type differ).
  static constexpr const char* kOtherShard =
      "shard log identity mismatch (log is for a different shard)";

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
  ~ShardLog() override;

  // The module state (StateView).
  [[nodiscard]] std::optional<tier::state::Bytes> get(ByteSpan key) const override;
  [[nodiscard]] std::vector<tier::state::KeyValue> scan(
      ByteSpan prefix, ByteSpan from, std::size_t limit) const override;

  // Head of the commitment chain, or nullopt before init_state().
  [[nodiscard]] std::optional<Digest256> head() const;

  // Write the instance's initial state and c_0 (only on an empty database).
  [[nodiscard]] bool init_state(const tier::state::WriteSet& writes,
                                const Digest256& head);

  // Commit one entry durably and atomically: append it to the log, apply its
  // writes to the state and store the new head. `entry.seq` must be exactly
  // last_seq() + 1; anything else, or a storage error, returns false and
  // changes nothing.
  // `commit_proof` (an encoded CommitProof of this entry, or empty when the
  // replica has none) replaces the one kept beside the head.
  [[nodiscard]] bool commit(const Entry& entry, const tier::state::WriteSet& writes,
                            const Digest256& head, ByteSpan commit_proof = {});

  // The last seq this log holds from before commit proofs were kept (written by
  // an older release; 0 if none). Those entries are committed (the log holds
  // nothing else) but have no proof: PbftReplica::set_legacy.
  [[nodiscard]] std::uint64_t legacy_head() const;
  // Count the entries up to `seq` as legacy (raise legacy_head to it; never
  // lowers it): a replica that took them by catch-up with no commit proof
  // anywhere for them (see Shard::apply_sync).
  [[nodiscard]] bool raise_legacy_head(std::uint64_t seq);
  // The replica's record of what it said (encoded PersistedVotes), kept
  // before it says it; nullopt when none was ever kept, an empty vector when
  // what is kept does not read back (a damaged record).
  [[nodiscard]] bool set_votes(ByteSpan votes);
  [[nodiscard]] std::optional<std::vector<Byte>> votes() const;
  // Keep `commit_proof` beside the head entry (one learned after its commit).
  [[nodiscard]] bool set_commit_proof(ByteSpan commit_proof);
  // The encoded commit proof of the head entry, as commit() last kept it
  // (empty when none).
  [[nodiscard]] std::vector<Byte> commit_proof() const;

  // Highest entry seq in the log, or 0 when empty.
  [[nodiscard]] std::uint64_t last_seq() const;

  // Entries with seq in (after, after + max], ascending by seq. Used to serve a
  // lagging peer a bounded range during catch-up. A seq gap or a decode failure
  // stops the scan, returning the contiguous prefix read so far - a caller
  // folding the result never skips a seq.
  [[nodiscard]] std::vector<Entry> entries_after(std::uint64_t after,
                                                 std::size_t max) const;

 private:
  explicit ShardLog(sqlite3* db) : db_(db) {}
  sqlite3* db_ = nullptr;
};

}  // namespace tier::consensus
