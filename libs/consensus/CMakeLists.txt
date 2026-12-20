# Shard-ordering consensus (M2): a minimal PBFT engine (normal case +
# view-change) over a small fixed committee. Transport-agnostic and
# clock-injected, in the mould of core::FailureDetector; module execution is
# injected so the pure apply() stays out of the engine. Produces, per committed
# seq, a codec::Certificate over the request's result commitment - the shard
# certificate the ledger quorum logic already verifies. See
# docs-internal/stateful-modules-shards-design.md section 2.
add_library(tier_consensus STATIC
  src/pbft_messages.cpp
  src/pbft.cpp
  src/shard.cpp
  src/shard_log.cpp
  src/shard_sync.cpp)
add_library(tier::consensus ALIAS tier_consensus)

target_include_directories(tier_consensus PUBLIC include)
target_link_libraries(tier_consensus
  PUBLIC tier::codec tier::crypto tier::ledger tier::state
  # ShardLog persists the committed log to SQLite (design section 4); the
  # sqlite3 handle is hidden behind a forward declaration, so this is private.
  PRIVATE tier::sqlite)
