#pragma once

#include <cstddef>
#include <map>
#include <optional>
#include <vector>

#include "tier/codec/defs.hpp"  // Byte, ByteSpan

// Key-value state of a module instance (docs-internal/multisig-v2-design.md
// section 2). A module's state is an ordered map of byte keys to byte values,
// not one blob: a request reads only the keys it needs and its result is the
// set of keys it changed, so the cost of a request does not grow with the size
// of the state. Keys order lexicographically as unsigned bytes (std::map of
// vectors, SQLite BLOB comparison and memcmp all agree on this order).
namespace tier::state {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using Bytes = std::vector<Byte>;

struct KeyValue {
  Bytes key;
  Bytes value;
};

// The changes one request makes: key -> new value, or nullopt to erase the key.
// Sorted by key, so its encoding (and so the commitment over it) is canonical.
using WriteSet = std::map<Bytes, std::optional<Bytes>>;

// Read access to a state.
class StateView {
 public:
  StateView() = default;
  StateView(const StateView&) = default;
  StateView& operator=(const StateView&) = default;
  StateView(StateView&&) = default;
  StateView& operator=(StateView&&) = default;
  virtual ~StateView() = default;

  [[nodiscard]] virtual std::optional<Bytes> get(ByteSpan key) const = 0;
  // Entries whose key starts with `prefix` and is >= `from` (an empty `from`
  // starts at the prefix), ascending by key, at most `limit` of them.
  [[nodiscard]] virtual std::vector<KeyValue> scan(ByteSpan prefix, ByteSpan from,
                                                   std::size_t limit) const = 0;
};

// The smallest key strictly after `key` in key order (key + 0x00): pass it as
// `from` to continue a scan after the last key seen.
[[nodiscard]] Bytes key_after(ByteSpan key);
// The first key past every key starting with `prefix`, or nullopt when there
// is none (the prefix is empty or all 0xFF).
[[nodiscard]] std::optional<Bytes> prefix_end(ByteSpan prefix);

// A state in memory (tests, fuzzing, a shard without a log).
class MemStore final : public StateView {
 public:
  [[nodiscard]] std::optional<Bytes> get(ByteSpan key) const override;
  [[nodiscard]] std::vector<KeyValue> scan(ByteSpan prefix, ByteSpan from,
                                           std::size_t limit) const override;
  void apply(const WriteSet& writes);
  [[nodiscard]] std::size_t size() const noexcept { return map_.size(); }

 private:
  std::map<Bytes, Bytes> map_;
};

// Pending writes over a base state: reads see the writes first. A module
// applies one request through an Overlay and returns overlay.take() as the
// request's WriteSet; the base is untouched until the shard commits it.
class Overlay final : public StateView {
 public:
  explicit Overlay(const StateView& base) : base_(&base) {}

  [[nodiscard]] std::optional<Bytes> get(ByteSpan key) const override;
  [[nodiscard]] std::vector<KeyValue> scan(ByteSpan prefix, ByteSpan from,
                                           std::size_t limit) const override;
  void put(ByteSpan key, ByteSpan value);
  void erase(ByteSpan key);
  [[nodiscard]] const WriteSet& writes() const noexcept { return writes_; }
  [[nodiscard]] WriteSet take() { return std::move(writes_); }

 private:
  const StateView* base_;
  WriteSet writes_;
};

}  // namespace tier::state
