#include "tier/state/kv.hpp"

#include <algorithm>
#include <utility>

namespace tier::state {
namespace {

bool has_prefix(const Bytes& key, ByteSpan prefix) {
  return key.size() >= prefix.size() &&
         std::equal(prefix.begin(), prefix.end(), key.begin());
}

// The first key a scan of (prefix, from) may return.
Bytes scan_start(ByteSpan prefix, ByteSpan from) {
  Bytes p(prefix.begin(), prefix.end());
  Bytes f(from.begin(), from.end());
  return std::max(p, f);
}

}  // namespace

Bytes key_after(ByteSpan key) {
  Bytes out(key.begin(), key.end());
  out.push_back(0);
  return out;
}

std::optional<Bytes> prefix_end(ByteSpan prefix) {
  Bytes out(prefix.begin(), prefix.end());
  while (!out.empty()) {
    if (out.back() != 0xFF) {
      ++out.back();
      return out;
    }
    out.pop_back();
  }
  return std::nullopt;
}

std::optional<Bytes> MemStore::get(ByteSpan key) const {
  const auto it = map_.find(Bytes(key.begin(), key.end()));
  if (it == map_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::vector<KeyValue> MemStore::scan(ByteSpan prefix, ByteSpan from,
                                     std::size_t limit) const {
  std::vector<KeyValue> out;
  for (auto it = map_.lower_bound(scan_start(prefix, from));
       it != map_.end() && out.size() < limit && has_prefix(it->first, prefix);
       ++it) {
    out.push_back(KeyValue{it->first, it->second});
  }
  return out;
}

void MemStore::apply(const WriteSet& writes) {
  for (const auto& [k, v] : writes) {
    if (v) {
      map_[k] = *v;
    } else {
      map_.erase(k);
    }
  }
}

std::optional<Bytes> Overlay::get(ByteSpan key) const {
  const auto it = writes_.find(Bytes(key.begin(), key.end()));
  if (it != writes_.end()) {
    return it->second;
  }
  return base_->get(key);
}

std::vector<KeyValue> Overlay::scan(ByteSpan prefix, ByteSpan from,
                                    std::size_t limit) const {
  if (limit == 0) {
    return {};
  }
  const Bytes start = scan_start(prefix, from);
  // Writes in range: puts are candidates, erases may hide base entries.
  std::vector<KeyValue> puts;
  std::size_t erases = 0;
  for (auto it = writes_.lower_bound(start);
       it != writes_.end() && has_prefix(it->first, prefix); ++it) {
    const std::optional<Bytes>& v = it->second;
    if (v.has_value()) {
      puts.push_back(KeyValue{it->first, v.value()});
    } else {
      ++erases;
    }
  }
  // Ask the base for enough entries that, after the hidden ones are dropped,
  // `limit` remain whenever the base has them.
  const std::size_t want = limit + erases + puts.size();
  std::vector<KeyValue> base = base_->scan(prefix, start, want);
  // A copy: the base entries are moved into `merged` below.
  const bool truncated = base.size() == want;
  const Bytes last = truncated ? base.back().key : Bytes{};

  std::vector<KeyValue> merged;
  merged.reserve(base.size() + puts.size());
  for (auto& kv : base) {
    if (writes_.find(kv.key) == writes_.end()) {
      merged.push_back(std::move(kv));
    }
  }
  for (auto& kv : puts) {
    // Past the end of a truncated base scan, base keys are unknown: a put
    // there could jump ahead of base keys that were not read.
    if (!truncated || kv.key <= last) {
      merged.push_back(std::move(kv));
    }
  }
  std::sort(merged.begin(), merged.end(),
            [](const KeyValue& a, const KeyValue& b) { return a.key < b.key; });
  if (merged.size() > limit) {
    merged.resize(limit);
  }
  return merged;
}

void Overlay::put(ByteSpan key, ByteSpan value) {
  writes_[Bytes(key.begin(), key.end())] = Bytes(value.begin(), value.end());
}

void Overlay::erase(ByteSpan key) {
  writes_[Bytes(key.begin(), key.end())] = std::nullopt;
}

}  // namespace tier::state
