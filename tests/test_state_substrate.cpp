// M0 of the stateful substrate (libs/state): the module contract, the hardcoded
// registry, and the pure fold over an ordered request log - all without
// consensus. A toy counter module exercises init, accept/reject, the
// reject-leaves-state-unchanged invariant, and cross-layer outputs. The real
// multisig module (M1) is tested separately; here we prove the substrate in
// isolation, as the design intends.
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <vector>

#include "tier/codec/decoder.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/state/instance.hpp"
#include "tier/state/kv.hpp"
#include "tier/state/registry.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::Decoder;
using tier::codec::Encoder;
using tier::state::ApplyResult;
using tier::state::Instance;
using tier::state::Module;
using tier::state::ModuleRegistry;

std::vector<Byte> enc_u64(std::uint64_t v) {
  Encoder e;
  e.u64(v);
  return e.bytes();
}

// Toy module: state is a u64 counter; a request is a u64 increment. Rejects a
// zero increment, an overflowing increment, or any malformed request/state.
// Emits an Output (type 1, payload = new value) exactly on the step that first
// reaches or passes 100 - enough to exercise the cross-layer effect path.
class CounterModule final : public Module {
 public:
  static constexpr std::uint16_t kType = 0xFFFF;
  static constexpr std::uint64_t kThreshold = 100;

  [[nodiscard]] std::uint16_t type_tag() const noexcept override {
    return kType;
  }

  [[nodiscard]] tier::state::WriteSet init(ByteSpan config) const override {
    Decoder d(config);
    const std::uint64_t start = d.u64();  // throws CodecError on bad config
    d.expect_end();
    tier::state::WriteSet w;
    w[key()] = enc_u64(start);
    return w;
  }

  static tier::state::Bytes key() { return {'c'}; }

  [[nodiscard]] ApplyResult apply(const tier::state::StateView& state,
                                  ByteSpan request) const override {
    ApplyResult r;
    try {
      const auto raw = state.get(ByteSpan(key().data(), key().size()));
      if (!raw) {
        return r;
      }
      Decoder ds(ByteSpan(raw->data(), raw->size()));
      const std::uint64_t cur = ds.u64();
      ds.expect_end();
      Decoder dr(request);
      const std::uint64_t inc = dr.u64();
      dr.expect_end();
      if (inc == 0) {
        return r;  // reject: no-op increment
      }
      if (cur > UINT64_MAX - inc) {
        return r;  // reject: overflow
      }
      const std::uint64_t next = cur + inc;
      r.ok = true;
      r.writes[key()] = enc_u64(next);
      if (cur < kThreshold && next >= kThreshold) {
        r.outputs.push_back({1, enc_u64(next)});
      }
      return r;
    } catch (const tier::codec::CodecError&) {
      return r;  // malformed input is a clean reject, never a throw
    }
  }
};

std::uint64_t counter_of(ByteSpan raw) {
  Decoder d(raw);
  const std::uint64_t v = d.u64();
  d.expect_end();
  return v;
}

std::uint64_t counter_of(const tier::state::StateView& state) {
  const auto k = CounterModule::key();
  const auto raw = state.get(ByteSpan(k.data(), k.size()));
  return raw ? counter_of(ByteSpan(raw->data(), raw->size())) : UINT64_MAX;
}

void test_registry() {
  ModuleRegistry reg;
  reg.register_module(std::make_unique<CounterModule>());
  check(reg.size() == 1, "registry holds one module");
  const Module* m = reg.find(CounterModule::kType);
  check(m != nullptr, "registry find by tag");
  check(reg.find(0x0001) == nullptr, "registry miss returns null");

  bool threw = false;
  try {
    reg.register_module(std::make_unique<CounterModule>());
  } catch (const std::logic_error&) {
    threw = true;
  }
  check(threw, "duplicate type_tag rejected");
}

void test_fold_and_outputs() {
  CounterModule mod;
  Instance inst(mod, enc_u64(0));
  check(counter_of(inst.state()) == 0, "init state is zero");

  ApplyResult r1 = inst.submit(enc_u64(40));
  check(r1.ok && counter_of(inst.state()) == 40, "first increment folds");
  check(r1.outputs.empty(), "no output below threshold");

  ApplyResult r2 = inst.submit(enc_u64(70));  // 40 -> 110 crosses 100
  check(r2.ok && counter_of(inst.state()) == 110, "second increment folds");
  check(r2.outputs.size() == 1 && r2.outputs[0].type == 1,
        "output emitted on crossing threshold");
  check(counter_of(ByteSpan(r2.outputs[0].payload.data(),
                            r2.outputs[0].payload.size())) == 110,
        "output payload carries the new value");

  ApplyResult r3 = inst.submit(enc_u64(5));  // already past threshold
  check(r3.ok && r3.outputs.empty(), "no second threshold output");
}

void test_reject_leaves_state_unchanged() {
  CounterModule mod;
  Instance inst(mod, enc_u64(10));

  ApplyResult z = inst.submit(enc_u64(0));  // reject: zero increment
  check(!z.ok, "zero increment rejected");
  check(z.writes.empty() && counter_of(inst.state()) == 10,
        "state unchanged after reject, no writes");
  check(z.outputs.empty(), "no outputs on reject");

  ApplyResult o = inst.submit(enc_u64(UINT64_MAX));  // reject: overflow
  check(!o.ok && counter_of(inst.state()) == 10, "overflow rejected, unchanged");

  std::vector<Byte> garbage = {0x01, 0x02, 0x03};  // short read -> reject
  ApplyResult g = inst.submit(ByteSpan(garbage.data(), garbage.size()));
  check(!g.ok && counter_of(inst.state()) == 10,
        "malformed request rejected, unchanged");

  ApplyResult good = inst.submit(enc_u64(7));
  check(good.ok && counter_of(inst.state()) == 17,
        "instance still usable after rejects");
}

void test_init_rejects_bad_config() {
  CounterModule mod;
  std::vector<Byte> bad = {0x00};  // too short for a u64
  bool threw = false;
  try {
    const Instance inst(mod, ByteSpan(bad.data(), bad.size()));
    (void)inst;
  } catch (const tier::codec::CodecError&) {
    threw = true;
  }
  check(threw, "init throws CodecError on malformed config");
}

// The key-value layer under every module: MemStore, Overlay reads through
// pending writes (puts, erases, scans across both), and the commitment chain
// depends on exactly what changed.
tier::state::Bytes b(std::initializer_list<int> v) {
  tier::state::Bytes out;
  for (const int x : v) {
    out.push_back(static_cast<Byte>(x));
  }
  return out;
}

void test_kv() {
  using tier::state::Bytes;
  tier::state::MemStore base;
  tier::state::WriteSet w;
  for (int i = 0; i < 10; ++i) {
    w[b({'k', i})] = b({i});
  }
  w[b({'z', 1})] = b({1});
  base.apply(w);
  const Bytes pk = b({'k'});
  const ByteSpan pfx(pk.data(), pk.size());
  check(base.scan(pfx, {}, 100).size() == 10, "prefix scan sees only its prefix");
  const Bytes from = b({'k', 7});
  const auto tail = base.scan(pfx, ByteSpan(from.data(), from.size()), 100);
  check(tail.size() == 3 && tail[0].key == from, "scan from a key, inclusive");
  check(base.scan(pfx, {}, 4).size() == 4, "scan honours the limit");

  tier::state::Overlay ov(base);
  const Bytes k3 = b({'k', 3});
  const Bytes k4 = b({'k', 4});
  const Bytes k20 = b({'k', 20});
  const Bytes v9 = b({9});
  ov.erase(ByteSpan(k3.data(), k3.size()));
  ov.put(ByteSpan(k4.data(), k4.size()), ByteSpan(v9.data(), v9.size()));
  ov.put(ByteSpan(k20.data(), k20.size()), ByteSpan(v9.data(), v9.size()));
  check(!ov.get(ByteSpan(k3.data(), k3.size())), "overlay hides an erased key");
  check(ov.get(ByteSpan(k4.data(), k4.size())) == v9, "overlay reads its own put");
  check(base.get(ByteSpan(k4.data(), k4.size())) == b({4}),
        "the base is untouched until applied");
  const auto all = ov.scan(pfx, {}, 100);
  check(all.size() == 10, "scan merges puts and erases (10 - 1 + 1)");
  bool sorted = true;
  for (std::size_t i = 1; i < all.size(); ++i) {
    sorted = sorted && all[i - 1].key < all[i].key;
  }
  check(sorted, "merged scan is in key order");
  // Small pages over the merge must still walk every key exactly once.
  std::vector<Bytes> walked;
  Bytes cursor;
  for (int guard = 0; guard < 20; ++guard) {
    const auto page = ov.scan(pfx, ByteSpan(cursor.data(), cursor.size()), 3);
    for (const auto& kv : page) {
      walked.push_back(kv.key);
    }
    if (page.size() < 3) {
      break;
    }
    cursor = tier::state::key_after(
        ByteSpan(page.back().key.data(), page.back().key.size()));
  }
  check(walked.size() == all.size(), "paged scan walks every merged key once");

  base.apply(ov.take());
  check(!base.get(ByteSpan(k3.data(), k3.size())) &&
            base.get(ByteSpan(k20.data(), k20.size())) == v9,
        "applying the writes moves them into the base");

  tier::state::WriteSet a;
  a[b({1})] = b({1});
  tier::state::WriteSet c = a;
  c[b({2})] = std::nullopt;
  const auto g = tier::state::genesis_commitment(a);
  const Bytes req = b({7});
  check(tier::state::next_commitment(g, ByteSpan(req.data(), req.size()), a, {}) !=
            tier::state::next_commitment(g, ByteSpan(req.data(), req.size()), c, {}),
        "the commitment binds the exact writes");
  check(tier::state::prefix_end(ByteSpan(pk.data(), pk.size())) == b({'l'}) &&
            !tier::state::prefix_end({}),
        "prefix_end");
}

}  // namespace

int main() {
  test_kv();
  test_registry();
  test_fold_and_outputs();
  test_reject_leaves_state_unchanged();
  test_init_rejects_bad_config();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d check(s) failed\n", g_failures);
    return 1;
  }
  std::printf("all state substrate (M0) tests passed\n");
  return 0;
}
