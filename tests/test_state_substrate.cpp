// M0 of the stateful substrate (libs/state): the module contract, the hardcoded
// registry, and the pure fold over an ordered request log - all without
// consensus. A toy counter module exercises init, accept/reject, the
// reject-leaves-state-unchanged invariant, and cross-layer outputs. The real
// multisig module (M1) is tested separately; here we prove the substrate in
// isolation, as the design intends.
#include <cstdint>
#include <cstdio>
#include <memory>
#include <vector>

#include "tier/codec/decoder.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/state/instance.hpp"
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

  [[nodiscard]] std::vector<Byte> init(ByteSpan config) const override {
    Decoder d(config);
    const std::uint64_t start = d.u64();  // throws CodecError on bad config
    d.expect_end();
    return enc_u64(start);
  }

  [[nodiscard]] ApplyResult apply(ByteSpan state,
                                  ByteSpan request) const override {
    ApplyResult r;
    try {
      Decoder ds(state);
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
      r.state = enc_u64(next);
      if (cur < kThreshold && next >= kThreshold) {
        r.outputs.push_back({1, enc_u64(next)});
      }
      return r;
    } catch (const tier::codec::CodecError&) {
      return r;  // malformed input is a clean reject, never a throw
    }
  }
};

std::uint64_t counter_of(ByteSpan state) {
  Decoder d(state);
  const std::uint64_t v = d.u64();
  d.expect_end();
  return v;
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
  Instance inst = Instance::create(mod, enc_u64(0));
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
  Instance inst = Instance::create(mod, enc_u64(10));

  ApplyResult z = inst.submit(enc_u64(0));  // reject: zero increment
  check(!z.ok, "zero increment rejected");
  check(counter_of(z.state) == 10 && counter_of(inst.state()) == 10,
        "state unchanged after reject, result echoes current state");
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
    Instance::create(mod, ByteSpan(bad.data(), bad.size()));
  } catch (const tier::codec::CodecError&) {
    threw = true;
  }
  check(threw, "init throws CodecError on malformed config");
}

}  // namespace

int main() {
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
