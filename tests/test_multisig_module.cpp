// M1: the foundation multisig module (libs/modules/multisig) in isolation, as a
// pure transition over the libs/state fold - no consensus. Covers threshold
// collection, the authorize-spend output, duplicate/unknown/bad-signature
// rejects, the replay guard on an already-authorized spend, independent
// concurrent proposals, 1-of-1, and malformed config.
#include <array>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "tier/codec/defs.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/instance.hpp"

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
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using tier::crypto::NodeIdentity;
using tier::state::ApplyResult;
using tier::state::Instance;
namespace ms = tier::modules::multisig;

Digest256 tx_filled(Byte b) {
  Digest256 h{};
  h.fill(b);
  return h;
}

struct Signers {
  std::vector<NodeIdentity> ids;
  std::vector<Ed25519PublicKey> pubs;
};

Signers make_signers(std::size_t n) {
  Signers s;
  for (std::size_t i = 0; i < n; ++i) {
    s.ids.push_back(NodeIdentity::generate());
    s.pubs.push_back(s.ids.back().public_key());
  }
  return s;
}

// An approve request where member `signer_idx` signs tx but it is submitted
// under `claim_idx` (usually equal; differ to forge a bad signature).
std::vector<Byte> approve_req(const Signers& s, const Digest256& tx,
                              std::uint16_t signer_idx,
                              std::uint16_t claim_idx) {
  const std::vector<Byte> sig =
      s.ids[signer_idx].signer().sign(ByteSpan(tx.data(), tx.size()));
  return ms::encode_approve(tx, claim_idx,
                            ByteSpan(sig.data(), sig.size()));
}

std::vector<Byte> approve_req(const Signers& s, const Digest256& tx,
                              std::uint16_t idx) {
  return approve_req(s, tx, idx, idx);
}

void test_two_of_three() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, ms::encode_config(2, s.pubs));
  const Digest256 tx = tx_filled(0xAB);

  ApplyResult a0 = inst.submit(approve_req(s, tx, 0));
  check(a0.ok && a0.outputs.empty(), "first approval accepted, no output");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 1 && st->pending[0].approvers.size() == 1,
          "one pending proposal with one approver");
    check(st && st->authorized.empty(), "nothing authorized yet");
  }

  ApplyResult dup = inst.submit(approve_req(s, tx, 0));
  check(!dup.ok, "duplicate approval by same member rejected");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 1 && st->pending[0].approvers.size() == 1,
          "duplicate left state unchanged");
  }

  ApplyResult a1 = inst.submit(approve_req(s, tx, 1));
  check(a1.ok && a1.outputs.size() == 1, "threshold reached emits one output");
  check(a1.outputs[0].type == ms::kOutputAuthorizeSpend, "output is authorize-spend");
  {
    auto got = ms::decode_authorize_spend(
        ByteSpan(a1.outputs[0].payload.data(), a1.outputs[0].payload.size()));
    check(got && *got == tx, "output payload carries the authorized tx_hash");
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.empty(), "proposal cleared after authorization");
    check(st && st->authorized.size() == 1 && st->authorized[0] == tx,
          "tx recorded as authorized");
  }

  ApplyResult replay = inst.submit(approve_req(s, tx, 2));
  check(!replay.ok, "approval of an already-authorized spend rejected");
}

void test_bad_and_unknown() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, ms::encode_config(2, s.pubs));
  const Digest256 tx = tx_filled(0x11);

  // member 1 signs, but the request claims member 0 -> signature check fails.
  ApplyResult forged = inst.submit(approve_req(s, tx, 1, 0));
  check(!forged.ok, "signature by the wrong member rejected");

  // member index past the member list.
  ApplyResult unknown = inst.submit(approve_req(s, tx, 0, 7));
  check(!unknown.ok, "unknown member index rejected");

  auto st = ms::decode_state(inst.state());
  check(st && st->pending.empty() && st->authorized.empty(),
        "no proposal opened by a rejected approval");
}

void test_concurrent_proposals() {
  Signers s = make_signers(3);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, ms::encode_config(2, s.pubs));
  const Digest256 ta = tx_filled(0x01);
  const Digest256 tb = tx_filled(0x02);

  check(inst.submit(approve_req(s, ta, 0)).ok, "ta approval 0");
  check(inst.submit(approve_req(s, tb, 1)).ok, "tb approval 1");
  {
    auto st = ms::decode_state(inst.state());
    check(st && st->pending.size() == 2, "two independent proposals open");
  }
  ApplyResult fa = inst.submit(approve_req(s, ta, 2));
  check(fa.ok && fa.outputs.size() == 1, "ta reaches threshold independently");
  ApplyResult fb = inst.submit(approve_req(s, tb, 0));
  check(fb.ok && fb.outputs.size() == 1, "tb reaches threshold independently");
  auto st = ms::decode_state(inst.state());
  check(st && st->pending.empty() && st->authorized.size() == 2,
        "both authorized, none pending");
}

void test_one_of_one() {
  Signers s = make_signers(1);
  ms::MultisigModule mod;
  Instance inst = Instance::create(mod, ms::encode_config(1, s.pubs));
  const Digest256 tx = tx_filled(0x42);
  ApplyResult a = inst.submit(approve_req(s, tx, 0));
  check(a.ok && a.outputs.size() == 1, "1-of-1 authorizes on first approval");
}

void test_bad_config() {
  Signers s = make_signers(2);
  ms::MultisigModule mod;
  auto throws = [&](std::uint16_t t, const std::vector<Ed25519PublicKey>& m) {
    try {
      (void)Instance::create(mod, ms::encode_config(t, m));
      return false;
    } catch (const tier::codec::CodecError&) {
      return true;
    }
  };
  check(throws(0, s.pubs), "threshold 0 rejected");
  check(throws(3, s.pubs), "threshold > n rejected");
  check(throws(1, {}), "empty member set rejected");
}

}  // namespace

int main() {
  test_two_of_three();
  test_bad_and_unknown();
  test_concurrent_proposals();
  test_one_of_one();
  test_bad_config();
  if (g_failures != 0) {
    std::fprintf(stderr, "%d check(s) failed\n", g_failures);
    return 1;
  }
  std::printf("all multisig module (M1) tests passed\n");
  return 0;
}
