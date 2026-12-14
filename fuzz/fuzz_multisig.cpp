#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/module.hpp"

namespace {

namespace ms = tier::modules::multisig;

// A valid instance state and a well-formed (if signature-invalid) request, built
// once, so the fuzzer can drive apply() with fuzzed bytes on either side.
const std::vector<std::uint8_t>& valid_state() {
  static const std::vector<std::uint8_t> s = [] {
    const ms::MultisigModule module;
    const std::vector<tier::crypto::Ed25519PublicKey> members(
        1, tier::crypto::Ed25519PublicKey{});
    const tier::crypto::Digest256 salt{};
    return module.init(tier::codec::ByteSpan(
        ms::encode_config(1, members, salt)));  // threshold 1 of 1
  }();
  return s;
}

const std::vector<std::uint8_t>& valid_request() {
  static const std::vector<std::uint8_t> r = [] {
    const tier::crypto::Digest256 tx{};
    const std::vector<std::uint8_t> sig(tier::crypto::kEd25519SignatureSize, 0);
    return ms::encode_spend_approve(tx, 0,
                                    tier::codec::ByteSpan(sig.data(), sig.size()));
  }();
  return r;
}

// A well-formed set-config request (signature-invalid) so the fuzzer also
// exercises the set-config decode/digest path, not only spend.
const std::vector<std::uint8_t>& valid_setcfg_request() {
  static const std::vector<std::uint8_t> r = [] {
    const std::vector<tier::crypto::Ed25519PublicKey> members(
        1, tier::crypto::Ed25519PublicKey{});
    const std::vector<std::uint8_t> payload =
        ms::encode_set_config_payload(0, 1, members);
    const std::vector<std::uint8_t> sig(tier::crypto::kEd25519SignatureSize, 0);
    return ms::encode_set_config_approve(
        tier::codec::ByteSpan(payload.data(), payload.size()), 0,
        tier::codec::ByteSpan(sig.data(), sig.size()));
  }();
  return r;
}

}  // namespace

// The multisig module decodes its request (client-controlled) and its state
// inside apply(); the helpers decode serialized state and output payloads. None
// may crash or read out of bounds on any input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
  const std::span<const std::uint8_t> in(data, size);
  (void)ms::decode_state(in);
  (void)ms::decode_authorize_spend(in);

  const ms::MultisigModule module;
  // Fuzzed request against a valid state (the primary untrusted path).
  (void)module.apply(
      tier::codec::ByteSpan(valid_state().data(), valid_state().size()), in);
  // Fuzzed state against a valid request.
  (void)module.apply(
      in, tier::codec::ByteSpan(valid_request().data(), valid_request().size()));
  // Fuzzed state against a valid set-config request.
  (void)module.apply(in, tier::codec::ByteSpan(valid_setcfg_request().data(),
                                               valid_setcfg_request().size()));
  return 0;
}
