#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#include "tier/codec/defs.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"
#include "tier/modules/multisig/multisig.hpp"
#include "tier/state/kv.hpp"
#include "tier/state/module.hpp"

// The system registry shard (docs-internal/stateful-modules-shards-design.md
// 7.1): the multisig registry and the asset registry as one module under
// one log and one ordering. Its type tag stays the multisig registry's
// (kRegistryType) and its init config stays the multisig registry's, so a log
// written before the asset registry existed replays unchanged. Requests
// and queries route by their first byte: the asset registry's ops and
// queries are 0x41.. (assets::is_asset_op / is_asset_query),
// everything else is the multisig registry's.
namespace tier::modules::system {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;
using Bytes = std::vector<Byte>;

// Signatures in both registries are checked bound to `network_id`
// (tier::codec::network_bound).
class SystemModule final : public tier::state::Module {
 public:
  explicit SystemModule(const Digest256& network_id)
      : network_id_(network_id), multisig_(network_id) {}
  [[nodiscard]] std::uint16_t type_tag() const noexcept override {
    return tier::modules::multisig::kRegistryType;
  }
  // The multisig registry's config (multisig::encode_registry_config).
  [[nodiscard]] tier::state::WriteSet init(ByteSpan config) const override;
  [[nodiscard]] tier::state::ApplyResult apply(const tier::state::StateView& state,
                                               ByteSpan request) const override;

 private:
  Digest256 network_id_;
  tier::modules::multisig::RegistryModule multisig_;
};

// A query of either registry; nullopt: malformed.
[[nodiscard]] std::optional<Bytes> answer_query(const tier::state::StateView& s,
                                                ByteSpan query);

// The transfer authority of the system shard: multisig spends
// (multisig::verify_spend) and the asset rules of the asset registry
// (mints, seizures, freezes, pauses). Reads the state each call, so it tracks
// the shard as it advances.
class SystemAuthority final : public tier::ledger::ModuleAuthority {
 public:
  using StateFn = std::function<const tier::state::StateView&()>;
  SystemAuthority(const Digest256& network_id, StateFn state,
                  tier::modules::multisig::LockLookup locks)
      : network_id_(network_id), state_(std::move(state)), locks_(std::move(locks)) {}

  [[nodiscard]] bool authorizes(const Digest256& module_id,
                                const tier::codec::TransferBody& body,
                                const Digest256& tx_hash, ByteSpan auth) const override;
  [[nodiscard]] std::optional<tier::ledger::IssuedValue> issued(
      const Digest256& module_id, const Digest256& marker) const override;
  [[nodiscard]] std::optional<Digest256> seizer() const override;
  [[nodiscard]] const char* check_assets(
      const tier::ledger::Transfer& transfer, const Digest256& tx_hash,
      const std::vector<tier::ledger::SpentInput>& inputs) const override;

 private:
  Digest256 network_id_;
  StateFn state_;
  tier::modules::multisig::LockLookup locks_;
};

}  // namespace tier::modules::system
