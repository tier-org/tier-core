#include "tier/modules/system/system.hpp"

#include "tier/modules/assets/assets.hpp"

namespace tier::modules::system {
namespace {

namespace assets = tier::modules::assets;
namespace ms = tier::modules::multisig;

}  // namespace

tier::state::WriteSet SystemModule::init(ByteSpan config) const {
  return multisig_.init(config);
}

tier::state::ApplyResult SystemModule::apply(const tier::state::StateView& state,
                                             ByteSpan request) const {
  if (!request.empty() && assets::is_asset_op(request[0])) {
    return assets::apply(network_id_, state, request);
  }
  return multisig_.apply(state, request);
}

std::optional<Bytes> answer_query(const tier::state::StateView& s, ByteSpan query) {
  if (!query.empty() && assets::is_asset_query(query[0])) {
    return assets::answer_query(s, query);
  }
  return ms::answer_query(s, query);
}

bool SystemAuthority::authorizes(const Digest256& module_id,
                                 const tier::codec::TransferBody& body,
                                 const Digest256& tx_hash, ByteSpan auth) const {
  if (module_id == assets::assets_id()) {
    return assets::verify_spend(network_id_, state_(), body, tx_hash, auth);
  }
  return ms::verify_spend(network_id_, state_(), locks_, module_id, body, tx_hash, auth);
}

std::optional<tier::ledger::IssuedValue> SystemAuthority::issued(
    const Digest256& module_id, const Digest256& marker) const {
  return assets::issued(state_(), module_id, marker);
}

std::optional<Digest256> SystemAuthority::seizer() const { return assets::assets_id(); }

const char* SystemAuthority::check_assets(
    const tier::ledger::Transfer& transfer, const Digest256& /*tx_hash*/,
    const std::vector<tier::ledger::SpentInput>& inputs) const {
  return assets::check_assets(state_(), transfer, inputs);
}

}  // namespace tier::modules::system
