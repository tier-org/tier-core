#include "tier/modules/system/system.hpp"

#include "tier/modules/instruments/instruments.hpp"

namespace tier::modules::system {
namespace {

namespace ins = tier::modules::instruments;
namespace ms = tier::modules::multisig;

}  // namespace

tier::state::WriteSet SystemModule::init(ByteSpan config) const {
  return multisig_.init(config);
}

tier::state::ApplyResult SystemModule::apply(const tier::state::StateView& state,
                                             ByteSpan request) const {
  if (!request.empty() && ins::is_instrument_op(request[0])) {
    return ins::apply(state, request);
  }
  return multisig_.apply(state, request);
}

std::optional<Bytes> answer_query(const tier::state::StateView& s, ByteSpan query) {
  if (!query.empty() && ins::is_instrument_query(query[0])) {
    return ins::answer_query(s, query);
  }
  return ms::answer_query(s, query);
}

bool SystemAuthority::authorizes(const Digest256& module_id,
                                 const tier::codec::TransferBody& body,
                                 const Digest256& tx_hash, ByteSpan auth) const {
  if (module_id == ins::instruments_id()) {
    return ins::verify_spend(state_(), body, tx_hash, auth);
  }
  return ms::verify_spend(state_(), locks_, module_id, body, tx_hash, auth);
}

std::optional<tier::ledger::IssuedValue> SystemAuthority::issued(
    const Digest256& module_id, const Digest256& marker) const {
  return ins::issued(state_(), module_id, marker);
}

std::optional<Digest256> SystemAuthority::seizer() const { return ins::instruments_id(); }

const char* SystemAuthority::check_assets(
    const tier::ledger::Transfer& transfer, const Digest256& /*tx_hash*/,
    const std::vector<tier::ledger::SpentInput>& inputs) const {
  return ins::check_assets(state_(), transfer, inputs);
}

}  // namespace tier::modules::system
