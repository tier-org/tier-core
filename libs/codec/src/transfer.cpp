#include "tier/codec/transfer.hpp"

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"

namespace tier::codec {
namespace {

[[nodiscard]] bool coin_ids_unique(const std::vector<InputRef>& inputs) {
  for (std::size_t i = 0; i < inputs.size(); ++i) {
    for (std::size_t j = i + 1; j < inputs.size(); ++j) {
      if (inputs[i].coin_id == inputs[j].coin_id) {
        return false;
      }
    }
  }
  return true;
}

void encode_input_ref(Encoder& e, const InputRef& in) {
  e.fixed(in.coin_id);
  e.fixed(in.owner_pub);
  e.u8(static_cast<std::uint8_t>(in.source));
  switch (in.source) {
    case InputSource::genesis:
      e.u16(in.genesis_index);
      break;
    case InputSource::transaction:
      e.fixed(in.parent_tx_hash);
      e.u16(in.output_index);
      break;
    case InputSource::marker:
      e.fixed(in.module_id);
      e.fixed(in.marker);
      break;
  }
}

InputRef decode_input_ref(Decoder& d) {
  InputRef in;
  in.coin_id = d.fixed<tier::crypto::kDigest256Size>();
  in.owner_pub = d.fixed<tier::crypto::kEd25519PublicKeySize>();
  const std::uint8_t tag = d.u8();
  switch (tag) {
    case static_cast<std::uint8_t>(InputSource::genesis):
      in.source = InputSource::genesis;
      in.genesis_index = d.u16();
      break;
    case static_cast<std::uint8_t>(InputSource::transaction):
      in.source = InputSource::transaction;
      in.parent_tx_hash = d.fixed<tier::crypto::kDigest256Size>();
      in.output_index = d.u16();
      break;
    case static_cast<std::uint8_t>(InputSource::marker):
      in.source = InputSource::marker;
      in.module_id = d.fixed<tier::crypto::kDigest256Size>();
      in.marker = d.fixed<tier::crypto::kDigest256Size>();
      break;
    default:
      throw CodecError("transfer: unknown input source tag");
  }
  return in;
}

void encode_output(Encoder& e, const Output& out) {
  encode_owner(e, out.owner);
  e.fixed(out.asset_id);
  e.u64(out.amount);
}

Output decode_output(Decoder& d) {
  Output out;
  out.owner = decode_owner(d);
  out.asset_id = d.fixed<tier::crypto::kDigest256Size>();
  out.amount = d.u64();
  if (out.amount == 0) {
    throw CodecError("transfer: output amount must be > 0");
  }
  return out;
}

}  // namespace

std::vector<Byte> encode_transfer_body(const TransferBody& body) {
  if (body.inputs.empty() || body.inputs.size() > kMaxTransferInputs) {
    throw CodecError("transfer: input count out of range");
  }
  if (body.outputs.empty() || body.outputs.size() > kMaxTransferOutputs) {
    throw CodecError("transfer: output count out of range");
  }
  if (!coin_ids_unique(body.inputs)) {
    throw CodecError("transfer: duplicate input coin_id");
  }
  Encoder e;
  e.u8(kTransferFormat);
  e.fixed(body.network_id);
  e.fixed(body.committee_hash);
  e.count_u8(body.inputs.size());
  for (const auto& in : body.inputs) {
    encode_input_ref(e, in);
  }
  e.count_u8(body.outputs.size());
  for (const auto& out : body.outputs) {
    if (out.amount == 0) {
      throw CodecError("transfer: output amount must be > 0");
    }
    encode_output(e, out);
  }
  e.u64(body.fee);
  e.fixed(body.memo_hash);
  return e.take();
}

std::optional<TransferBody> decode_transfer_body(ByteSpan input) {
  try {
    Decoder d(input);
    if (d.u8() != kTransferFormat) {
      return std::nullopt;
    }
    TransferBody body;
    body.network_id = d.fixed<tier::crypto::kDigest256Size>();
    body.committee_hash = d.fixed<tier::crypto::kDigest256Size>();

    const std::size_t n_in = d.count_u8(kMaxTransferInputs);
    if (n_in == 0) {
      return std::nullopt;
    }
    body.inputs.reserve(n_in);
    for (std::size_t i = 0; i < n_in; ++i) {
      body.inputs.push_back(decode_input_ref(d));
    }
    if (!coin_ids_unique(body.inputs)) {
      return std::nullopt;
    }

    const std::size_t n_out = d.count_u8(kMaxTransferOutputs);
    if (n_out == 0) {
      return std::nullopt;
    }
    body.outputs.reserve(n_out);
    for (std::size_t i = 0; i < n_out; ++i) {
      body.outputs.push_back(decode_output(d));
    }

    body.fee = d.u64();
    body.memo_hash = d.fixed<tier::crypto::kDigest256Size>();
    d.expect_end();
    return body;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

tier::crypto::Digest256 transfer_tx_hash(const TransferBody& body) {
  return tagged_hash(kTransferDomain, encode_transfer_body(body));
}

}  // namespace tier::codec
