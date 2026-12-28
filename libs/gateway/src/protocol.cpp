#include "tier/gateway/protocol.hpp"

#include <type_traits>

#include "tier/codec/decoder.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"

namespace tier::gateway {
namespace {

using tier::codec::Decoder;
using tier::codec::Encoder;

void put_type(Encoder& e, MsgType t) { e.u8(static_cast<std::uint8_t>(t)); }

}  // namespace

tier::crypto::Digest256 auth_digest(const Nonce& nonce) {
  return tier::codec::tagged_hash(kAuthDomain, ByteSpan(nonce.data(), nonce.size()));
}

std::vector<Byte> encode(const Message& m) {
  Encoder e;
  std::visit(
      [&e](const auto& msg) {
        using T = std::decay_t<decltype(msg)>;
        if constexpr (std::is_same_v<T, Hello>) {
          put_type(e, MsgType::kHello);
          e.fixed(msg.pubkey);
        } else if constexpr (std::is_same_v<T, Challenge>) {
          put_type(e, MsgType::kChallenge);
          e.fixed(msg.nonce);
        } else if constexpr (std::is_same_v<T, Auth>) {
          put_type(e, MsgType::kAuth);
          e.fixed(msg.sig);
        } else if constexpr (std::is_same_v<T, AuthOk>) {
          put_type(e, MsgType::kAuthOk);
        } else if constexpr (std::is_same_v<T, Register>) {
          put_type(e, MsgType::kRegister);
          e.bytes_u32(msg.record);
        } else if constexpr (std::is_same_v<T, SendSealed>) {
          put_type(e, MsgType::kSendSealed);
          e.fixed(msg.recipient);
          e.bytes_u32(msg.sealed);
        } else if constexpr (std::is_same_v<T, Subscribe>) {
          put_type(e, MsgType::kSubscribe);
        } else if constexpr (std::is_same_v<T, Deliver>) {
          put_type(e, MsgType::kDeliver);
          e.fixed(msg.id);
          e.bytes_u32(msg.sealed);
        } else if constexpr (std::is_same_v<T, Ack>) {
          put_type(e, MsgType::kAck);
          e.fixed(msg.id);
        } else if constexpr (std::is_same_v<T, SubmitTransfer>) {
          put_type(e, MsgType::kSubmitTransfer);
          e.bytes_u32(msg.transfer);
        } else if constexpr (std::is_same_v<T, SubmitShardEnvelope>) {
          put_type(e, MsgType::kSubmitShardEnvelope);
          e.bytes_u32(msg.frame);
        } else if constexpr (std::is_same_v<T, SubmitResult>) {
          put_type(e, MsgType::kSubmitResult);
          e.boolean(msg.ok);
          e.bytes_u32(msg.detail);
        } else if constexpr (std::is_same_v<T, Error>) {
          put_type(e, MsgType::kError);
          e.u16(msg.code);
          e.bytes_u16(ByteSpan(reinterpret_cast<const Byte*>(msg.message.data()),
                               msg.message.size()));
        } else if constexpr (std::is_same_v<T, Lookup>) {
          put_type(e, MsgType::kLookup);
          e.fixed(msg.pubkey);
        } else if constexpr (std::is_same_v<T, LookupResult>) {
          put_type(e, MsgType::kLookupResult);
          e.fixed(msg.pubkey);
          e.boolean(msg.found);
          e.bytes_u32(msg.record);
        } else if constexpr (std::is_same_v<T, NodeInfo>) {
          put_type(e, MsgType::kNodeInfo);
          e.fixed(msg.node_id);
        } else if constexpr (std::is_same_v<T, Delegate>) {
          put_type(e, MsgType::kDelegate);
          e.bytes_u32(msg.credential);
        } else if constexpr (std::is_same_v<T, ModuleQuery>) {
          put_type(e, MsgType::kModuleQuery);
          e.fixed(msg.mda);
          e.bytes_u32(msg.query);
        } else if constexpr (std::is_same_v<T, ModuleState>) {
          put_type(e, MsgType::kModuleState);
          e.fixed(msg.mda);
          e.boolean(msg.ok);
          e.u64(msg.seq);
          e.bytes_u32(msg.state);
          e.bytes_u32(msg.query);
        } else if constexpr (std::is_same_v<T, KeeperRequest>) {
          put_type(e, MsgType::kKeeperRequest);
          e.u32(msg.tag);
          e.u8(msg.op);
          e.u8(msg.replica);
          e.bytes_u32(msg.body);
        } else if constexpr (std::is_same_v<T, KeeperReply>) {
          put_type(e, MsgType::kKeeperReply);
          e.u32(msg.tag);
          e.u8(msg.op);
          e.boolean(msg.ok);
          e.u8(msg.replica);
          e.u8(msg.replicas);
          e.bytes_u32(msg.data);
        }
      },
      m);
  return e.take();
}

std::optional<Message> decode(ByteSpan input) {
  try {
    Decoder d(input);
    const auto type = static_cast<MsgType>(d.u8());
    Message out;
    switch (type) {
      case MsgType::kHello: {
        Hello h;
        h.pubkey = d.fixed<32>();
        out = h;
        break;
      }
      case MsgType::kChallenge: {
        Challenge c;
        c.nonce = d.fixed<32>();
        out = c;
        break;
      }
      case MsgType::kAuth: {
        Auth a;
        a.sig = d.fixed<64>();
        out = a;
        break;
      }
      case MsgType::kAuthOk:
        out = AuthOk{};
        break;
      case MsgType::kRegister: {
        Register r;
        r.record = d.bytes_u32(kMaxBlob);
        out = r;
        break;
      }
      case MsgType::kSendSealed: {
        SendSealed s;
        s.recipient = d.fixed<32>();
        s.sealed = d.bytes_u32(kMaxBlob);
        out = s;
        break;
      }
      case MsgType::kSubscribe:
        out = Subscribe{};
        break;
      case MsgType::kDeliver: {
        Deliver dl;
        dl.id = d.fixed<kMsgIdLen>();
        dl.sealed = d.bytes_u32(kMaxBlob);
        out = dl;
        break;
      }
      case MsgType::kAck: {
        Ack a;
        a.id = d.fixed<kMsgIdLen>();
        out = a;
        break;
      }
      case MsgType::kSubmitTransfer: {
        SubmitTransfer s;
        s.transfer = d.bytes_u32(kMaxBlob);
        out = s;
        break;
      }
      case MsgType::kSubmitShardEnvelope: {
        SubmitShardEnvelope s;
        s.frame = d.bytes_u32(kMaxBlob);
        out = s;
        break;
      }
      case MsgType::kSubmitResult: {
        SubmitResult s;
        s.ok = d.boolean();
        s.detail = d.bytes_u32(kMaxBlob);
        out = s;
        break;
      }
      case MsgType::kError: {
        Error e;
        e.code = d.u16();
        const auto msg = d.bytes_u16(kMaxBlob);
        e.message.assign(msg.begin(), msg.end());
        out = e;
        break;
      }
      case MsgType::kLookup: {
        Lookup l;
        l.pubkey = d.fixed<32>();
        out = l;
        break;
      }
      case MsgType::kLookupResult: {
        LookupResult r;
        r.pubkey = d.fixed<32>();
        r.found = d.boolean();
        r.record = d.bytes_u32(kMaxBlob);
        out = r;
        break;
      }
      case MsgType::kNodeInfo: {
        NodeInfo n;
        n.node_id = d.fixed<32>();
        out = n;
        break;
      }
      case MsgType::kDelegate: {
        Delegate g;
        g.credential = d.bytes_u32(kMaxBlob);
        out = g;
        break;
      }
      case MsgType::kModuleQuery: {
        ModuleQuery q;
        q.mda = d.fixed<32>();
        q.query = d.bytes_u32(kMaxBlob);
        out = q;
        break;
      }
      case MsgType::kModuleState: {
        ModuleState s;
        s.mda = d.fixed<32>();
        s.ok = d.boolean();
        s.seq = d.u64();
        s.state = d.bytes_u32(kMaxBlob);
        s.query = d.bytes_u32(kMaxBlob);
        out = s;
        break;
      }
      case MsgType::kKeeperRequest: {
        KeeperRequest r;
        r.tag = d.u32();
        r.op = d.u8();
        if (r.op < kKeeperPut || r.op > kKeeperAck) {
          return std::nullopt;
        }
        r.replica = d.u8();
        r.body = d.bytes_u32(kMaxBlob);
        out = r;
        break;
      }
      case MsgType::kKeeperReply: {
        KeeperReply r;
        r.tag = d.u32();
        r.op = d.u8();
        r.ok = d.boolean();
        r.replica = d.u8();
        r.replicas = d.u8();
        r.data = d.bytes_u32(kMaxBlob);
        out = r;
        break;
      }
      default:
        return std::nullopt;  // unknown type tag
    }
    d.expect_end();  // reject trailing bytes
    return out;
  } catch (const tier::codec::CodecError&) {
    return std::nullopt;
  }
}

}  // namespace tier::gateway
