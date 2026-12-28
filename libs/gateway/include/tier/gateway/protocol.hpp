#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "tier/crypto/primitives.hpp"

// Client<->tierd gateway protocol (libs/gateway): the wire messages a thin
// client (wallet/messenger) exchanges with its local tierd over the client
// socket. This library is PURE codec - message types and their canonical
// encode/decode only; the socket transport, session state and routing live in
// tierd (apps/node) and the client (apps/tier).
//
// Trust model: tierd never holds a client's private key. The client proves key
// possession once (Hello -> Challenge -> Auth over auth_digest(challenge)), then every
// artifact it puts into the network (a registration record, a sealed message, a
// signed transfer, a shard envelope) is a pre-signed/pre-sealed blob that the
// gateway carries verbatim. So those payloads are opaque bytes here: their inner
// formats belong to other layers (membership, msg, ledger, multisig) and can
// evolve without changing this protocol.
//
// Framing: each message is [type:u8][body]. The transport is responsible for
// delimiting messages (e.g. a length prefix per frame); this codec encodes and
// decodes exactly one message.
namespace tier::gateway {

using tier::crypto::Byte;
using tier::crypto::ByteSpan;

enum class MsgType : std::uint8_t {
  kHello = 1,                // client -> node: open, carry the client pubkey
  kChallenge = 2,            // node -> client: random nonce to sign
  kAuth = 3,                 // client -> node: signature over the challenge
  kAuthOk = 4,               // node -> client: session authenticated
  kRegister = 5,             // client -> node: a client-signed presence record
  kSendSealed = 6,           // client -> node: a sealed message for a recipient
  kSubscribe = 7,            // client -> node: start the delivery stream
  kDeliver = 8,              // node -> client: a sealed message (push)
  kAck = 9,                  // client -> node: delivered, dequeue it
  kSubmitTransfer = 10,      // client -> node: submit a signed transfer
  kSubmitShardEnvelope = 11, // client -> node: forward a shard kSubmit frame
  kSubmitResult = 12,        // node -> client: outcome of a submit
  kError = 13,               // node -> client: a refusal / failure
  kLookup = 14,              // client -> node: fetch a client's published record
  kLookupResult = 15,        // node -> client: the record, if the node knows it
  kNodeInfo = 16,            // node -> client: this node's device id (after AuthOk)
  kDelegate = 17,            // client -> node: authorize the node to enroll us
  kModuleQuery = 18,         // client -> node: current state of a module (MDA)
  kModuleState = 19,         // node -> client: that state, agreed by > f members
  kKeeperRequest = 20,       // client -> node: store / read / delete keeper records
  kKeeperReply = 21,         // node -> client: the answer to a KeeperRequest
};

inline constexpr std::size_t kMsgIdLen = 16;
// Upper bound on any carried blob, so a malformed/hostile frame cannot force a
// huge allocation. Transfers and sealed messages are well under this.
inline constexpr std::size_t kMaxBlob = 1u << 20;  // 1 MiB

using Pubkey = std::array<Byte, 32>;
using Nonce = std::array<Byte, 32>;
using Signature = std::array<Byte, 64>;
using MsgId = std::array<Byte, kMsgIdLen>;

struct Hello {
  Pubkey pubkey{};
};
struct Challenge {
  Nonce nonce{};
};
struct Auth {
  Signature sig{};
};

// The client signs auth_digest(nonce), never the nonce itself. The wallet key
// that answers the challenge also signs transfers, whose signed hash is a bare
// 32-byte tx_hash: signing a raw 32-byte challenge would let a malicious tierd
// send a tx_hash as the "nonce" and get a valid spend signature back.
inline constexpr std::string_view kAuthDomain = "tier-gateway-auth-v1";

// tagged_hash(kAuthDomain, nonce): the 32 bytes an Auth signature covers.
[[nodiscard]] tier::crypto::Digest256 auth_digest(const Nonce& nonce);
struct AuthOk {};
struct Register {
  std::vector<Byte> record;  // opaque: an owner-signed membership/presence record
};
struct SendSealed {
  Pubkey recipient{};
  std::vector<Byte> sealed;  // opaque: an E2E-sealed message body
};
struct Subscribe {};
struct Deliver {
  MsgId id{};
  std::vector<Byte> sealed;
};
struct Ack {
  MsgId id{};
};
struct SubmitTransfer {
  std::vector<Byte> transfer;  // opaque: an encoded, signed ledger::Transfer
};
struct SubmitShardEnvelope {
  std::vector<Byte> frame;  // opaque: a shard_message/kSubmit control frame
};
struct SubmitResult {
  bool ok = false;
  std::vector<Byte> detail;  // opaque: e.g. an encoded certificate, or a reason
};
struct Error {
  std::uint16_t code = 0;
  std::string message;
};
// Ask for the record another client published with Register (its signed
// enc_keys announce), so the asker can seal to it. Keyed by identity pubkey.
struct Lookup {
  Pubkey pubkey{};
};
// Answer to Lookup. `pubkey` echoes the request so a client can match replies;
// `record` is the opaque published record when found, empty otherwise. The node
// does not vouch for it: the asker verifies the signature against `pubkey`.
struct LookupResult {
  Pubkey pubkey{};
  bool found = false;
  std::vector<Byte> record;
};

// Sent by the node right after AuthOk: its own device (peer) id, so the client
// can mint a Delegate credential bound to it. A client that does not know this
// message skips it; a node that does not send it is simply not delegated to.
struct NodeInfo {
  Pubkey node_id{};  // the node's peer id (32 bytes)
};
// A device credential (tier::msg::make_device_credential) in which the client's
// identity key authorizes this node's device id. With it the node enrolls the
// client in the network user directory, so senders on any node can find the
// client's home node. The node never gets the client's key: only this signed,
// expiring authorization, which the directory verifies against the node.
struct Delegate {
  std::vector<Byte> credential;
};

// Ask a state-module instance (by its address, MDA) a query
// (multisig::answer_query): the node sends it to the committee's shard
// replicas and answers once more than a third of the committee weight returned
// the same result (so at least one honest replica vouches for it). Results
// are small pages (multisig::kMaxQueryResult), never the whole state.
struct ModuleQuery {
  Pubkey mda{};
  std::vector<Byte> query;
};
// ok: `state` is the query result as of committed sequence `seq` (the highest
// among the agreeing replicas). !ok: `state` holds a short error text.
// `query` echoes the question, so a client matches answers to its queries.
struct ModuleState {
  Pubkey mda{};
  std::vector<Byte> query;
  bool ok = false;
  std::uint64_t seq = 0;
  std::vector<Byte> state;
};

// Keeper storage (libs/keeper): the node carries the request to the keepers
// responsible for the record's recipient. op 1 = put (body: an encoded
// keeper::Record; sent to every responsible keeper), 2 = get (body: a signed
// keeper::Access; asks responsible keeper number `replica`, so a client walks
// them one by one), 3 = ack (body: a signed keeper::Access; sent to every
// responsible keeper). `tag` is the client's own, echoed in the reply.
inline constexpr std::uint8_t kKeeperPut = 1;
inline constexpr std::uint8_t kKeeperGet = 2;
inline constexpr std::uint8_t kKeeperAck = 3;
struct KeeperRequest {
  std::uint32_t tag = 0;
  std::uint8_t op = kKeeperPut;
  std::uint8_t replica = 0;
  std::vector<Byte> body;
};
// ok: put/ack - `data` is a text ("stored by 3 of 5 keepers"); get - an
// encoded keeper::Page. !ok: `data` is a short error text. `replicas` is how
// many keepers are responsible (a get walks replica 0..replicas-1).
struct KeeperReply {
  std::uint32_t tag = 0;
  std::uint8_t op = kKeeperPut;
  bool ok = false;
  std::uint8_t replica = 0;
  std::uint8_t replicas = 0;
  std::vector<Byte> data;
};

using Message =
    std::variant<Hello, Challenge, Auth, AuthOk, Register, SendSealed, Subscribe,
                 Deliver, Ack, SubmitTransfer, SubmitShardEnvelope, SubmitResult,
                 Error, Lookup, LookupResult, NodeInfo, Delegate, ModuleQuery,
                 ModuleState, KeeperRequest, KeeperReply>;

// Encode exactly one message to its canonical bytes ([type:u8][body]).
[[nodiscard]] std::vector<Byte> encode(const Message& m);

// Decode exactly one message. nullopt if the type tag is unknown, a field is
// malformed/oversized, or there are trailing bytes (never throws on bad input).
[[nodiscard]] std::optional<Message> decode(ByteSpan input);

}  // namespace tier::gateway
