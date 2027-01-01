#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/crypto/primitives.hpp"

// Keepers (docs-internal/multisig-v2-design.md, section 4): storage the network
// offers on demand. A keeper is a validator of the committee that announces the
// keeper role. A record is kept by the kReplicas keepers ranked highest for its
// recipient (rendezvous hashing over the keeper set), so anyone who knows the
// keeper set finds them without asking anyone; with fewer keepers than that,
// every keeper keeps everything. Records are signed objects (a certified
// transfer, a sealed message, a signed proposal): a keeper can lose one but not
// forge one, so readers ask more than one keeper.
//
// Record types: a message (sealed for its recipient), utxo (a certified
// transfer paying the recipient - what the recipient needs to spend those
// coins; kept until they are spent), proposal (multisig coordination), and
// genesis (a genesis coin of a multisig, made by the keepers themselves). Who
// pays for storage is recorded (`payer`); the price is 0 for now.
namespace tier::keeper {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using Bytes = std::vector<Byte>;
using Signature = std::array<Byte, tier::crypto::kEd25519SignatureSize>;

enum class RecordType : std::uint8_t {
  message = 1,
  utxo = 2,
  proposal = 3,
  genesis = 4,
};

// Keepers per record.
inline constexpr std::size_t kReplicas = 7;
// The largest record payload (a sealed message / one certified transfer).
inline constexpr std::size_t kMaxRecordData = 60000;
// How long a message / proposal is kept at most (it may ask for less).
inline constexpr std::uint64_t kMaxTtl = std::uint64_t{30} * 24 * 3600;
// A signed read / delete is valid this long around its timestamp.
inline constexpr std::uint64_t kAccessWindow = 600;

struct Record {
  RecordType type = RecordType::message;
  Digest256 recipient{};  // an owner id: sha256(pubkey) or a multisig's MDA
  std::uint64_t expires = 0;  // unix seconds; 0 = until its coins are spent / acked
  Digest256 payer{};          // who pays for keeping it (zero: free)
  Bytes data;
};
// Why a client's record has an expiry keepers do not take ("" when they do): a
// message / proposal must expire within kMaxTtl from `now`; a utxo record is
// kept until its coins are spent, never on a clock (expires 0).
[[nodiscard]] const char* expiry_error(const Record& r, std::uint64_t now);
// The id: what a record is, not how long it is kept or who pays.
[[nodiscard]] Digest256 record_id(const Record& r);
[[nodiscard]] Bytes encode_record(const Record& r);
[[nodiscard]] std::optional<Record> decode_record(ByteSpan b);

// The keepers of `recipient`: the kReplicas (or all) of `keepers` ranked
// highest by tagged_hash(keeper || recipient), highest first.
[[nodiscard]] std::vector<Ed25519PublicKey> responsible(
    const std::vector<Ed25519PublicKey>& keepers, const Digest256& recipient,
    std::size_t replicas = kReplicas);

// A certified transfer without its witnesses and input proofs:
// [0xB1][body:bytes_u32][certificate:bytes_u32] - what a utxo record holds and
// what a recipient spends the coins with (the body and the certificate are the
// input proof).
inline constexpr Byte kBareCommitTag = 0xB1;
struct BareCommit {
  tier::codec::TransferBody body;
  tier::codec::Certificate cert;
};
[[nodiscard]] Bytes encode_bare_commit(const tier::codec::TransferBody& body,
                                       const tier::codec::Certificate& cert);
[[nodiscard]] std::optional<BareCommit> decode_bare_commit(ByteSpan b);

// A genesis record's data: the genesis output index.
[[nodiscard]] Bytes encode_genesis_data(std::uint16_t index);
[[nodiscard]] std::optional<std::uint16_t> decode_genesis_data(ByteSpan b);

// ---- Signed access (read, delete) ----------------------------------------
//
// Only the recipient reads its records: the key whose sha256 is the recipient,
// or a current member of the multisig the recipient is. Only the recipient's
// own key deletes them: a multisig's records go when their coins are spent or
// they expire, so one member (a stolen key) cannot wipe them.

inline constexpr std::uint8_t kAccessGet = 1;
inline constexpr std::uint8_t kAccessAck = 2;

struct Access {
  std::uint8_t op = kAccessGet;
  Digest256 recipient{};
  std::uint64_t from = 0;      // get: records after this keeper sequence number
  std::vector<Digest256> ids;  // ack: records to delete
  std::uint64_t ts = 0;        // unix seconds
  Ed25519PublicKey key{};
  Signature sig{};
};
// The digest covers the network name, so an access signed for one network is
// refused on another. (The name, not the genesis network_id: a messenger
// client signs access without holding a genesis.)
[[nodiscard]] Digest256 access_digest(std::string_view network, const Access& a);
[[nodiscard]] Access sign_access(std::string_view network, Access a,
                                 const tier::crypto::NodeIdentity& id);
[[nodiscard]] Bytes encode_access(const Access& a);
// Decodes and checks the signature for `network` (not who may read: the
// keeper's job).
[[nodiscard]] std::optional<Access> decode_access(std::string_view network, ByteSpan b);
// A deletion proof that is a signed ack, for `network`, of record `id` under
// `recipient`; std::nullopt otherwise. Not checked: whether the signing key
// may act for the recipient (the keeper's job), nor the access window (an ack
// deletes only what it names, so an old one proves as much as a fresh one).
[[nodiscard]] std::optional<Access> ack_proof(std::string_view network, ByteSpan proof,
                                              const Digest256& id, const Digest256& recipient);

// A page of a recipient's records from one keeper.
struct Page {
  std::uint64_t next = 0;  // pass as `from` to continue
  bool more = false;
  std::vector<Record> records;
};
// The bytes one page may hold (one peer frame).
inline constexpr std::size_t kMaxPageBytes = std::size_t{56} * 1024;
[[nodiscard]] Bytes encode_page(const Page& p);
[[nodiscard]] std::optional<Page> decode_page(ByteSpan b);

// ---- Keeper peer messages (ControlType::keeper_message payload) ----------
//
// [kind:1][nonce:8][body]. Replies carry the request's nonce.
enum class Kind : std::uint8_t {
  kPut = 1,       // body: record                 -> kResult
  kGet = 2,       // body: access (get)           -> kPage
  kAck = 3,       // body: access (ack)           -> kResult
  kResult = 4,    // body: [ok:1][text]
  kPage = 5,      // body: [ok:1] page | text
  kSync = 6,      // body: [from:8] (keeper to keeper) -> kChanges
  kChanges = 7,   // body: changes page
};

// One change in a keeper's log, for keeper-to-keeper sync: a stored record or
// a deleted one. A deletion travels with its proof, so a keeper never deletes
// on another keeper's word: the recipient's signed ack naming the record (an
// encoded Access, op kAccessAck), or a certified transfer spending its coins
// (a bare commit, see kBareCommitTag). A deletion with no proof (an expiry,
// which every keeper does by its own clock) is not synced.
inline constexpr std::uint32_t kNoProof = 0xFFFFFFFF;
struct Change {
  std::uint64_t seq = 0;
  bool deleted = false;
  Record record;           // when stored
  Digest256 id{};          // when deleted
  Digest256 recipient{};   // when deleted
  std::uint32_t proof = kNoProof;  // when deleted: an index into Changes::proofs
};
struct Changes {
  std::uint64_t next = 0;
  bool more = false;
  std::vector<Change> changes;
  std::vector<Bytes> proofs;  // each once, however many deletions it proves
};
[[nodiscard]] Bytes encode_changes(const Changes& c);
[[nodiscard]] std::optional<Changes> decode_changes(ByteSpan b);

[[nodiscard]] Bytes frame(Kind kind, std::uint64_t nonce, ByteSpan body);
struct Frame {
  Kind kind = Kind::kPut;
  std::uint64_t nonce = 0;
  Bytes body;
};
// `payload` is the whole keeper_message, its ControlType byte included.
[[nodiscard]] std::optional<Frame> parse_frame(ByteSpan payload);

[[nodiscard]] Bytes encode_result(bool ok, const std::string& text);
struct Result {
  bool ok = false;
  std::string text;
};
[[nodiscard]] std::optional<Result> decode_result(ByteSpan b);

}  // namespace tier::keeper
