#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "tier/codec/coin.hpp"       // Owner
#include "tier/codec/committee.hpp"  // CommitteeVersion
#include "tier/crypto/ed25519.hpp"   // Ed25519PublicKey
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/spend.hpp"    // Transfer
#include "tier/state/module.hpp"

// Foundation multisig v2 (docs-internal/multisig-v2-design.md): proposals live
// in the shard's key-value state, each with a number every signer sees, and
// the module itself holds the multisig's coins and picks them when a proposal
// executes. A signer proposes a payment (any number of outputs, appended in
// chunks), the members vote for or against, and when the threshold approves
// it the module reserves the funds and builds the transfers: up to 16 inputs
// and 16 outputs each, change back to the multisig, emitting an
// authorize-spend Output per transfer that the payment committee accepts (via
// MultisigAuthority) as the authority to spend the multisig's coins. Payments
// that commit come back as Committed reports (from the validators or anyone),
// which settle the spent coins, take in the change and incoming payments, and
// let execution continue.
//
// Mutable signer set, stable address (the Gnosis Safe model): the address
// (MDA) is derived from a random creation salt, not from the member set, so the
// signer set can change (a config proposal) while the address and the coins it
// owns stay put. Every signed request binds the instance, the config epoch, the
// member and a per-member nonce, so nothing replays.
//
// Pure and deterministic, no I/O: signature and certificate verification are
// pure functions, so they run inside apply() and fold identically on every
// shard replica.
namespace tier::modules::multisig {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;

// Registry tag (the hardcoded type_tag -> Module table). Multisig is module 1.
inline constexpr std::uint16_t kType = 0x0001;

// Output type emitted when a transfer of the multisig is authorized: payload is
// the 32-byte tx_hash.
inline constexpr std::uint16_t kOutputAuthorizeSpend = 0x0001;

// --- Limits (multisig-v2-design.md section 3) ------------------------------

inline constexpr std::size_t kSaltLen = 32;
inline constexpr std::size_t kMaxMembers = 1024;
// Outputs per Create/Append request (one request stays well inside a frame).
inline constexpr std::size_t kMaxOutputsPerRequest = 500;
// Anti-DoS quota of one member in one config epoch: open proposals it created
// and the output bytes they hold. Proposals leave the quota when they end.
inline constexpr std::uint32_t kMaxOpenPerMember = 10000;
inline constexpr std::uint64_t kMaxOpenBytesPerMember = std::uint64_t{256} << 20;
// Ended proposals stay readable for this many requests, then are pruned.
inline constexpr std::uint64_t kRetention = 1000000;
// A signed request's nonce must be fresh within this window above the
// member's lowest unused nonce (requests may arrive out of order).
inline constexpr std::uint64_t kNonceWindow = 64;
// Transfers one request may authorize; more follow on the next requests.
inline constexpr std::size_t kMaxTxPerRequest = 32;

// --- Wire: requests --------------------------------------------------------

// Request ops. Every op but kOpCommitted is signed by a member:
//   [op:1][epoch:8][member:2][nonce:8][body:bytes_u32][signature:64]
// signature = ed25519 over request_digest(mda, op, epoch, member, nonce, body).
// kOpCommitted is [op:1][transfer body:bytes_u32][certificate:bytes_u32].
inline constexpr std::uint8_t kOpCreate = 1;
inline constexpr std::uint8_t kOpAppend = 2;
inline constexpr std::uint8_t kOpOpen = 3;
inline constexpr std::uint8_t kOpVote = 4;
inline constexpr std::uint8_t kOpWithdraw = 5;
inline constexpr std::uint8_t kOpCommitted = 6;

inline constexpr char kRequestDomain[] = "tier-ms2-req";

// Proposal kinds.
inline constexpr std::uint8_t kKindSpend = 0;
inline constexpr std::uint8_t kKindConfig = 1;

// Proposal statuses.
enum class Status : std::uint8_t {
  draft = 0,      // the creator is still appending outputs
  active = 1,     // open for votes
  executing = 2,  // approved, funds reserved, transfers being authorized
  executed = 3,   // every transfer committed (config: applied)
  failed = 4,     // approved but the multisig could not pay it
  rejected = 5,   // too many against: the threshold can no longer be reached
  withdrawn = 6,  // withdrawn by its creator
  stale = 7       // the signer set changed before it was approved
};
[[nodiscard]] const char* status_name(Status s);
[[nodiscard]] bool is_open(Status s);  // draft or active

// Why a proposal failed.
enum class FailReason : std::uint8_t { none = 0, insufficient_funds = 1 };

// One payment of a spend proposal. `hint` is the recipient's public key for a
// key owner (owner.id must equal sha256(hint)): signers see a tier address and
// the payer's wallet can deliver the coin. Module owners carry no hint.
struct PayOutput {
  tier::codec::Owner owner;
  std::uint64_t amount = 0;
  std::optional<Ed25519PublicKey> hint;
};

struct SignerConfig {
  std::uint16_t threshold = 0;
  std::vector<Ed25519PublicKey> members;
};

// A genesis coin of the instance (owned by its MDA at genesis).
struct GenesisCoin {
  std::uint16_t genesis_index = 0;
  std::uint32_t asset_id = 0;
  std::uint64_t amount = 0;
};

// Instance creation config: the initial signers, the salt (the MDA seed), the
// network and the genesis coins the instance owns. What init() consumes.
[[nodiscard]] std::vector<Byte> encode_config(
    const SignerConfig& signers, const Digest256& salt,
    const Digest256& network_id, const std::vector<GenesisCoin>& coins);

// Request bodies.
struct CreateSpend {
  std::uint32_t asset_id = 0;
  Digest256 memo_hash{};
  std::vector<PayOutput> outputs;  // 1..kMaxOutputsPerRequest
  bool open = false;               // open for votes right away (creator votes yes)
};
[[nodiscard]] std::vector<Byte> encode_create_spend(const CreateSpend& c);
[[nodiscard]] std::vector<Byte> encode_create_config(const SignerConfig& next,
                                                     bool open);
[[nodiscard]] std::vector<Byte> encode_append(std::uint64_t id,
                                              const std::vector<PayOutput>& outputs);
[[nodiscard]] std::vector<Byte> encode_open(std::uint64_t id);
[[nodiscard]] std::vector<Byte> encode_vote(std::uint64_t id, bool approve,
                                            const Digest256& content_digest);
[[nodiscard]] std::vector<Byte> encode_withdraw(std::uint64_t id);

// The digest a member signs for a request, and the full signed request.
[[nodiscard]] Digest256 request_digest(const Digest256& mda, std::uint8_t op,
                                       std::uint64_t epoch, std::uint16_t member,
                                       std::uint64_t nonce, ByteSpan body);
[[nodiscard]] std::vector<Byte> encode_signed(std::uint8_t op, std::uint64_t epoch,
                                              std::uint16_t member,
                                              std::uint64_t nonce, ByteSpan body,
                                              ByteSpan signature);
// A Committed report: a transfer and the payment committee's certificate.
[[nodiscard]] std::vector<Byte> encode_committed(ByteSpan transfer_body,
                                                 ByteSpan certificate);

// The content digest votes bind: a spend's running hash over its output
// chunks in order (content_step from an all-zero start), a config proposal's
// hash of its payload.
[[nodiscard]] Digest256 content_step(const Digest256& prev, ByteSpan chunk);
[[nodiscard]] std::vector<Byte> encode_outputs(const std::vector<PayOutput>& outputs);
[[nodiscard]] Digest256 spend_digest(const std::vector<PayOutput>& all_outputs);
[[nodiscard]] Digest256 config_digest(const SignerConfig& next);

// The 32-byte tx_hash carried by a kOutputAuthorizeSpend output payload.
[[nodiscard]] std::optional<Digest256> decode_authorize_spend(ByteSpan payload);

// --- State views (read-only, also served to clients) ------------------------

struct ConfigView {
  std::uint64_t epoch = 0;
  SignerConfig signers;
  Digest256 mda{};
  Digest256 network_id{};
  std::uint64_t next_id = 1;  // the number the next proposal gets
  std::uint64_t height = 0;   // accepted requests so far
};
struct MemberView {
  std::uint32_t open = 0;
  std::uint64_t open_bytes = 0;
  std::uint64_t nonce_floor = 0;   // the lowest unused nonce; all below are used
  std::uint64_t nonce_bits = 0;    // bit i: nonce_floor + i is used
};
struct ProposalView {
  std::uint64_t id = 0;
  std::uint8_t kind = kKindSpend;
  Status status = Status::draft;  // effective (stale applied)
  std::uint16_t creator = 0;
  std::uint64_t epoch = 0;
  std::uint32_t asset_id = 0;
  Digest256 memo_hash{};
  std::uint32_t outputs = 0;
  std::uint64_t total = 0;
  Digest256 digest{};
  std::vector<std::uint16_t> yes;
  std::vector<std::uint16_t> no;
  std::uint32_t cursor = 0;    // outputs already placed in transfers
  std::uint32_t inflight = 0;  // authorized transfers not yet committed
  std::uint32_t paid = 0;      // committed transfers kept for delivery (read_paid)
  FailReason fail = FailReason::none;
  std::optional<SignerConfig> config;  // a config proposal's new signers
};
struct AssetView {
  std::uint32_t asset_id = 0;
  std::uint64_t free = 0;      // in coins the multisig can spend now
  std::uint64_t change = 0;    // change of its own transfers, on the way back
  std::uint64_t reserved = 0;  // still owed by executing proposals
};
struct CoinView {
  Digest256 coin_id{};
  std::uint32_t asset_id = 0;
  std::uint64_t amount = 0;
  bool locked = false;  // spent by an authorized transfer in flight
};
struct TxView {
  Digest256 tx_hash{};
  std::uint64_t proposal = 0;  // 0: a consolidation of the multisig's coins
  std::vector<Byte> body;      // encoded transfer body
};
// The commit of a transaction that created coins of the multisig: what a
// spender of those coins attaches as the input proof.
struct ParentView {
  std::vector<Byte> body;
  std::vector<Byte> certificate;
};

[[nodiscard]] std::optional<ConfigView> read_config(const tier::state::StateView& s);
[[nodiscard]] std::optional<MemberView> read_member(const tier::state::StateView& s,
                                                    std::uint64_t epoch,
                                                    std::uint16_t member);
[[nodiscard]] std::optional<ProposalView> read_proposal(
    const tier::state::StateView& s, std::uint64_t id);
// Outputs [from, from + limit) of a spend proposal.
[[nodiscard]] std::vector<PayOutput> read_outputs(const tier::state::StateView& s,
                                                  std::uint64_t id,
                                                  std::uint32_t from,
                                                  std::uint32_t limit);
// Proposals with id >= from_id, ascending; only open ones when open_only.
[[nodiscard]] std::vector<ProposalView> read_proposals(
    const tier::state::StateView& s, std::uint64_t from_id, std::size_t limit,
    bool open_only);
[[nodiscard]] std::vector<AssetView> read_assets(const tier::state::StateView& s);
[[nodiscard]] std::vector<CoinView> read_coins(const tier::state::StateView& s,
                                               const Digest256& from,
                                               std::size_t limit);
// Authorized transfers in flight, by tx_hash >= from.
[[nodiscard]] std::vector<TxView> read_txs(const tier::state::StateView& s,
                                           const Digest256& from,
                                           std::size_t limit);
[[nodiscard]] std::optional<TxView> read_tx(const tier::state::StateView& s,
                                            const Digest256& tx_hash);
[[nodiscard]] std::optional<ParentView> read_parent(const tier::state::StateView& s,
                                                    const Digest256& tx_hash);
// The committed transfers (body + certificate) of a spend proposal, in the
// order they committed, from the `from`-th: what a signer's wallet delivers to
// the recipients. Kept until the proposal is pruned (kRetention).
[[nodiscard]] std::vector<ParentView> read_paid(const tier::state::StateView& s,
                                                std::uint64_t id, std::uint32_t from,
                                                std::size_t limit);
// The authority check the payment layer runs: is `tx_hash` an authorized
// transfer of this instance in flight?
[[nodiscard]] bool authorizes(const tier::state::StateView& s,
                              const Digest256& tx_hash);
// The authorized transfer `tx_hash` in flight, ready to submit to the payment
// committee: its body, keyless witnesses, and the input proofs of its
// transaction-made inputs (the stored parent commits). nullopt when it is not
// in flight. Anyone may submit it: validators do it on their own, so a
// proposal executes with no client online.
[[nodiscard]] std::optional<tier::ledger::Transfer> build_transfer(
    const tier::state::StateView& s, const Digest256& tx_hash);

// --- Client queries (shard kQuery) -----------------------------------------
//
// A query is [kind:1][args]; answer_query() runs it against a state and returns
// the encoded result (always < kMaxQueryResult bytes), nullopt for a malformed
// query. The decode_* helpers read the results on the client.
inline constexpr std::size_t kMaxQueryResult = std::size_t{48} * 1024;
enum class QueryKind : std::uint8_t {
  config = 1,     // -> ConfigView
  member = 2,     // [epoch:8][member:2] -> MemberView
  proposal = 3,   // [id:8] -> found:1 [ProposalView]
  outputs = 4,    // [id:8][from:4][limit:2] -> PayOutput list
  proposals = 5,  // [from_id:8][limit:2][open_only:1] -> ProposalView list
  assets = 6,     // -> AssetView list
  coins = 7,      // [from:32][limit:2] -> CoinView list
  txs = 8,        // [from:32][limit:2] -> TxView list
  parent = 9,     // [tx:32] -> found:1 [ParentView]
  paid = 10       // [id:8][from:4][limit:2] -> ParentView list
};
[[nodiscard]] std::vector<Byte> query_config();
[[nodiscard]] std::vector<Byte> query_member(std::uint64_t epoch, std::uint16_t member);
[[nodiscard]] std::vector<Byte> query_proposal(std::uint64_t id);
[[nodiscard]] std::vector<Byte> query_outputs(std::uint64_t id, std::uint32_t from,
                                              std::uint16_t limit);
[[nodiscard]] std::vector<Byte> query_proposals(std::uint64_t from_id,
                                                std::uint16_t limit, bool open_only);
[[nodiscard]] std::vector<Byte> query_assets();
[[nodiscard]] std::vector<Byte> query_coins(const Digest256& from, std::uint16_t limit);
[[nodiscard]] std::vector<Byte> query_txs(const Digest256& from, std::uint16_t limit);
[[nodiscard]] std::vector<Byte> query_parent(const Digest256& tx_hash);
[[nodiscard]] std::vector<Byte> query_paid(std::uint64_t id, std::uint32_t from,
                                           std::uint16_t limit);

[[nodiscard]] std::optional<std::vector<Byte>> answer_query(
    const tier::state::StateView& s, ByteSpan query);

[[nodiscard]] std::optional<ConfigView> decode_config_view(ByteSpan b);
[[nodiscard]] std::optional<MemberView> decode_member_view(ByteSpan b);
// found=false -> nullopt inside an engaged optional.
[[nodiscard]] std::optional<std::optional<ProposalView>> decode_proposal_view(ByteSpan b);
[[nodiscard]] std::optional<std::vector<PayOutput>> decode_outputs_view(ByteSpan b);
[[nodiscard]] std::optional<std::vector<ProposalView>> decode_proposals_view(ByteSpan b);
[[nodiscard]] std::optional<std::vector<AssetView>> decode_assets_view(ByteSpan b);
[[nodiscard]] std::optional<std::vector<CoinView>> decode_coins_view(ByteSpan b);
[[nodiscard]] std::optional<std::vector<TxView>> decode_txs_view(ByteSpan b);
[[nodiscard]] std::optional<std::optional<ParentView>> decode_parent_view(ByteSpan b);
[[nodiscard]] std::optional<std::vector<ParentView>> decode_paid_view(ByteSpan b);

// --- The module -----------------------------------------------------------

class MultisigModule final : public tier::state::Module {
 public:
  // `committee` is the payment committee whose certificates prove the
  // Committed reports (the committee this shard runs under). Without one
  // (default) every Committed report is refused - fine for tests of the
  // proposal flow and for fuzzing.
  MultisigModule() = default;
  explicit MultisigModule(tier::codec::CommitteeVersion committee)
      : committee_(std::move(committee)) {}

  [[nodiscard]] std::uint16_t type_tag() const noexcept override { return kType; }
  [[nodiscard]] tier::state::WriteSet init(ByteSpan config) const override;
  [[nodiscard]] tier::state::ApplyResult apply(const tier::state::StateView& state,
                                               ByteSpan request) const override;

 private:
  std::optional<tier::codec::CommitteeVersion> committee_;
};

}  // namespace tier::modules::multisig
