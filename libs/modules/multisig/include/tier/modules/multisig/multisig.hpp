#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/defs.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/state/kv.hpp"
#include "tier/state/module.hpp"

// Multisig (docs-internal/multisig-v2-design.md, section 3).
//
// The network keeps only what it must: for every multisig its signer set
// (members, threshold, config epoch) and its executor - the one member that
// may submit its transfers (two parties spending the same coins could freeze
// them for good, payments-v0 6.4). Both live in the multisig registry shard,
// one small record per multisig. Proposals, votes and signatures travel between
// the members' wallets (and keepers, when someone pays for that); a payout
// reaches the network only as transfers that carry the members' signatures,
// which every validator checks on its own against the registry.
//
// A payout (an "intent") is a list of payments split into parts of at most
// kMaxPartOutputs, committed by a Merkle root, and bound to a SLOT - a number
// of the multisig's choosing. Approvals sign the intent. The first part (the
// anchor) spends the slot's marker, so of two intents with one slot only one
// can ever start (the nonce of Safe: it stops a dishonest member from getting
// the same payout approved twice by different members); every other part
// spends its own marker and proves its intent holds the slot. Markers are
// zero-value one-time coins (tier::codec::compute_marker_coin_id): the
// validators' double-spend guard enforces them, the registry stores nothing.
namespace tier::modules::multisig {

using tier::codec::Byte;
using tier::codec::ByteSpan;
using tier::codec::Output;
using tier::crypto::Digest256;
using tier::crypto::Ed25519PublicKey;
using Bytes = std::vector<Byte>;
using Signature = std::array<Byte, tier::crypto::kEd25519SignatureSize>;

// The type of a multisig ADDRESS (the MDA seed type; genesis "type": 1).
inline constexpr std::uint16_t kType = 0x0001;
// The registry shard's module type (its log identity).
inline constexpr std::uint16_t kRegistryType = 0x0101;

inline constexpr std::size_t kSaltLen = 32;
inline constexpr std::size_t kMaxMembers = 256;
// Payments in one part: one transfer has 16 outputs; one stays for change.
inline constexpr std::size_t kMaxPartOutputs = tier::codec::kMaxTransferOutputs - 1;

struct SignerConfig {
  std::uint16_t threshold = 0;
  std::vector<Ed25519PublicKey> members;
};
[[nodiscard]] bool valid_config(const SignerConfig& c);
[[nodiscard]] Bytes encode_signers(const SignerConfig& c);
[[nodiscard]] std::optional<SignerConfig> decode_signers(ByteSpan b);

// The address of a multisig created at run time: from its creation salt and
// initial signers, so a registration cannot be claimed for another signer set.
// (A genesis multisig's address is compute_module_address(kType, salt).)
[[nodiscard]] Digest256 address_of(const Digest256& salt, const SignerConfig& initial);

// ---- Registry state ------------------------------------------------------

struct ConfigView {
  Digest256 mda{};
  std::uint64_t epoch = 0;  // +1 on every rotation
  SignerConfig signers;
  std::optional<std::uint16_t> executor;  // the member that may submit transfers
  std::uint64_t lease = 0;  // +1 on every executor change (claim/release nonce)
};
[[nodiscard]] std::optional<ConfigView> read_config(const tier::state::StateView& s,
                                                    const Digest256& mda);

// A genesis multisig: its address and initial signers (genesis "modules").
struct GenesisInstance {
  Digest256 mda{};
  SignerConfig signers;
};
// The registry's init config: the genesis multisigs.
[[nodiscard]] Bytes encode_registry_config(const std::vector<GenesisInstance>& genesis);

// Approvals: distinct member indices with their signatures.
struct Approval {
  std::uint16_t member = 0;
  Signature sig{};
};
// True when `approvals` hold at least `c.threshold` valid signatures of
// distinct members over network_bound(network_id, digest).
[[nodiscard]] bool approved(const Digest256& network_id, const SignerConfig& c,
                            const Digest256& digest,
                            const std::vector<Approval>& approvals);

// ---- Registry requests (shard ops) ---------------------------------------

inline constexpr std::uint8_t kOpRegister = 1;  // create (anyone)
inline constexpr std::uint8_t kOpRotate = 2;    // new signer set (t approvals)
inline constexpr std::uint8_t kOpClaim = 3;     // a member becomes executor (none now)
inline constexpr std::uint8_t kOpRelease = 4;   // the executor steps down
inline constexpr std::uint8_t kOpAssign = 5;    // t approvals set (or clear) the executor

[[nodiscard]] Bytes encode_register(const Digest256& salt, const SignerConfig& initial);

// What approvals sign for a rotation / an executor assignment, and the
// requests carrying them.
[[nodiscard]] Digest256 rotate_digest(const Digest256& mda, std::uint64_t epoch,
                                      const SignerConfig& next);
[[nodiscard]] Bytes encode_rotate(const Digest256& mda, std::uint64_t epoch,
                                  const SignerConfig& next,
                                  const std::vector<Approval>& approvals);
// `executor` empty: clear it.
[[nodiscard]] Digest256 assign_digest(const Digest256& mda, std::uint64_t epoch,
                                      std::uint64_t lease,
                                      std::optional<std::uint16_t> executor);
[[nodiscard]] Bytes encode_assign(const Digest256& mda, std::uint64_t epoch,
                                  std::uint64_t lease,
                                  std::optional<std::uint16_t> executor,
                                  const std::vector<Approval>& approvals);
// Claim / release are signed by the member alone over these digests.
[[nodiscard]] Digest256 claim_digest(const Digest256& mda, std::uint64_t epoch,
                                     std::uint64_t lease, std::uint16_t member);
[[nodiscard]] Bytes encode_claim(const Digest256& mda, std::uint64_t epoch,
                                 std::uint64_t lease, std::uint16_t member,
                                 const Signature& sig);
[[nodiscard]] Digest256 release_digest(const Digest256& mda, std::uint64_t epoch,
                                       std::uint64_t lease);
[[nodiscard]] Bytes encode_release(const Digest256& mda, std::uint64_t epoch,
                                   std::uint64_t lease,
                                   const Signature& sig);

// The registry module (shard state: one record per multisig).
// Every signature it checks is over network_bound(network_id, digest).
class RegistryModule final : public tier::state::Module {
 public:
  explicit RegistryModule(const Digest256& network_id) : network_id_(network_id) {}
  [[nodiscard]] std::uint16_t type_tag() const noexcept override { return kRegistryType; }
  [[nodiscard]] tier::state::WriteSet init(ByteSpan config) const override;
  [[nodiscard]] tier::state::ApplyResult apply(const tier::state::StateView& state,
                                               ByteSpan request) const override;

 private:
  Digest256 network_id_;
};

// Queries answered from the registry (gateway ModuleQuery): [kind:1][args].
inline constexpr std::uint8_t kQueryConfig = 1;  // [mda:32] -> [found:1][ConfigView]
[[nodiscard]] Bytes query_config(const Digest256& mda);
[[nodiscard]] std::optional<Bytes> answer_query(const tier::state::StateView& s,
                                                ByteSpan query);
// nullopt: malformed; inner nullopt: no such multisig.
[[nodiscard]] std::optional<std::optional<ConfigView>> decode_config_view(ByteSpan b);
// The id the registry shard answers queries under (ModuleQuery.mda).
[[nodiscard]] const Digest256& registry_id();

// ---- Intents (payouts) ----------------------------------------------------

// A payment and, for a key owner, the recipient's key (so the executor can
// hand the coin over; owner.id == sha256(hint)).
struct Payment {
  Output output;
  std::optional<Ed25519PublicKey> hint;
};

// The intent as approvals see it.
struct Intent {
  Digest256 mda{};
  std::uint64_t slot = 0;
  Digest256 root{};         // Merkle root over the part leaves
  std::uint32_t parts = 0;  // >= 1
};
// Split payments into parts of `part_size` (1..kMaxPartOutputs). No payments:
// one empty part - a cancel, which only takes the slot.
[[nodiscard]] std::vector<std::vector<Output>> split_parts(const std::vector<Output>& all,
                                                           std::size_t part_size);
[[nodiscard]] Digest256 part_leaf(std::uint32_t index, std::uint32_t parts,
                                  const std::vector<Output>& outputs);
[[nodiscard]] Digest256 merkle_root(const std::vector<Digest256>& leaves);
[[nodiscard]] std::vector<Digest256> merkle_path(const std::vector<Digest256>& leaves,
                                                 std::size_t index);
[[nodiscard]] bool merkle_verify(const Digest256& leaf, std::size_t index,
                                 std::size_t count, const std::vector<Digest256>& path,
                                 const Digest256& root);
// The intent of `parts` (from split_parts).
[[nodiscard]] Intent make_intent(const Digest256& mda, std::uint64_t slot,
                                 const std::vector<std::vector<Output>>& parts);
[[nodiscard]] Digest256 intent_id(const Intent& i);
// What members sign to approve / reject a subject under config `epoch`.
[[nodiscard]] Digest256 approve_digest(const Digest256& mda, std::uint64_t epoch,
                                       const Digest256& subject);
[[nodiscard]] Digest256 reject_digest(const Digest256& digest);
// The markers an intent spends: its slot's (the anchor) and each later part's.
[[nodiscard]] Digest256 slot_marker(std::uint64_t slot);
[[nodiscard]] Digest256 part_marker(const Digest256& intent, std::uint32_t index);
// The memo of an intent's anchor transfer (shows which intent took the slot).
[[nodiscard]] Digest256 anchor_memo(const Digest256& intent);
// What the executor signs: the transfer's hash.
[[nodiscard]] Digest256 executor_digest(const Digest256& tx_hash);

// ---- Spend authorization (ModuleAuth.auth) -------------------------------

inline constexpr std::uint8_t kAuthAnchor = 1;       // part 0 of an intent
inline constexpr std::uint8_t kAuthPart = 2;         // part >= 1
inline constexpr std::uint8_t kAuthConsolidate = 3;  // coins back to the multisig only

struct SpendAuth {
  std::uint8_t kind = kAuthAnchor;
  std::uint64_t epoch = 0;
  Signature executor_sig{};
  // anchor / part:
  std::uint64_t slot = 0;
  Digest256 root{};
  std::uint32_t parts = 0;
  std::uint32_t part = 0;
  std::uint8_t paid = 0;  // the first `paid` outputs are the part's payments
  std::vector<Digest256> path;
  Bytes anchor_body;  // part: the anchor transfer's encoded body
  std::vector<Approval> approvals;
};
[[nodiscard]] Bytes encode_spend_auth(const SpendAuth& a);
[[nodiscard]] std::optional<SpendAuth> decode_spend_auth(ByteSpan b);

// The transaction a validator has a coin locked to or spent in, if any (its
// double-spend guard), so a part can check its intent's anchor took the slot.
using LockLookup = std::function<std::optional<Digest256>(const Digest256& coin_id)>;

// Does multisig `mda` authorize `body` with `auth`? Pure over the registry
// state and the validator's lock table:
//  - the config epoch is current and the executor (registry) signed tx_hash;
//  - fee 0; every output past the part's payments goes back to the multisig;
//  - anchor / part: threshold approvals of the intent, the part's payments at
//    the Merkle root, exactly the right marker of this multisig spent; a part
//    also carries its anchor body, whose memo names the intent, which spent the
//    slot marker, and to which the validator's lock table binds that marker;
//  - consolidate: no markers, every output to the multisig.
[[nodiscard]] bool verify_spend(const Digest256& network_id,
                                const tier::state::StateView& registry,
                                const LockLookup& locks, const Digest256& mda,
                                const tier::codec::TransferBody& body,
                                const Digest256& tx_hash, ByteSpan auth);

// ---- Coordination between members (off the network) ----------------------
//
// Parcels the members' wallets exchange (and may also leave with keepers): a
// proposal header, its payment chunks, votes, a withdrawal. The network never
// sees them; every member checks everything itself.

inline constexpr Byte kTagProposal = 0xC1;
inline constexpr Byte kTagChunk = 0xC2;
inline constexpr Byte kTagVote = 0xC3;
inline constexpr Byte kTagWithdraw = 0xC4;

inline constexpr std::uint8_t kKindPay = 1;     // an intent (0 payments: cancel the slot)
inline constexpr std::uint8_t kKindRotate = 2;  // a new signer set
inline constexpr std::uint8_t kKindAssign = 3;  // set / clear the executor
// The multisig acting as an asset authority (libs/modules/assets):
// the payload is what the asset registry checks the approvals against.
inline constexpr std::uint8_t kKindAsset = 4;  // an authority op's signed bytes
inline constexpr std::uint8_t kKindSeize = 5;  // [asset:32][seizure transfer, submit form]

// Payments in one chunk parcel (well under one sealed message).
inline constexpr std::size_t kChunkPayments = 400;
// The most payments one proposal may list: as many as the smallest chunks
// (400 payments of 74 bytes each, plus 135 bytes of header and signature) fit
// in one member's share on a keeper (32 MiB, keeper Store::kMaxSignerBytes,
// checked there). A longer list could not reach the other members through the
// keepers anyway. 1128 chunks, 451200 payments.
inline constexpr std::uint64_t kSignerShareBytes = std::uint64_t{32} << 20;
inline constexpr std::uint64_t kMinChunkBytes = 135 + kChunkPayments * 74;
inline constexpr std::uint64_t kMaxPayments =
    kSignerShareBytes / kMinChunkBytes * kChunkPayments;
inline constexpr std::size_t kMaxMemo = 1024;
// An asset / seize payload, so the proposal fits one sealed message.
inline constexpr std::size_t kMaxPayload = 48000;

struct Proposal {
  std::uint8_t kind = kKindPay;
  Digest256 mda{};
  std::uint64_t epoch = 0;  // the config the votes are for
  Ed25519PublicKey creator{};
  std::uint64_t created = 0;  // unix seconds (informational)
  std::string memo;
  // pay:
  std::uint64_t slot = 0;
  std::uint32_t part_size = kMaxPartOutputs;
  std::uint32_t payments = 0;  // all chunks together
  Digest256 root{};
  std::uint32_t parts = 0;
  // rotate:
  SignerConfig next;
  // assign (lease: the registry's lease at proposal time):
  std::uint64_t lease = 0;
  std::optional<std::uint16_t> executor;
  // asset / seize: what is authorized, and `inner`, the digest the approvals
  // sign under approve_digest. This module does not read the payload: the
  // members' wallets check that `inner` is its digest before they keep it.
  Bytes payload;
  Digest256 inner{};
  // the creator's signature over proposal_digest
  Signature sig{};
};
// What votes sign: approve_digest(intent_id) for a pay proposal, the
// registry's rotate / assign digest for those, approve_digest(inner) for a
// asset / seize proposal.
[[nodiscard]] Digest256 proposal_subject(const Proposal& p);
// What the creator signs (the subject and the memo; an asset / seize payload
// too).
[[nodiscard]] Digest256 proposal_digest(const Proposal& p);
[[nodiscard]] Bytes encode_proposal(const Proposal& p);  // starts with kTagProposal
// Checks the creator's signature over network_bound(network_id, proposal_digest).
[[nodiscard]] std::optional<Proposal> decode_proposal(const Digest256& network_id,
                                                      ByteSpan b);

struct Chunk {
  Digest256 subject{};
  std::uint32_t index = 0;  // payments [index*kChunkPayments, ...)
  std::vector<Payment> payments;
  // The proposal's creator, who signs every chunk of it: a member's wallet
  // takes only chunks by the creator of the proposal they belong to, and a
  // keeper only chunks by a current member.
  Ed25519PublicKey creator{};
  Signature sig{};  // over network_bound(network_id, chunk_digest)
};
// What the creator signs: the subject, the index and the payments.
[[nodiscard]] Digest256 chunk_digest(const Chunk& c);
[[nodiscard]] Bytes encode_chunk(const Chunk& c);  // starts with kTagChunk
// Checks the creator's signature over network_bound(network_id, chunk_digest).
[[nodiscard]] std::optional<Chunk> decode_chunk(const Digest256& network_id, ByteSpan b);

struct Vote {
  Digest256 subject{};  // proposal_subject
  std::uint16_t member = 0;
  bool approve = true;
  Signature sig{};  // over subject (approve) or reject_digest(subject)
};
[[nodiscard]] Bytes encode_vote(const Vote& v);  // starts with kTagVote
[[nodiscard]] std::optional<Vote> decode_vote(ByteSpan b);
// The member's signature, network-bound like every other.
[[nodiscard]] bool vote_valid(const Digest256& network_id, const Vote& v,
                              const SignerConfig& c);

struct Withdraw {
  Digest256 subject{};
  Ed25519PublicKey creator{};
  Signature sig{};  // over withdraw_digest(subject)
};
[[nodiscard]] Digest256 withdraw_digest(const Digest256& subject);
[[nodiscard]] Bytes encode_withdraw(const Withdraw& w);  // starts with kTagWithdraw
[[nodiscard]] std::optional<Withdraw> decode_withdraw(const Digest256& network_id,
                                                      ByteSpan b);

// The payments of a pay proposal give its root and part count, and every hint
// matches its owner.
[[nodiscard]] bool payments_match(const Proposal& p, const std::vector<Payment>& all);

}  // namespace tier::modules::multisig
