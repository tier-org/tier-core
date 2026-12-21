#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/codec/vote.hpp"  // Signature
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/primitives.hpp"
#include "tier/ledger/coin_store.hpp"

// The spend protocol (libs/ledger slice 3): the wire transaction (signed body +
// its witnesses and input proofs) and the pure validator-side check. The body
// alone is the signed identity (tier::codec::TransferBody); witnesses (owner
// signatures over tx_hash) and input_proofs (each spent coin's creating
// transaction + its certificate) travel alongside, outside tx_hash. See
// payments-v0-design.md section 4.4.
namespace tier::ledger {

using tier::codec::Certificate;
using tier::codec::CommitteeVersion;
using tier::codec::Output;
using tier::codec::Owner;
using tier::codec::Signature;
using tier::codec::TransferBody;
using tier::crypto::Digest256;

// Existence proof for one transaction-created input coin: the transaction that
// created it and that transaction's quorum certificate.
struct InputProof {
  TransferBody parent;
  Certificate cert;
};

// A transaction as transmitted for submission.
struct Transfer {
  TransferBody body;
  std::vector<Signature> witnesses;      // one per input, owner sig over tx_hash
  std::vector<InputProof> input_proofs;  // one per transaction-kind input, in order
};

// [body_len:u32][body][witness:64] x inputs
//   then per transaction-kind input: [parent_len:u32][parent][cert_len:u32][cert]
// Counts are derived from the body, not stored. The wrapper is not hashed.
[[nodiscard]] std::vector<tier::crypto::Byte> encode_transfer(const Transfer& t);
[[nodiscard]] std::optional<Transfer> decode_transfer(tier::crypto::ByteSpan input);

// Resolve a committee version by number AND hash (both must match), to verify an
// input's parent certificate. Returns nullptr if unknown.
class CommitteeSet {
 public:
  CommitteeSet() = default;
  CommitteeSet(const CommitteeSet&) = delete;
  CommitteeSet& operator=(const CommitteeSet&) = delete;
  CommitteeSet(CommitteeSet&&) = delete;
  CommitteeSet& operator=(CommitteeSet&&) = delete;
  virtual ~CommitteeSet() = default;
  [[nodiscard]] virtual const CommitteeVersion* find(
      std::uint64_t number, const Digest256& hash) const = 0;
};

// Resolve a genesis coin's creating output (owner, asset_id, amount) by index.
class GenesisCoins {
 public:
  GenesisCoins() = default;
  GenesisCoins(const GenesisCoins&) = delete;
  GenesisCoins& operator=(const GenesisCoins&) = delete;
  GenesisCoins(GenesisCoins&&) = delete;
  GenesisCoins& operator=(GenesisCoins&&) = delete;
  virtual ~GenesisCoins() = default;
  [[nodiscard]] virtual std::optional<Output> output(
      std::uint16_t genesis_index) const = 0;
};

// Authority oracle for kind=module (MDA-owned) input coins. A module coin has no
// key, so its spend is authorized not by a signature but by the shard that runs
// the module having decided, under consensus, to move the funds. The node wires
// this to the owning shard's committed module state (for the multisig module,
// its authorize-spend set keyed by the instance's MDA). Pure; no store. A null
// authority (the default) means no module coin can be spent.
class ModuleAuthority {
 public:
  ModuleAuthority() = default;
  ModuleAuthority(const ModuleAuthority&) = delete;
  ModuleAuthority& operator=(const ModuleAuthority&) = delete;
  ModuleAuthority(ModuleAuthority&&) = delete;
  ModuleAuthority& operator=(ModuleAuthority&&) = delete;
  virtual ~ModuleAuthority() = default;
  // Does the module instance owning `module_owner` (its MDA) authorize spending
  // in the transaction identified by `tx_hash`?
  [[nodiscard]] virtual bool authorizes(const Owner& module_owner,
                                        const Digest256& tx_hash) const = 0;
};

struct ValidateResult {
  bool ok = false;
  const char* reason = "unchecked";  // static string, for diagnostics
};

// Fully validate a transfer (pure, no store): body/network, witness and proof
// counts, each input's existence proof (coin_id derivation, parent certificate,
// owner binding), each input's authorization (kind=1: an owner Ed25519 witness
// over tx_hash; kind=module: the shard's authorization via `module_authority`),
// and per-asset conservation sum(inputs) == sum(outputs) + fee (fee denominated
// in fee_asset_id). Does not touch the double-spend guard - that is the spend
// handler (slice 3b). `module_authority` may be null when no module coins are
// expected.
[[nodiscard]] ValidateResult validate_transfer(
    const Transfer& transfer, const CommitteeSet& committees,
    const GenesisCoins& genesis, std::uint32_t fee_asset_id,
    const Digest256& expected_network_id,
    const ModuleAuthority* module_authority = nullptr);

// The tx_hash of a transfer (what owners sign and the certificate certifies).
[[nodiscard]] Digest256 transfer_hash(const Transfer& transfer);

// The coin_ids a transfer spends (its inputs), in input order.
[[nodiscard]] std::vector<Digest256> transfer_input_ids(const Transfer& transfer);

// ---- Spend handler (slice 3b): validate + double-spend guard + quorum ----

// Why a member refused to vote (none when it voted).
enum class VoteRefusal : std::uint8_t {
  none = 0,
  invalid = 1,          // the transfer does not validate
  conflict = 2,         // an input is locked to, or spent in, another tx
  wrong_committee = 3,  // anchored to a committee this member does not vote in
};

struct VoteOutcome {
  std::optional<tier::codec::Vote> vote;  // present only if the member voted
  const char* reason = "unchecked";       // why it refused, or "ok"
  VoteRefusal refusal = VoteRefusal::none;
  // For a conflict: the tx an input is locked to or spent in (the first such
  // input); zero otherwise.
  Digest256 conflict_tx{};
};

struct CommitOutcome {
  bool committed = false;
  bool double_spend = false;  // a conflicting certified spend already existed
  const char* reason = "unchecked";
};

// The vote path a validator runs on a submitted transfer: refuse unless the
// transfer anchors to our committee, fully validates, and its inputs lock
// (first-vote-wins). On success the inputs are locked to this tx and a signed
// vote is returned. The caller must have made the lock durable before releasing
// the vote (the store's job). `our_committee` is the committee this validator is
// a member of; `our_signer` its committee key.
[[nodiscard]] VoteOutcome handle_vote(const Transfer& transfer, CoinStore& store,
                                      const CommitteeSet& committees,
                                      const GenesisCoins& genesis,
                                      std::uint32_t fee_asset_id,
                                      const Digest256& expected_network_id,
                                      const tier::crypto::Ed25519Signer& our_signer,
                                      const CommitteeVersion& our_committee,
                                      const ModuleAuthority* module_authority = nullptr);

// The commit path: given a certificate for this transfer, verify it against the
// committee it names and mark the transfer's inputs spent. The certificate is
// authoritative, so the transfer body is not re-validated here.
[[nodiscard]] CommitOutcome handle_commit(const Transfer& transfer,
                                          const Certificate& certificate,
                                          CoinStore& store,
                                          const CommitteeSet& committees);

}  // namespace tier::ledger
