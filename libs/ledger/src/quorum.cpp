#include "tier/ledger/quorum.hpp"

#include <array>
#include <bit>

namespace tier::ledger {
namespace {

using tier::codec::Signature;
using tier::crypto::Digest256;

// Signing input a vote covers, for this version and transaction.
[[nodiscard]] std::vector<tier::codec::Byte> signing_input(
    const CommitteeVersion& version, const Digest256& committee_hash,
    const Digest256& tx_hash) {
  return tier::codec::vote_signing_input(version.network_id, committee_hash,
                                         tx_hash);
}

[[nodiscard]] bool strict_verify(const tier::crypto::Ed25519PublicKey& key,
                                 const std::vector<tier::codec::Byte>& input,
                                 const Signature& sig) {
  return tier::crypto::ed25519_verify_strict(key, input, sig);
}

}  // namespace

bool is_quorum(std::uint64_t signer_weight,
               std::uint64_t total_weight) noexcept {
  return signer_weight * 3 > total_weight * 2;
}

std::uint64_t committee_total_weight(const CommitteeVersion& version) noexcept {
  std::uint64_t total = 0;
  for (const auto& m : version.members) {
    total += m.weight;
  }
  return total;
}

std::optional<std::size_t> committee_member_index(
    const CommitteeVersion& version,
    const tier::crypto::Ed25519PublicKey& member_key) noexcept {
  for (std::size_t i = 0; i < version.members.size(); ++i) {
    if (version.members[i].node_key == member_key) {
      return i;
    }
  }
  return std::nullopt;
}

Vote make_vote(const tier::crypto::Ed25519Signer& signer,
               const CommitteeVersion& version,
               const tier::crypto::Digest256& tx_hash) {
  const Digest256 committee_hash = tier::codec::committee_version_hash(version);
  const auto input = signing_input(version, committee_hash, tx_hash);
  const std::vector<tier::codec::Byte> raw = signer.sign(input);
  Vote vote;
  vote.member_key = signer.public_key_bytes();
  // Ed25519 signatures are exactly 64 bytes; guard against a backend surprise.
  if (raw.size() == vote.signature.size()) {
    for (std::size_t i = 0; i < vote.signature.size(); ++i) {
      vote.signature[i] = raw[i];
    }
  }
  return vote;
}

bool verify_vote(const Vote& vote, const CommitteeVersion& version,
                 const tier::crypto::Digest256& tx_hash) {
  if (!committee_member_index(version, vote.member_key)) {
    return false;
  }
  const Digest256 committee_hash = tier::codec::committee_version_hash(version);
  const auto input = signing_input(version, committee_hash, tx_hash);
  return strict_verify(vote.member_key, input, vote.signature);
}

std::optional<Certificate> assemble_certificate(
    const std::vector<Vote>& votes, const CommitteeVersion& version,
    const tier::crypto::Digest256& tx_hash) {
  const Digest256 committee_hash = tier::codec::committee_version_hash(version);
  const auto input = signing_input(version, committee_hash, tx_hash);
  const std::uint64_t total = committee_total_weight(version);

  std::uint64_t bitmap = 0;
  std::uint64_t signer_weight = 0;
  std::array<Signature, tier::codec::kMaxCertificateSigners> slot{};

  for (const auto& vote : votes) {
    const auto idx = committee_member_index(version, vote.member_key);
    if (!idx) {
      continue;  // not a member
    }
    const std::uint64_t bit = std::uint64_t{1} << *idx;
    if ((bitmap & bit) != 0) {
      continue;  // this member already counted
    }
    if (!strict_verify(vote.member_key, input, vote.signature)) {
      continue;  // bad signature
    }
    bitmap |= bit;
    slot[*idx] = vote.signature;
    signer_weight += version.members[*idx].weight;
  }

  if (!is_quorum(signer_weight, total)) {
    return std::nullopt;
  }

  Certificate cert;
  cert.committee_number = version.number;
  cert.committee_hash = committee_hash;
  cert.tx_hash = tx_hash;
  cert.signer_bitmap = bitmap;
  for (std::size_t i = 0; i < tier::codec::kMaxCertificateSigners; ++i) {
    if ((bitmap & (std::uint64_t{1} << i)) != 0) {
      cert.signatures.push_back(slot[i]);
    }
  }
  return cert;
}

bool verify_certificate(const Certificate& certificate,
                        const CommitteeVersion& version) {
  // The certificate must name exactly this version.
  if (certificate.committee_number != version.number) {
    return false;
  }
  if (certificate.committee_hash != tier::codec::committee_version_hash(version)) {
    return false;
  }
  // signatures must line up with the set bits (also guaranteed by the codec on
  // decode, re-checked here for in-memory certificates).
  if (static_cast<std::size_t>(std::popcount(certificate.signer_bitmap)) !=
      certificate.signatures.size()) {
    return false;
  }

  const auto input =
      signing_input(version, certificate.committee_hash, certificate.tx_hash);
  const std::size_t member_count = version.members.size();

  std::uint64_t signer_weight = 0;
  std::size_t sig_index = 0;
  for (std::size_t i = 0; i < tier::codec::kMaxCertificateSigners; ++i) {
    if ((certificate.signer_bitmap & (std::uint64_t{1} << i)) == 0) {
      continue;
    }
    if (i >= member_count) {
      return false;  // bit set for a non-existent member
    }
    if (!strict_verify(version.members[i].node_key, input,
                       certificate.signatures[sig_index])) {
      return false;
    }
    ++sig_index;
    signer_weight += version.members[i].weight;
  }

  return is_quorum(signer_weight, committee_total_weight(version));
}

}  // namespace tier::ledger
