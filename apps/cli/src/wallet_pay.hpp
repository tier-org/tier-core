#pragma once

// tierctl wallet pay: the unconfirmed-spend protocol on the tierctl wallet.
// A spend that missed quorum may still hold locks on some validators, and a
// DIFFERENT spend of the same coin could then split the committee and freeze
// the coin for good. So a spend is recorded as pending - its coins reserved -
// BEFORE it is sent, and only that same transfer is ever sent again, until it
// commits (see PendingSpend in wallet_store.hpp).

#include <optional>
#include <string>
#include <vector>

#include "tier/codec/certificate.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/spend.hpp"
#include "wallet_store.hpp"

namespace tier::cli {

// Record transfer `t`, a spend of coins owned by `owner_id`, as pending and
// reserve its coin inputs (status 1). `recipients` are what the caller needs
// to deliver it once it commits (tierctl: the recipient user id, 64 hex).
// false (nothing changed) if a coin is spent or in another pending spend.
[[nodiscard]] bool reserve_own_spend(WalletStore& store, const tier::crypto::Digest256& owner_id,
                                     const tier::ledger::Transfer& t,
                                     const std::vector<std::string>& recipients);

// The pending spend `p` decoded; nullopt if its bytes are unreadable.
[[nodiscard]] std::optional<tier::ledger::Transfer> pending_transfer(const PendingSpend& p);

// Spend `t` of coins owned by `owner_id` committed with `cert`: its coins are
// spent, its outputs to `owner_id` (the change) recorded as spendable with the
// commit as their proof, and the pending entry dropped. Returns the commit
// parcel (encode_transfer_commit), which the recipient takes in.
std::vector<std::uint8_t> record_own_commit(WalletStore& store,
                                            const tier::crypto::Digest256& owner_id,
                                            const tier::ledger::Transfer& t,
                                            const tier::codec::Certificate& cert);

// Give up on pending spend `tx_hash` (64 hex, either case) of coins owned by
// `owner_id`: its coins become spendable again. false (nothing changed) if no
// such spend of that owner is pending. Unsafe if any validator voted for the
// spend (see above); the caller warns and asks first.
[[nodiscard]] bool abandon_own_spend(WalletStore& store, const tier::crypto::Digest256& owner_id,
                                     const std::string& tx_hash);

}  // namespace tier::cli
