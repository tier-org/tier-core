#pragma once

#include <string_view>

#include "tier/codec/defs.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::codec {

// The hash an object's signature covers: SHA-256(domain || 0x00 || encoding).
// The 0x00 separates the domain tag from the body so no object of one type can
// ever collide with a differently-tagged object. Each object type has its own
// tag (see the domain-tag table in payments-v0-design.md section 3.2).
[[nodiscard]] tier::crypto::Digest256 tagged_hash(std::string_view domain,
                                                  ByteSpan encoding);

// What a user key signs for a module or keeper object (a multisig, asset or
// keeper digest): `digest` bound to one network,
//   tagged_hash("tier-net-v1", network_id || digest),
// so a signature made on one network never verifies on another. Object digests
// themselves stay network-free; only the signature layer binds them.
inline constexpr std::string_view kNetworkBindDomain = "tier-net-v1";
[[nodiscard]] tier::crypto::Digest256 network_bound(
    const tier::crypto::Digest256& network_id, const tier::crypto::Digest256& digest);

}  // namespace tier::codec
