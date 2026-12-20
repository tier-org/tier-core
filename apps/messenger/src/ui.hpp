#pragma once

#include "store.hpp"
#include "tier/core/membership.hpp"
#include "transport.hpp"

namespace tier::messenger {

// Run the interactive terminal UI over `transport` and the local `store`,
// acting as `account` (the 32-byte id the transport identifies the user by: a
// node-hosted user id, or the identity public key on the tierd gateway).
// Returns the process exit code.
int run_ui(Transport& transport, Store& store, const tier::core::PeerId& account);

}  // namespace tier::messenger
