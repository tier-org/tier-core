# Playground keys (test-only, NOT secret)

Fixed Ed25519 seeds (32 raw bytes each) so the playground comes up with the
same validators, signers and users every time, and its genesis can be
committed (`../genesis/localnet.json`).

- `val1..val4.node.seed` - node keys of the four validators, mounted at
  `/var/lib/tier/node_key`; their public keys are the genesis committee.
- `val1..val4.signer.seed` - the signers' wallet keys, imported on `up` as the
  wallet identity `signer` on val1..val4; their public keys are the members of
  the genesis 2-of-4 multisig `foundation`, which holds the whole emission.
- `alice.seed`, `bob.seed` - the users on the client nodes, imported on `up`
  as wallet identity and messenger identity `alice` / `bob` (one key, so one
  address for money and messages).

Imported identities are encrypted with the passphrase `playground`.

These keys are committed on purpose and MUST NOT be used on any real network.
