# Payments e2e fixtures (test-only keys)

These are throwaway Ed25519 seeds used only by `test/net/e2e-payments.sh` on the
private `localnet` Docker mesh. They are intentionally committed so the e2e has
a fixed, inspectable committee and payer whose public keys match the committed
genesis at `../../../genesis/localnet.json`.

- `v1..v4.seed` - the four committee members (their pubkeys are the committee in
  the genesis file).
- `payer.seed` - owns every genesis coin; the e2e spends with it.

They are NOT secret and MUST NOT be used on any real network. A genesis file for
a real network references committee keys generated and held by the actual
validator operators, never keys from this directory.
