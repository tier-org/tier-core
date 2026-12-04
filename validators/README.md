# Validator registry

Public list of the validator nodes that operators have registered, one file per
node:

```
validators/<network>/<node_id>.toml
```

`<network>` is the network the node runs on (`mainnet`, `testnet`) and
`<node_id>` is the node's 64-hex id (`tierctl id`). Every operator adds their own
file, so pull requests from different operators never conflict.

Nothing in the network protocol reads this directory. It records who runs which
node, for the network status page and for the future validator set.

## Registering a node

Run on the validator:

```sh
sudo tierctl validator-register
```

`tierd` signs the entry with the node key. The key never leaves the node. The
command prints the entry and a link. Open the link in a browser where you are
signed in to GitHub: it opens the
[registration form](https://github.com/tier-org/tier-core/issues/new?template=register-validator.yml)
with the entry filled in. Optionally fill in Operator and Contact, then submit
the issue.

A workflow (`.github/workflows/validator-registration.yml`) checks the entry
with `tierctl validator-verify` and answers in the issue. If the entry is
valid, it opens a pull request that adds the file here, with Operator and
Contact filled in from the form. Editing the issue re-runs the check and
updates the pull request.

See [docs/validator.md](../docs/validator.md) for the full setup.

## What a file contains

```toml
network = "mainnet"
node_id = "<64 hex>"
public_key = "<64 hex>"
addresses = ["203.0.113.10:7777", "[2001:db8::10]:7777"]
signed_at = 1764800000
signature = "<128 hex>"

operator = ""
contact = ""
```

The fields from `network` to `signature` are signed by the node key. Editing
any of them invalidates the file; to change them (for example after an address
change), run `tierctl validator-register` again and submit the new entry. The
public addresses come from the node itself, as its peers observe them. `operator`
and `contact` are optional and are not signed: edit them freely. They are
public.

## Checks

The registration workflow, and CI on every pull request, run
`tierctl validator-verify validators`. It checks:

- the file syntax;
- that `node_id` is the SHA-256 of `public_key`;
- the signature;
- that every address is a public IP with a port;
- that the file is named after the node id and sits in the directory of its
  network;
- that no address is registered twice.

You can run the same check locally: `tierctl validator-verify <file-or-dir>`.

A maintainer merges a registration once the network's witnesses see the node
reachable at its registered addresses.
