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
tierctl validator-register
```

`tierd` signs the entry with the node key. The key never leaves the node. The
command prints the file and a link. Open the link in a browser where you are
signed in to GitHub: it opens the GitHub editor with the file already filled
in. Optionally fill in `operator` and `contact`, then choose **Propose new
file** and **Create pull request**. GitHub creates the fork for you.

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
change), run `tierctl validator-register` again and propose the new file. The
public addresses come from the node itself, as its peers observe them. `operator`
and `contact` are optional and are not signed: edit them freely. They are
public.

## Checks

CI runs `tierctl validator-verify validators` on every pull request. It checks:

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
