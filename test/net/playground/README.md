# Local playground (mainnet-like)

Four validators and two client nodes in Docker, set up the way mainnet is:
packaged config (`/etc/tier/tierd.toml` with only `preset`, `network`, `seeds`),
genesis at the packaged path (`/usr/share/tier/genesis/localnet.json`),
payments and the foundation-multisig shard switched on by genesis alone, a
2-of-4 multisig created by its signers, paid out from by approvals, funded
and rotated. The
network is an internal Docker bridge named `localnet`: it cannot reach mainnet.

Nodes: `val1`..`val4` (validators, committee of genesis) and `alice`, `bob`
(plain clients). Keys and coins live on named volumes and survive `down`/`up`;
`reset` deletes everything.

## 1. Start

Binaries from the CI image (fast, incremental), then the playground:

```sh
make run-e2e-bins
export TIERD_BIN=$PWD/build-ci/e2e/apps/node/tierd \
       TIERCTL_BIN=$PWD/build-ci/e2e/apps/cli/tierctl \
       TIER_BIN=$PWD/build-ci/e2e/apps/tier/tier
./test/net/playground/playground.sh up
./test/net/playground/playground.sh tmux
```

The same with make: `make run-e2e-bins playground-up playground-tmux`.

`tmux` opens a session `tier-pg`: window `validators` with a shell on each of
val1..val4, window `clients` with alice and bob, window `host` for
`playground.sh` itself. (Without tmux: `playground.sh sh val1` and so on.)

At this point there is no genesis: the nodes mesh, payments are off.

## 2. Signers create their keys (each validator pane)

Every signer does this on their own machine; here, in each of val1..val4:

```sh
tier wallet id new signer      # asks for a passphrase twice, prints the address
```

Collect the four printed addresses.

## 3. One signer creates the multisig, genesis goes live

In **val1** only (another `create` would make a different multisig - new salt,
new address):

```sh
tier wallet multisig create foundation --threshold 2 \
  --member <addr-val1> --member <addr-val2> --member <addr-val3> --member <addr-val4>
```

It prints the multisig address and a
`{ "type": 1, "salt": ..., "members": [...] }` object. Copy the object. In the
**host** window:

```sh
./test/net/playground/playground.sh genesis      # paste the object, then Ctrl-D
```

It reads the four validator keys (`tierctl id`), writes genesis (committee of 4,
weight 1; the multisig; 1e18 to the multisig), checks it with
`tierctl genesis show`, installs it on every node and restarts them, then waits
for `payments: validator active` and `shard: active` on all four validators.
`playground.sh status` shows the same at any time.

The other signers need no `create`: every wallet tracks the genesis multisig as
`foundation` on its own. Any wallet can look at it, no passphrase needed:

```sh
tier wallet multisig ls
tier wallet multisig show foundation   # live signers, threshold, proposals, balance
```

## 4. Pay out from the fund (2 of 4 approvals)

**alice** creates a wallet and connects once, so the network can find her:

```sh
tier wallet id new alice
tier wallet receive alice --wait 1
```

Her address is what `id new` printed (`tier wallet id show alice` repeats it).

**val1** proposes the payment. The wallet picks a coin of the multisig, puts
the transfer into the proposal, and approves it as val1 (1 of 2):

```sh
tier wallet multisig send signer foundation <alice-addr> 1000000000000
```

It prints the proposal hash. **val2** looks at it and approves:

```sh
tier wallet multisig show foundation
tier wallet multisig approve signer foundation <hash>    # shows amount and recipient, asks y/N
```

Proposals show the recipient's tier address (checked against the transfer).
The approval that reaches the threshold also submits the spend and hands the
parcel to alice and to every signer. If that submit did not get through, any
signer who proposed or approved it can retry:
`tier wallet multisig submit signer foundation <hash>`.

**alice** takes the payment in; the signers take in the multisig's change:

```sh
tier wallet receive alice --wait 5 && tier wallet balance alice    # alice
tier wallet receive signer --wait 5                                # each signer
```

## 4a. Pay into the fund

Anyone can pay to the multisig address; the parcel goes to every signer.
**alice**:

```sh
tier wallet pay alice <multisig-address> 5000
```

Each signer: `tier wallet receive signer --wait 5`, then
`tier wallet multisig show foundation` lists the new balance. A multisig
address has the same length as a person's but its own checksum, so one is
never taken for the other (`pay` says which it is paying), and `pay` refuses a
multisig address no committee runs.

## 4b. Rotate a signer (the address stays)

Say val4's key is to be replaced. **val4** makes a new key:

```sh
tier wallet id new signer2
```

**val1** proposes the new set: the same threshold, val4's old key swapped for
`signer2`:

```sh
tier wallet multisig set-config signer foundation --threshold 2 \
  --member <addr-val1> --member <addr-val2> --member <addr-val3> --member <addr-val4-signer2>
```

**val2** approves it (`show` prints it as a set-config proposal with the new
member list):

```sh
tier wallet multisig approve signer foundation <hash>
```

`tier wallet multisig show foundation` now reports config epoch 1 and the new
signers under the same address. val4 signs with `signer2` from now on;
the old key's approvals are refused. Proposals still open at the moment of a
rotation are dropped and have to be proposed again.

## 5. Client to client: money and messages

**bob**:

```sh
tier wallet id new bob
tier wallet receive bob --wait 1
tier id new bob                 # messenger identity (a separate keystore)
```

**alice** pays bob and writes to him:

```sh
tier wallet pay alice <bob-wallet-addr> 250000000000
tier id new alice
tier msg send alice <bob-messenger-addr> hello bob
```

**bob**:

```sh
tier wallet receive bob --wait 5 && tier wallet balance bob
tier msg recv bob
tier messenger bob              # the interactive UI (:profile shows the address)
```

alice and bob are on different nodes; delivery goes through the directory and
node to node, as on mainnet.

## 6. Quorum: lose one validator, then two

In the **host** window:

```sh
docker compose -p tier-playground stop val4
```

Repeat a payment from step 5: it still commits (3 of 4 votes). Stop a second
one (`stop val3`) and payments stall until it is back
(`docker compose -p tier-playground start val3 val4`).

## 7. Backup and restore

On **val1**:

```sh
TIER_BACKUP_PASSPHRASE=demo-pass tierctl backup -o /root/val1.tbk
rm -rf /root/.tier/wallet/keystore             # "lose" the signer key
TIER_BACKUP_PASSPHRASE=demo-pass tierctl restore /root/val1.tbk --dry-run
TIER_BACKUP_PASSPHRASE=demo-pass tierctl restore /root/val1.tbk --include=wallet
tier wallet id ls                              # the signer key is back
```

A restore that would replace the node key or state is refused while tierd runs
(here tierd is the container's main process; on a host: `systemctl stop tierd`).

## 8. Stop, reset

```sh
./test/net/playground/playground.sh down     # keeps keys, coins, genesis
./test/net/playground/playground.sh reset    # deletes everything
```

## Differences from mainnet

- Network name `localnet` (also exported as `TIER_NETWORK` in the containers,
  because the `tier` client reads only that variable; on mainnet it is the
  default and nothing is set).
- Seeds come from the config instead of the ones baked into the binary.
- Validator keys for genesis are read with `tierctl id`; on mainnet they come
  from each operator's signed `tierctl validator-register` entry, which needs a
  public address.
- One machine runs everything, so nodes reach each other directly (no NAT,
  hole punching or relays).
