# Local playground (mainnet-like)

Four validators and two client nodes in Docker, set up the way mainnet is:
packaged config (`/etc/tier/tierd.toml` with only `preset`, `network`, `seeds`),
genesis at the packaged path (`/usr/share/tier/genesis/localnet.json`),
payments and the foundation-multisig shard switched on by genesis alone, the
whole emission on a 2-of-4 multisig of the signers, paid out from by
approvals, funded and rotated. The network is an internal Docker bridge named
`localnet`: it cannot reach mainnet.

Nodes: `val1`..`val4` (validators, committee of genesis) and `alice`, `bob`
(plain clients).

Keys are fixed (`keys/`, committed test keys, see `keys/README.md`), so the
committee, the multisig and genesis (`genesis/localnet.json`) are fixed too
and every address is the same on every run:

- val1..val4 have the wallet identity `signer` (the multisig members);
- alice and bob have a wallet and a messenger identity named after them, one
  key, one address;
- the passphrase of all of them is `playground` (`export
  TIER_PASSPHRASE=playground` in a pane to stop being asked).

State (coins, history) lives on named volumes and survives `down`/`up`;
`reset` deletes it and the next `up` starts from genesis again.

## 1. Start

```sh
make run-e2e-bins playground-up playground-tmux
```

`run-e2e-bins` builds the binaries in the CI image (incremental). `up` starts
the nodes, imports the identities, waits for `payments: validator active` and
`shard: active` on all four validators and prints the addresses
(`make playground-addrs` repeats them).

`tmux` opens the session `tier-pg`: window `validators` with a shell on each of
val1..val4, window `clients` with alice and bob, window `host` with a shell on
the host in the repo root (for `make playground-*`). Without tmux:
`./test/net/playground/playground.sh sh val1` and so on.

## 2. Look at the fund

Every wallet tracks the genesis multisig as `foundation` on its own. Any pane,
no passphrase needed:

```sh
tier wallet multisig ls
tier wallet multisig balance foundation          # what it holds (--coins: each coin)
tier wallet multisig show foundation             # live signers, threshold, proposals
```

The balance is what this wallet has seen: the genesis coins plus the parcels
it took in. After a payout or a payment into the fund each signer runs
`tier wallet receive signer --wait 5` to bring it up to date (the network has
no "balance of an address" query: coins travel as parcels to their owners).

## 3. Pay out from the fund (2 of 4 approvals)

**val1** proposes a payment to alice. The wallet picks a coin of the multisig,
puts the transfer into the proposal, and approves it as val1 (1 of 2):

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

## 3a. Pay into the fund

Anyone can pay to the multisig address; the parcel goes to every signer.
**alice**:

```sh
tier wallet pay alice <multisig-address> 5000
```

Each signer: `tier wallet receive signer --wait 5`, then
`tier wallet multisig balance foundation` lists the new balance. A multisig
address has the same length as a person's but its own checksum, so one is
never taken for the other (`pay` says which it is paying), and `pay` refuses a
multisig address no committee runs.

## 3b. Rotate a signer (the address stays)

Say val4's key is to be replaced. **val4** makes a new key:

```sh
tier wallet id new signer2
```

**val1** proposes the new set: the same threshold, val4's old key swapped for
`signer2`:

```sh
tier wallet multisig set-config signer foundation --threshold 2 \
  --member <val1-addr> --member <val2-addr> --member <val3-addr> --member <val4-signer2-addr>
```

**val2** approves it (`show` prints it as a set-config proposal with the new
member list):

```sh
tier wallet multisig approve signer foundation <hash>
```

`tier wallet multisig show foundation` now reports config epoch 1 and the new
signers under the same address. val4 signs with `signer2` from now on;
the old key's approvals are refused. Proposals still open at the moment of a
rotation are dropped and have to be proposed again. `reset` brings back the
genesis signers.

## 4. Client to client: money and messages

**alice** pays bob and writes to him (bob's address is the same for both):

```sh
tier wallet pay alice <bob-addr> 250000000000
tier msg send alice <bob-addr> hello bob
```

**bob**:

```sh
tier wallet receive bob --wait 5 && tier wallet balance bob
tier msg recv bob
tier messenger bob              # the interactive UI (:profile shows the address)
```

alice and bob are on different nodes; delivery goes through the directory and
node to node, as on mainnet.

## 5. Quorum: lose one validator, then two

In the **host** window:

```sh
docker compose -p tier-playground stop val4
```

Repeat a payment from step 4: it still commits (3 of 4 votes). Stop a second
one (`stop val3`) and payments stall until it is back
(`docker compose -p tier-playground start val3 val4`). The panes of stopped
nodes wait and reconnect by themselves.

## 6. Backup and restore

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

## 7. Stop, start again, reset

From the **host** window (it is a shell on the host, `down`/`up` do not touch
it):

```sh
make playground-down     # stop, keeps coins and history
make run-e2e-bins playground-up     # again; the tmux panes reconnect on their own
make playground-reset    # delete all state; the next up starts from genesis
```

The tmux session survives all of these: node panes show "not running;
waiting" and open a shell again once the node is back. `make playground-tmux`
reattaches to it (also from inside tmux). `exit` in a node pane reopens the
shell; `Ctrl-b x` closes the pane, `tmux kill-session -t tier-pg` the whole
session.

Volumes from a playground older than the fixed keys hold other keys and
another genesis: `make playground-reset` once.

## Differences from mainnet

- Network name `localnet` (also exported as `TIER_NETWORK` in the containers,
  because the `tier` client reads only that variable; on mainnet it is the
  default and nothing is set).
- Seeds come from the config instead of the ones baked into the binary.
- Fixed, public test keys and a committed genesis; on mainnet the committee
  keys come from each operator's signed `tierctl validator-register` entry and
  the multisig from its signers' `tier wallet multisig create`.
- One machine runs everything, so nodes reach each other directly (no NAT,
  hole punching or relays).
