# The Tier network

Tier is a peer-to-peer network used by applications such as `tier messenger`
and `tier-agent`. This document describes the network that is implemented
today; it is not a specification for planned payment or storage services.

Two terms recur below. An **asset** is a kind of token: BYTE, TIER or an asset
someone created, with its ticker, decimals and authorities. A **coin** is one
output of a transfer: one owner, one asset, one amount. A coin is spent once
and in full (change goes to a new coin); it is the same thing other systems call
an unspent transaction output (UTXO). A balance is the sum of an owner's
unspent coins of one asset.

Two assets are built in. BYTE is the asset fees are paid in. A transfer's fee
is optional and validators require none. No BYTE is issued yet, so every fee
is 0 today.
TIER is the network's token, meant for validator staking and governance;
neither is implemented yet.

## Nodes and roles

Every running node is a `tierd` process. By default it is a **client** (an edge
node): it connects out to network infrastructure, works behind NAT, and does
not need an inbound port open.

A **communicator** is reachable infrastructure. It maintains short-lived
presence information so clients can find one another, coordinates NAT hole
punching, and can relay sealed messages when a direct connection cannot be
established. Relays forward ciphertext; they do not get the message contents.
Communicators are not message mailboxes; offline delivery for `tier` clients is
done by the recipient's home node and by keepers (below).

A **keeper** stores data for others on demand: the coins of a multisig
(certified transfers paying it), the payout parts it executed, parcels its
signers leave, messages for a recipient that was offline when they were sent,
and other records a client asks to keep. Only a validator of the committee can
be a keeper. The `validator` preset includes the keeper role; on a node outside
the committee the role does nothing (an explicit `roles` list needs `keeper`
for the same effect). Each record is kept by the 7 keepers
ranked highest for its recipient (rendezvous hashing over the keeper set), and
keepers sync with each other. Records are signed objects, so a keeper can lose
one but not forge one; reads and deletes are signed by the recipient (a
multisig's records are read by any current member and deleted by none: they go
when their coins are spent or they expire). A
deletion reaches the other keepers together with its proof - the recipient's
signed ack, or the certified transfer that spent the coins - so one keeper
cannot delete a record held by the others. A multisig's coordination records
(proposals, their payment lists, votes, withdrawals) are taken only when signed
by a current member, and each member has a share of its own, so a stolen
member key cannot crowd out the others. Storage is free for now, within
bounds: 256 MiB of messages and, apart, of proposals per recipient, 32 MiB per
multisig member, and 4 GiB of such records per keeper in all (a recipient id
costs nothing to make). When that is full, a recipient holding less than an
equal share of it still gets its records in: the oldest messages of the
recipient holding the most messages make room, so records stuffed in on
purpose do not shut a keeper for everyone else. The share counts only
recipients holding at least one full record (60000 bytes), so ids holding a
few bytes each do not shrink it, and a multisig's coordination records are
never pushed out. A record another keeper offers in a sync
that does not fit at the moment is asked for again later (up to 5 times, the
first a minute later), so a keeper that was full once does not miss it for
good. Records holding coins (a certified transfer paying the
recipient) are kept until the coins are spent and count against none of
these.

A client's message goes to the recipient's keepers when the sender's node
cannot hand it to the recipient's home node within 20 seconds: the home node is
not found, or it does not come back in time after the connection to it died.
When the sender's node has no route at all, the sending client gives the
message to the keepers itself. Keepers hold a message for up to 30 days; the
recipient's client takes it when it connects (and once a minute while
connected), then deletes it from the keepers.
A message counts as handed over only once the home node's QUIC stack has
acknowledged it; one written into a connection that dies first (the home node
stopped or crashed, and the connection only times out after 30 seconds of
silence) is sent again, and kept by keepers if that fails too. A node that
stops on SIGTERM or SIGINT closes its connections with a CONNECTION_CLOSE, so
its peers know at once and stop sending to it.

Other role names such as `validator` and `transmitter` are present in
configuration; setting a `validator` role does not by itself grant payment
authority (that comes from the committee in genesis), and the block-relay
service of `transmitter` is not implemented.

## Witnesses

A **witness** is a network observer run by the foundation on its own nodes. It
probes every infrastructure node once a minute: for each address the node
advertises, it opens a short QUIC connection, checks that the node proves the
expected identity, records the handshake time and closes the connection. The
result is served as JSON over plain HTTP (`GET /status`), for a public status
page.

A witness that is also a validator of the committee (the foundation's are)
serves its list of spent coins too, straight from its coin store:
`GET /coins/spent`, a page of `{"coin", "tx"}` pairs in coin id order, where
`tx` is the transaction that spent the coin. Only final spends are listed (a
coin locked by a vote but not committed is not). Page with
`after=<coin id>` (the next page) or `before=<coin id>` (the previous one);
`limit` is 1 to 1000, 100 by default; `more` says whether another spend lies
beyond the page. Amounts and owners are not in the coin store, so they are not
shown.

A witness that is also a keeper serves the unspent coins it holds:
`GET /coins/unspent`, paged the same way; `owner=<address>` (a key or a
multisig address) narrows it to one owner's coins. Each entry has the coin, the transfer
that created it (or its genesis index), the owner's address, the asset's
address, the amount (a decimal string) and its state: `unspent`, or `locked` while a vote
holds it for a spend that is not final yet. These are the coins keepers keep:
multisig coins, payments sent with `--keep` (a payment kept with keepers is
public, transfers are not zero-knowledge) and unspent genesis coins. A payment
without `--keep` exists only in its recipient's wallet and is not listed. Each
coin is checked against the node's coin store when the page is read, so a coin
the validator has seen spent is never listed as unspent.

A witness that runs the registry shard (a committee validator) serves one
asset by its address: `GET /assets/<asset address>`, and the list of all
assets: `GET /assets`, a page of the same asset objects in asset id order, the
built-ins first. Page with `after=<asset address>` (the last asset of the
previous page); `limit` is 1 to 1000, 100 by default; `more` says whether
another asset lies beyond the page. An asset's id is 32 bytes and its address is that id in bech32m
(implicit prefix `tiera`, 58 characters; `tiera1...` is accepted too). A
created asset's id is the hash of its creator's key and the creator's seed;
two ids are reserved for the built-in assets: BYTE (all zero bytes) and TIER
(zero bytes ending in 01). Each asset has its address, ticker, name, uri,
metadata hash, decimals, capabilities (`freezable`, `seizable`, `pausable`),
supply cap, minted amount, paused flag, creator (with its tier address; none
for the built-ins) and its mint, freeze and update authorities (a key with its
tier address or a multisig address, or null when renounced). Amounts are decimal
strings in minimal units; a display amount is the value divided by
10^decimals. BYTE, the asset fees are paid in, has 0 decimals, nothing issued
at genesis, no supply cap and no authority. TIER has 9 decimals, a fixed
supply of 10^18 minimal units (10^9 TIER), all issued at genesis, and no
authority. The minted amount does not drop when coins are burned
(sent to the burn address, which no one can spend from). Creating an asset
and registering a multisig cost nothing, so each registry validator takes
them in at a bounded rate:

- creating an asset or registering a multisig: at most 30 a minute from the
  clients of any one node (a burst of 30 at once), and at most 300 a minute
  from all nodes together;
- every other registry request (signed by a multisig member or an asset
  authority: proposals, rotations, executor changes, mint, freeze and the
  like): at most 120 a minute from the clients of any one node, and at most
  1200 a minute from all nodes together.

A request past a limit is dropped and goes in when the client submits it
again later. The limits are counted by each validator for its own queue.
On the node a client is attached to, one local user (uid) gets at most a
third of each per-node limit (10 free and 40 signed requests a minute), so
one user of a shared node does not take it all; past it the client is told
to try again in a minute. Transfers do not go through the registry and are
not limited by it. Since creating and registering are free, many nodes
sending them at once can use up the 300 a minute: new assets and multisigs
are then delayed while it lasts.
The assets module holds no coins: a transfer that pays it, or spends a coin
it holds, is refused.

Each witness answers from its own stores; a spend it has not received yet is
missing there until it does, and a keeper holds only the records of the
recipients it is responsible for. The schemas of these documents are in
`apps/node/src/witness_json.hpp`.

Only the node ids listed in the network's policy file (`witnesses` in
`networks/<name>`) may be witnesses. Every node ignores the witness role on any
other node. A listed node runs the witness only when it holds the role (the
foundation's `ganesha` preset includes it) and its config has a `[witness]`
section:

```toml
[witness]
listen = "::"   # "::" or "0.0.0.0" for all interfaces, or one address
port = 7776
```

Without that section the role stays off. The endpoint has no TLS and no access
control: put it behind a reverse proxy and restrict it with a firewall.

On a private network, `TIER_WITNESSES` (comma-separated 64-hex node ids)
replaces the allowlist. On `mainnet` and `testnet` it is ignored.

## Network isolation

A node joins exactly one network (cluster). The default is `mainnet`. Set a
different name for a test or private network:

```toml
# /etc/tier/tierd.toml
network = "lab"
seeds = ["10.0.0.10:7777", "10.0.0.11:7777"]
```

Network names use lowercase letters, digits, and hyphens, up to 32 characters.
Nodes on different networks cannot complete the transport handshake, even if
they share a seed address. `network` can also be selected with `TIER_NETWORK`.

The mainnet bootstrap seeds are compiled into the release binary. Other
networks have no baked-in seed list. `seeds` (or `TIER_SEEDS`) replaces the
baked list completely; an empty list leaves the node isolated and does not
fall back to mainnet. For private networks, configure the same network name
and reachable seed addresses on all nodes.

The optional software-version window is `min,max`, with an inclusive lower
bound and exclusive upper bound. For example, `1.4.0,1.5.0` accepts `1.4.x`.
An operator can set `version_range` in the node config or use
`TIER_VERSION_RANGE`; `tierd networks` shows the policy compiled into the
running binary. This is an operator compatibility policy, not an
authentication or security boundary.

## Connectivity and delivery

Nodes communicate over QUIC. A client discovers other clients through the
communicator presence service, then tries a direct connection. Hole punching
helps when both clients are behind NAT. If a direct path cannot be established,
a communicator may relay the end-to-end sealed message.

Punching is limited so that it cannot be used to make nodes dial addresses of
someone else's choosing. A node dials on a punch signal only if the signal
comes from a communicator, a reply only answers its own punch request of the
last 10 seconds, it takes one request from the same peer at most every 2
seconds, and it dials on at most 10 requests a second, at most 5 of them
relayed by one communicator (replies to its own requests do not count against
that). A communicator relays
the same request (sender and target) at most every 2 seconds and at most 10
requests a second from one sender.

A node learns its own reachable addresses from its peers: each peer tells it
the address it sees the node at, and the node signs them into its record (with
any concrete bind address first). Peers vote by network, a /24 for IPv4 and a
/48 for IPv6, so many keys from one network count once. A peer reports only the
address of the family it is connected over. Once an address of one
family is confirmed from two networks, addresses of that family seen from only
one are not advertised; at most 4 addresses of each family are advertised,
the most confirmed first. A peer that disconnected still counts for an hour,
but only for a family that no connected peer reports, so after an IP change
the new address replaces the old one as soon as a peer sees it. A new address is
added to the node's record at once; a change that drops an address from the
record is made at most once every 10 seconds, and one in between goes out when
the 10 seconds are over.

Messages from `tier` clients (the messenger, the wallet's parcels) reach
offline recipients: the recipient's home node keeps them in its mailbox, or
keepers keep them for up to 30 days (see [Nodes and roles](#nodes-and-roles)), until the client
takes them. Apps on a node's admin socket, such as `tier-agent`, are
online-only: the recipient must be connected when a message arrives. A
messenger delivery receipt means the recipient's client stored the message,
not that a person has read it. See
[Messenger](messenger.md) and [Agent](agent.md) for application-specific
behavior.

`tier` clients attach to the node's client socket, normally
`/run/tierd/client.sock`. Any local user may connect; a client proves that it
holds its key. The node keeps at most 64 client connections, at most 8 from one
local user, closes a connection that has not authenticated within 10 seconds,
and closes a connection that stops reading once 16 MiB wait for
it. Queued mail stays in the mailbox and comes again on the next connection; a
client that reads gets all of it, in order.

The mailbox has limits, set in the `[mailbox]` table of `/etc/tier/tierd.toml`.
Defaults: 64 MiB and 10000 messages queued per recipient (`max_bytes`,
`max_messages`), 4 GiB queued for all recipients together (`max_total_bytes`;
half of it is open to any recipient, the other half is split into an equal
share of each client registered on the node at the time, so mailboxes filled
on purpose do not stop mail to the rest; a recipient that is not registered
has no share and gets mail only while the open half has room), a queued message
is kept 30 days (`ttl_days`), and the node
keeps records of at most 10000 clients, and as many delegations
(`max_clients`). One local user keeps at most a tenth of them (1000 by
default), so no user's keys can fill the node. A client that has not
connected for `ttl_days` and has no mail left in its queue is forgotten: its
record and delegation are dropped, the node no longer takes in mail for it, and
its place is free for a new client. Mail queued for a client is kept its full
`ttl_days` either way. A message that does not fit is refused, and nothing
queued earlier is dropped for it. A `tier` client whose message is refused leaves it
with the recipient's keepers. A message relayed from another node into a full
mailbox is dropped, and the node logs the count once an hour.

Mail is kept for a client of the node, one that registered or delegated there
(every `tier` client does both on connect). For a connected client that did
neither, mail is queued only while it is connected: it is dropped when its last
connection closes, and on a node restart.

## Node administration

The daemon exposes a local Unix admin socket, normally
`/run/tierd/tierd.sock`. `tierctl` uses it to inspect and manage the local node:

```sh
sudo tierctl id
sudo tierctl peers
sudo tierctl user ls
```

`tierctl peers` reports counts from this node's local membership view and lists
infrastructure peers. It summarizes and hides peers whose only role is `client`;
the client-only counts are local, not a global network census.

The node's identity and its local hosted-user identities are persisted on that
host. Keep backups and access controls appropriate for those identity files.

For installation and upgrades, see [Install](install.md).
