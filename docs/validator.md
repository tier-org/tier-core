# Running an early validator

This guide covers running a validator node on the Tier network during its early
phase, from preparing the server to registering the node and backing up its
key.

Early validators keep the network running: client nodes connect to them,
communicators among them help clients find each other, and they relay traffic
when a direct connection is impossible. Payments are confirmed, and data is kept
by keepers, on the validator committee named in the network's genesis, which
today is run by the foundation. An early validator does not vote on payments or
store records until it joins the committee; its validator preset already
includes the keeper role, so no config change is needed then. See
[The Tier network](network.md) for what works today.

## Before you start

- **Running a validator is free during the early phase.** Later, staying in the
  validator set will require a deposit. See [What comes next](#what-comes-next).
- **Automatic updates are required.** New network features reach validators
  through package updates, and an outdated node may be refused by the network.
  Install with automatic updates on (step 3) and leave them on.
- **Some information is public.** Your node's IP addresses and node id are
  public on the network and in the [validator registry](../validators/README.md).
  The optional `operator` and `contact` fields you add there are public too.
- **The node key is valuable.** It is the node's identity, and future payouts to
  the node will be tied to it. Step 6 covers backing it up.

## Requirements

The requirements are sized for the network's growth target (around 100,000
clients messaging continuously, plus payments and keeper storage once the node
joins the committee), so a server
that meets them today will not need upgrading later.

| Resource | Requirement |
|---|---|
| CPU | 8 dedicated x86-64 cores, 3 GHz or faster. Per-core speed matters more than the number of cores. |
| Memory | 32 GB |
| Disk | 2 TB NVMe SSD; the option to grow it later is a plus. No network-attached HDD. |
| Network | 1 Gbit/s port, unmetered or at least 20 TB of traffic per month |
| IP address | Static public IPv4 or IPv6; both are strongly recommended. No NAT or carrier-grade NAT in front of the server. |
| Firewall | UDP port 7777 open inbound, over every IP version you have |
| OS | Ubuntu 24.04 LTS (noble), on KVM or bare metal. Container platforms such as OpenVZ or LXC are not supported. |
| Clock | Time synchronized by NTP (chrony or systemd-timesyncd) |

With an IPv6-only node, clients that only have IPv4 cannot reach it directly;
they use other validators instead. Having both IPv4 and IPv6 makes the node
useful to every client.

## Step 1. Prepare the server

Start from a fresh Ubuntu 24.04 install and update it:

```bash
sudo apt update && sudo apt full-upgrade -y
```

Make sure the clock is synchronized. The output must include
`System clock synchronized: yes`:

```bash
timedatectl
```

If it says `no`, enable NTP:

```bash
sudo timedatectl set-ntp true
```

## Step 2. Open the port

The node listens on UDP port 7777. With `ufw`:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 7777/udp
sudo ufw enable
```

If your provider also has a firewall in its control panel, allow inbound UDP
7777 there too, for IPv4 and IPv6.

## Step 3. Install tierd with automatic updates

Install from the Geek Foundation PPA with the validator preset and automatic
updates:

```bash
curl -fsSL https://raw.githubusercontent.com/GeekFoundation/tier-ppa/main/scripts/install.sh \
  | sudo bash -s -- --preset=validator --unattended-upgrade
```

The script:
- adds `ppa:geekfoundation/tier`;
- installs the `tierd` package;
- writes `/etc/tier/tierd.toml` with `preset = "validator"`;
- configures `unattended-upgrades` to install new `tierd` versions
  automatically.

Check that automatic updates cover the PPA. The script prints
`Automatic updates: enabled (unattended-upgrades)`, and this file exists:

```bash
ls /etc/apt/apt.conf.d/ | grep -i geekfoundation
```

Leave the configuration as installed. Do not switch the node to another preset
or to an explicit `roles` list: the validator preset is how new validator
features reach your node.

## Step 4. Start the node

```bash
sudo systemctl start tierd
sudo systemctl status tierd
```

The service is enabled at boot, so it starts again after a reboot. Follow the
log with:

```bash
sudo journalctl -u tierd -f
```

## Step 5. Check that the node works

Print the node id (64 hex characters). Write it down: you will need it to
identify your node.

```bash
sudo tierctl id
```

List the peers the node sees:

```bash
sudo tierctl peers
```

Within a minute you should see other infrastructure nodes, some of them marked
as connected.

Check that the node has learned its public addresses. The log should show a
line like `advertising addr=203.0.113.10:7777,[2001:db8::10]:7777` with your
server's real IPs:

```bash
sudo journalctl -u tierd | grep advertising
```

If the addresses do not appear or are wrong, check the firewall (step 2) and
that the server has no NAT in front of it.

## Step 6. Back up the node key

**The short way (tierd 0.8.4 and later):** one encrypted archive with the node
key, hosted user keys, agent keys, configs (`/etc/tier`) and every system
user's `tier` wallet and messenger keys and wallet database:

```bash
sudo tierctl backup                 # asks for a passphrase, writes ./tier-backup-<host>-<time>.tbk
sudo tierctl backup --full          # also the node state: mailbox, coin store, shard log, keeper records, messenger history
sudo tierctl backup --include=node,config     # only some categories (or --exclude=...)
```

Categories: `node`, `agent`, `config`, `wallet`, `messenger` (the default set),
plus `state` and `history` (added by `--full`). Databases are copied safely
while tierd runs. Copy the archive off the server and keep the passphrase
separately.

Restore puts back what is missing and never overwrites without being asked:

```bash
sudo tierctl restore tier-backup-....tbk --dry-run    # show the plan only
sudo systemctl stop tierd                             # node keys and state are restored with tierd stopped
sudo tierctl restore tier-backup-....tbk              # create missing files, keep existing ones
sudo tierctl restore tier-backup-....tbk --override   # also replace differing files (old ones kept as .bak-<time>)
sudo tierctl restore tier-backup-....tbk --full       # include state and history
sudo systemctl start tierd
```

Files of users that do not exist on the target machine are skipped. On a fresh
server, start and stop tierd once before restoring so systemd creates its state
directory.

Symbolic links inside a user's `~/.tier` are never followed, by backup or by
restore: a linked file or directory there is left out of the archive (backup
prints a line for each), and a
restore target that is a link, or lies behind one, is skipped (the plan says
so) rather than written through it.

The manual procedure below does the same for the node key alone.

The node key is a 32-byte file created on first start. It is the node's
identity: the node id is derived from it, the node signs with it, and future
payouts to the node will be tied to it. If you lose it, the node cannot be
restored under the same id. If someone copies it, they can impersonate your
node.

The key lives in `/var/lib/tier/node_key`. Because the service runs under a
dynamic user, the file is physically stored at
`/var/lib/private/tier/node_key`.

**Make an encrypted backup:**

```bash
sudo cat /var/lib/private/tier/node_key \
  | gpg --symmetric --cipher-algo AES256 --output ~/tier-node-key.gpg
```

Choose a strong passphrase and store it separately from the backup, for
example in a password manager.

**Copy the backup off the server**, for example from your own computer:

```bash
scp your-server:tier-node-key.gpg .
```

Keep at least two copies in different places (for example a password manager
attachment and an offline USB drive). Then delete the copy on the server:

```bash
rm ~/tier-node-key.gpg
```

**Check that the backup restores to the same id.** On any machine with `gpg`
and `tierd` installed, decrypt the backup to a temporary file and compare:

```bash
gpg --decrypt tier-node-key.gpg > /tmp/node_key && chmod 600 /tmp/node_key
TIER_ID_FILE=/tmp/node_key TIER_NETWORK=keycheck TIER_ADMIN_SOCK=/tmp/tierd-check.sock \
  timeout 3 tierd run 0 | grep 'node id'
shred -u /tmp/node_key
```

The printed id must match `sudo tierctl id` from step 5. This starts a second
node for three seconds on a private network named `keycheck`, so it never
connects to the real network with your key.

**Never send the key to anyone**, including the Tier team. Registration
(step 7) proves that you own the node without revealing the key.

### Restoring the key

To move the node to a new server, or to recover after a reinstall:
1. Do steps 1 to 3 on the new server.
2. Do not start the node yet. If it already started, stop it with
   `sudo systemctl stop tierd`.
3. Restore the key:

   The first command starts the node once so that systemd creates its state
   directory. The node creates a throwaway key, which the restore replaces.

   ```bash
   sudo systemctl start tierd && sudo systemctl stop tierd
   gpg --decrypt tier-node-key.gpg | sudo tee /var/lib/private/tier/node_key > /dev/null
   sudo chmod 600 /var/lib/private/tier/node_key
   sudo systemctl start tierd
   sudo tierctl id
   ```

   `tierctl id` must print your old node id.
4. If the server's IP addresses changed, register again (step 7).

Shut down the old server before starting the restored node: two nodes with the
same key on the network at once will conflict.

## Step 7. Register the node

Registration adds your node to the public
[validator registry](../validators/README.md) through a GitHub issue. You need
a GitHub account.

On the server, once step 5 shows the node's public addresses, run:

```bash
sudo tierctl validator-register
```

The node signs a registry entry with its key: the network, the key and its
public addresses. The command prints the entry and a link.

Open the link in a browser where you are signed in to GitHub. It opens the
registration form with the entry already filled in. Then:
1. Optionally fill in **Operator** (for example your GitHub handle or a name)
   and **Contact** (how to reach you about the node). Both are public.
2. Submit the issue.

If the link does not open, open the
[registration form](https://github.com/tier-org/tier-core/issues/new?template=register-validator.yml)
and paste the entry the command printed into it. Do not edit the entry: it is
signed, and any change invalidates it.

A bot checks the entry's signature and format and answers in the issue. If the
entry is valid, the bot opens a pull request that adds it to the registry. A
maintainer merges the pull request once the network's witnesses see your node
reachable at its registered addresses. You can watch that yourself on the
network status page, [explorer.tier.org](https://explorer.tier.org).

If your node's IP addresses change, run `sudo tierctl validator-register`
again and submit the new entry the same way; it replaces the old one.

## Step 8. Operate the node

- **Keep automatic updates on.** Updates install within a day of publication,
  and `tierd` restarts automatically. A short restart does not hurt the
  network.
- **Keep the node up.** The network's witnesses check every validator once a
  minute over each registered address and record its uptime. Uptime is the
  main criterion for the next phase. Your node's reachability, per address, and
  its uptime are on [explorer.tier.org](https://explorer.tier.org).
- **Watch the disk and memory.** Usage is low today; it grows once the node
  joins the committee and keeps a coin store and keeper records.
- **Plan maintenance.** Reboots and upgrades are fine. For long downtime, a
  heads-up through your `contact` channel helps.

Useful commands:

```bash
sudo systemctl status tierd      # service state
sudo journalctl -u tierd -f      # live log
sudo tierctl peers               # the node's view of the network
apt policy tierd                 # installed and available versions
```

## What comes next

The early phase is free. When the committee opens to validators beyond the
foundation, staying in the validator set will require a deposit, and the network will stop accepting validators without
one. Validators that kept a good uptime during the early phase are expected to
be eligible to receive coins toward that deposit. The address for them will be
derived from the node key, which is why step 6 matters. The exact criteria and
timeline will be announced; nothing in this guide is a commitment to pay.
