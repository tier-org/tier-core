# tier messenger

`tier messenger` is the interactive terminal messenger in the `tier` client. It
reaches the network through the local `tierd` gateway socket
(`/run/tierd/client.sock`, or `$TIER_CLIENT_SOCK`). The daemon must be running
and on the same Tier network as the people you want to reach.

Your identity lives on your side, not in the node: `tier` keeps the keys in
`~/.tier/messenger/keystore/` (or `$TIER_HOME`), encrypted with a passphrase,
and seals and signs every message itself. `tierd` only forwards sealed blobs.

Create an identity once, then start the messenger with its label:

```sh
tier messenger id new alice   # asks for a passphrase, prints your tier address
tier messenger id show alice  # print the address again
tier messenger alice          # asks for the passphrase once per session
```

`id`, `send` and `recv` are subcommands of `tier messenger`, so they cannot be
used as labels.

To add a contact, use `:contacts/add` and enter their tier address (a 58-character
bech32m string with a checksum, so a typo is rejected). Verify it with the person over a separate trusted channel; the in-app verified marker
is a reminder, not an independent identity check. A contact becomes reachable
once their client has connected to the network at least once.

For scripts, `tier messenger send` and `tier messenger recv` send and print messages without
the interface (see `tier` with no arguments). `tier wallet` uses the same
addresses: `tier wallet pay <label> <address> <amount>`.

## Using the interface

The interface is keyboard-driven and modal:

| Key | Action |
| --- | --- |
| `j` / `k` or arrow keys | Move through the contact/chat list |
| `i` or `Enter` | Compose a message |
| `Enter` while composing | Send |
| `Esc` | Return to normal mode |
| `:` | Enter a command |
| `?` | Show the in-app help |
| `:q` | Quit |

Common commands:

| Command | Action |
| --- | --- |
| `:profile` | Show your user ID |
| `:profile/name <name>` | Set your local display name |
| `:contacts/add` | Add a contact by ID and name |
| `:contacts/rename` / `:contacts/remove` | Edit the selected contact |
| `:contacts/verify` | Toggle the selected contact's verified marker |
| `:contacts/suite <suite>` | Set a suite for that contact (`default` clears the override) |
| `:set suite <suite>` | Set the default suite |
| `:password/set` / `:password/off` | Enable or disable the local UI lock |

Supported suites are `classical`, `hybrid`, and `pq`; `hybrid` is the default.
The lock is local application access control; it does not encrypt the
messenger's database. Use operating-system account security or disk encryption
to protect local history.

## Delivery and local data

Messages are end-to-end sealed for the recipient and signed by the sender's
identity. If the recipient's client is not connected, the message waits in the
mailbox of their node and is delivered when the client connects. A check mark
means the recipient's client received the message; it is not a read receipt.

Contacts, names, settings, and conversation history are stored locally in
SQLite at `~/.tier/messenger/<network>.db`. They are not stored by the network.
Override the database when needed:

```sh
tier messenger alice --db /path/to/store.db
```

See [Install](install.md) for package installation and
[The Tier network](network.md) for network behavior and limitations.
