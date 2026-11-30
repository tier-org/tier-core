# tier-messenger

`tier-messenger` is the interactive terminal messenger included in the Tier
package. It connects to a local `tierd` over its Unix admin socket. The daemon
must be running and connected to the same Tier network as the people you want
to reach.

Start it in a terminal:

```sh
tier-messenger
```

If the node has no hosted user identity, the messenger creates one. If it has
several, select one or specify it explicitly:

```sh
tier-messenger --as <64-hex-user-id>
```

The identity is local to the node unless you export/import it through the
administration tools. To add a contact, use `:contacts/add` and enter their
full user ID. Verify that ID with the person over a separate trusted channel;
the in-app verified marker is a reminder, not an independent identity check.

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

Messages are end-to-end sealed for the recipient and authenticated by the
sender's identity. Clients use communicator-assisted discovery; when possible,
the message travels directly between nodes, with a sealed relay fallback.

Delivery is best-effort and online-only. The recipient's messenger (or another
subscriber for that user) must be connected to receive a message. A check mark
means the recipient node delivered it to a live subscriber; it is not a read
receipt. Offline messages are not queued by the network.

Contacts, names, settings, and conversation history are stored locally in
SQLite, normally at
`$XDG_DATA_HOME/tier-messenger/store.db` or
`$HOME/.local/share/tier-messenger/store.db`. They are not stored by the
network. Override the database or admin socket when needed:

```sh
tier-messenger --db /path/to/store.db
tier-messenger --sock /path/to/tierd.sock
tier-messenger --version
```

See [Install](install.md) for package installation and
[The Tier network](network.md) for network behavior and limitations.
