# tier-core

Tier is an early-stage peer-to-peer network for encrypted applications and
payments. This repository contains the node daemon (`tierd`), the node
administration tool (`tierctl`), the `tier` client, the `tier-agent`
application and `tier-vanity`, a tool that finds identities with a chosen
address prefix or suffix.

## What works today

- `tierd` joins a Tier network and maintains peer discovery over QUIC.
- User messages are end-to-end encrypted. Communicators help clients discover
  one another and relay sealed messages when a direct connection is unavailable.
- `tier` is the user client: an interactive terminal messenger
  (`tier messenger`) and a wallet (`tier wallet`), each with its own
  identities. Keys stay with the client. Nodes only carry sealed messages: a
  message for an offline recipient waits in the mailbox of the recipient's
  node, or with keepers for up to 30 days, until the recipient's client
  connects.
- Payments: transfers are confirmed by the validator committee named in the
  network's genesis, without blocks. The wallet pays, receives and keeps
  coins, and multisig wallets (`tier wallet multisig`) pay out after a
  threshold of signer approvals.
- Keepers, validators of the committee, store data for others: multisig
  coins and parcels, and messages for offline recipients.
- `tier-agent` sends and collects best-effort host telemetry.

Telemetry is online-only. Block relay (the transmitter role) is not
implemented yet; that role name in configuration does not imply the service is
available. New validators join the network before they join the committee: see
[Running an early validator](docs/validator.md).

## Get started

For supported Ubuntu packages and update instructions, see
[Install](docs/install.md). To build from source, see
[Building and testing](docs/build.md). For configuring or understanding a node, start with
[The Tier network](docs/network.md). To run a validator for the network, follow
[Running an early validator](docs/validator.md).

Application guides:

- [Messenger](docs/messenger.md)
- [Agent and collector](docs/agent.md)

## Build and test

The project requires a C++20 compiler, CMake 3.25+, Git, Perl, and the
repository submodules. On Debian or Ubuntu:

```sh
sudo apt-get install build-essential cmake git ninja-build perl
git clone --recurse-submodules https://github.com/tier-org/tier-core.git
cd tier-core
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The default build enables AddressSanitizer and UndefinedBehaviorSanitizer.
Release package instructions and node configuration are in the linked guides.

[Building and testing](docs/build.md) covers build options, release builds,
running the CI gates and end-to-end tests in Docker, and building on machines
with limited memory.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Vendored
dependencies retain their own licenses.
