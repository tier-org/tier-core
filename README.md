# tier-core

Tier is an early-stage peer-to-peer network for encrypted applications. This
repository contains the node daemon, the node administration tool, the `tier`
client and the `tier-agent` application.

## What works today

- `tierd` joins a Tier network and maintains peer discovery over QUIC.
- User messages are end-to-end encrypted. Communicators help clients discover
  one another and relay sealed messages when a direct connection is unavailable.
- `tier` is the user client: identities, messages, an interactive terminal
  messenger (`tier messenger`) and a wallet. Keys stay with the client; the
  node only relays sealed messages and keeps them in a mailbox until the
  recipient's client connects.
- `tier-agent` sends and collects best-effort host telemetry.

Telemetry is online-only. Payment, validator, keeper, and block-relay services
are not implemented; role names in configuration do not imply those services
are available.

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
