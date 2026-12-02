# Agent adapters

This guide describes the current extension points for telemetry sources and
collector destinations. It is for contributors changing the Tier source tree.
Adapters are not dynamically loaded plugins: a collector sink must be compiled
into `tier-agent`. A separately built adapter cannot currently be installed and
enabled at runtime.

## Current status

The agent can run a periodic source command. The collector currently registers
only the built-in local file store as a sink. The `Sink` interface is the
in-process extension point for adding more destinations; there are no built-in
Prometheus, InfluxDB, or OTLP sinks yet.

The collector stores gauges as a current-value snapshot and events in retained
segments under `/var/lib/tier-agent/data`. Its query socket and web dashboard
read from that store; a new sink does not automatically become visible through
those interfaces. The config parser currently accepts
`persistence = "keeper"`, but it is ignored and does not enable a Keeper
backend.

## Choose an extension point

### Telemetry source

Use the agent's `exec` setting when collecting data from another local
program. The command runs periodically, and its standard output is parsed as
one sample per line:

```text
gauge cpu.load 0.42
event deploy.release v1.2.3 started
```

`gauge` (or `g`) is a replaceable value; `event` (or `e`) is append-only.
Keys and values are strings. Blank lines and lines beginning with `#` are
ignored. See the packaged `host-metrics.sh` for a working source example and
[Agent configuration](agent.md#configuration-and-services) for configuring
`exec`.

This is a command-line source integration, not a collector storage adapter.
Delivery is online-only: samples are not spooled while the collector is
unavailable.

### Collector sink

Implement a C++ class deriving from `tier::agent::Sink` in
`apps/agent/src/sink.hpp`. The collector calls `write(sender_hex, envelope)`
for each accepted telemetry envelope after message-type filtering, the
`accept_from` check, duplicate filtering, and envelope decoding.

`sender_hex` is the authenticated sender's Tier user ID in hexadecimal.
`Envelope` contains a sender sequence number, capture timestamp, and samples.
Each sample has a kind (`gauge` or `event`), a key, and an opaque string value.
Gauges represent the latest value for a sender and key; events represent
append-only history. A backend adapter must document how it maps those
semantics to its own data model.

The smallest implementation shape is:

```cpp
#include <string>

#include "sink.hpp"

namespace tier::agent {

class ExampleSink final : public Sink {
 public:
  void write(const std::string& sender_hex,
             const Envelope& envelope) override;
  void flush() override;
};

}  // namespace tier::agent
```

`write()` runs synchronously on the collector's receive loop. Do not perform
blocking network I/O there: use a bounded queue and a worker for remote
backends. The current sink contract expects a bounded, drop-oldest queue for a
slow or unavailable destination. Make drops and backend failures observable;
`write()` has no error return channel. `flush()` is called during collector
shutdown. Any worker must stop cleanly, and shutdown flushing should have a
bounded wait.

Delivery is not exactly-once. Agents do not spool samples while offline, and
the collector's duplicate filter is bounded in-memory state. Do not promise
durable retries or exactly-once delivery unless the adapter implements and
tests those guarantees itself.

## Add a sink to Tier

1. Add the sink implementation under `apps/agent/src/` and add its source file
   to `apps/agent/CMakeLists.txt`.
2. If operators need to configure it, add typed fields to `Config`, parse and
   validate them in `config.cpp`, update
   `apps/agent/integrations/collector.toml` and
   `apps/agent/tier-agent.example.toml`, and add parser tests. Do not commit
   credentials; document a safe way for operators to provide secrets.
3. Construct the sink in `run_collector()` in `apps/agent/src/main.cpp` and
   add it to the `sinks` collection alongside the local store. Keep the sink
   object alive until all calls to `write()` and `flush()` have completed.
   Configuration is currently explicit C++ wiring; there is no plugin loader
   or automatic sink discovery.

   The registration point currently looks like:

   ```cpp
   std::vector<tier::agent::Sink*> sinks{&store};
   sinks.push_back(&remote_sink);
   ```

   `remote_sink` must be constructed in the same scope as `store` and remain
   alive for the collector loop.
4. Add focused tests for sample-to-backend mapping, queue bounds and drop
   behavior, shutdown flushing, configuration validation, and backend failure
   handling. Prefer a local mock endpoint over a live third-party service.
5. Build `tier-agent` and run the relevant CTest tests. Include setup,
   configuration, limitations, and verification steps in the adapter's docs.

Treat sample keys and values as input data, not trusted backend syntax. Escape
or encode them using the target protocol's rules. Avoid making assumptions
that all gauge values are numeric; samples may contain arbitrary text.

## Build and test

Run these commands from the repository root. The project requires CMake 3.25 or
newer, a C++20 compiler, and initialized submodules:

```sh
git submodule update --init --recursive
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build --target tier-agent test_agent_core -j2
ctest --test-dir build --output-on-failure
```

Add adapter-specific tests to `tests/` and register them in
`tests/CMakeLists.txt`. Use a mock backend in tests so they do not depend on
external services or credentials.

## Contribution ideas

The following are possible independent contributions, not commitments or
currently supported features:

- Prometheus remote-write sink
- OTLP metrics sink
- InfluxDB line-protocol sink
- Additional source-command examples for common host metrics

Before implementing a remote sink, describe its mapping for gauges and events,
configuration and secret handling, retry and drop behavior, and how operators
can verify delivery.
