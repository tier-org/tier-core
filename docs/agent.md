# tier-agent

`tier-agent` sends host telemetry over Tier. It is an optional application in
the Tier package; installing it does not enable its services. Each monitored
host and the collector must have a running `tierd` and join the same network.

An **agent** emits samples. A **collector** receives and stores them. The
collector also exposes a local query socket; an optional `tier-agent-view`
service provides a read-only web view. A manually configured instance can use
`role = "both"` to run an agent and collector on the same host.

## Quick start

Install the Tier package on the collector and every monitored host. On the
collector, bootstrap the service and copy the printed Tier user address:

```sh
sudo tier-agent bootstrap collector --view
```

On each monitored host, replace `<COLLECTOR-ADDRESS>` with that address:

```sh
sudo tier-agent bootstrap client --collector=<COLLECTOR-ADDRESS>
```

Bootstrap creates the configs and identity seeds under `/etc/tier` and
`/var/lib/tier-agent`, then enables the matching systemd units. The collector
command enables the web viewer when `--view` is supplied. The packaged host
metrics source reports load, memory, disk, uptime, and systemd unit state every
15 seconds by default.

The viewer listens on the collector's loopback interface at port 8080. Forward
it over SSH rather than exposing it publicly:

```sh
ssh -N -L 8080:127.0.0.1:8080 operator@collector
```

Then open `http://127.0.0.1:8080/`. Omit `--view` to run a collector without
the web service. To start or inspect the services:

```sh
systemctl status tier-agent@collector.service
systemctl status tier-agent@agent.service
systemctl status tier-agent-view.service
```

The viewer can label expected senders and set freshness and refresh intervals
with a JSON config passed using `--config`:

```json
{
  "stale_after_seconds": 60,
  "refresh_seconds": 10,
  "nodes": {
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": {
      "name": "edge-01",
      "tags": ["edge", "production"]
    }
  }
}
```

Run it manually with `tier-agent-view --config /etc/tier/fleet.json`, or set
that command in a systemd override for `tier-agent-view.service`. The viewer
binds to `127.0.0.1`; use an SSH tunnel to access it remotely.

## Samples and delivery

Custom sources can write one sample per line to standard input or be run as the
agent's periodic `exec` command:

```text
gauge cpu.load 0.42
gauge host.mem_used_pct 51.7
event deploy.release v1.2.3 started
```

`gauge` (or `g`) is a replaceable value: the newest value for a sender and key
is kept. `event` (or `e`) is an append-only event. Blank lines and lines
starting with `#` are ignored; the value is the rest of the line.

Telemetry delivery is best-effort and online-only. Samples sent while the
collector is unavailable are not spooled for later replay. Communicators relay
sealed data but cannot read its contents; the collector is the intended
recipient and stores the decoded samples.

## Reading collected data

The collector stores its local data under `/var/lib/tier-agent/data` by
default. Gauges are persisted as a snapshot; events are segmented and retained
according to the collector configuration (the default retention is seven
days). Read a snapshot from the collector host with:

```sh
sudo tier-agent query /run/tier-agent/agent-query.sock
sudo tier-agent query /run/tier-agent/agent-query.sock cpu
```

The optional viewer shows current gauges and recent events. It is a local
overview, not a time-series database: gauge history, alerting, and offline
replay are not provided.

## Configuration and services

Bootstrap writes `/etc/tier/agent.toml` and
`/etc/tier/collector.toml`. The packaged templates are under
`/usr/share/tier/agent/`; edit the active config and restart the associated
unit to apply changes. Common settings include:

```toml
# /etc/tier/agent.toml
role = "agent"

[agent]
collector = "tier1..."
interval = 15
exec = "/usr/libexec/tier/host-metrics.sh"
```

```toml
# /etc/tier/collector.toml
role = "collector"

[collector]
store = "/var/lib/tier-agent/data"
retention = "7d"
query_socket = "/run/tier-agent/agent-query.sock"
```

The packaged systemd units are `tier-agent@agent.service`,
`tier-agent@collector.service`, and `tier-agent-view.service`. They are
available for explicit activation; the package does not start them
automatically. See [Install](install.md) and
[The Tier network](network.md).
