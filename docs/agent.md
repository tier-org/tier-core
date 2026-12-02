# tier-agent

`tier-agent` sends host telemetry over Tier. It is an optional application in
the Tier package; installing it does not enable its services. Each monitored
host and the collector must have a running `tierd` and join the same network.

An **agent** emits samples. A **collector** receives and stores them. The
collector also exposes a local query socket and can serve an optional web
dashboard when `[web]` is present in its configuration. A manually configured
instance can use `role = "both"` to run an agent and collector on the same host.

## Quick start

Install the Tier package on the collector and every monitored host. On the
collector, bootstrap the service and copy the printed Tier user address:

```sh
sudo tier-agent bootstrap collector --enable-web-server
```

On each monitored host, replace `<COLLECTOR-ADDRESS>` with that address:

```sh
sudo tier-agent bootstrap client --collector=<COLLECTOR-ADDRESS>
```

Bootstrap creates the configs and identity seeds under `/etc/tier` and
`/var/lib/tier-agent`, then enables the matching systemd units. The collector
command enables the web server when `--enable-web-server` is supplied. The
packaged host metrics source reports load, memory, disk, uptime, and systemd
unit state every 15 seconds by default.

The web dashboard is disabled by default. `--enable-web-server` adds its
`[web]` configuration and starts it on `127.0.0.1:8080`. Forward that address
over SSH to access it remotely:

```sh
ssh -N -L 8080:127.0.0.1:8080 operator@collector
```

Then open `http://127.0.0.1:8080/`. To inspect the services:

```sh
systemctl status tier-agent@collector.service
systemctl status tier-agent@agent.service
```

If the collector was bootstrapped without `--enable-web-server`, add a `[web]`
section to `/etc/tier/collector.toml`. Restarting the collector applies the
settings and starts or stops the listener according to whether the section is
present:

```toml
[web]
bind_address = "127.0.0.1"
port = 8080

[collector]
query_socket = "/run/tier-agent/agent-query.sock"
```

```sh
sudo systemctl restart tier-agent@collector.service
```

## Agent Tier ID

Print the agent's 64-character hexadecimal user ID (the sender ID used by the
collector dashboard):

```sh
sudo tier-agent id
```

By default this reads `/etc/tier/agent.toml`. To show the collector identity
instead, or to use another config path, pass it explicitly:

```sh
sudo tier-agent id --config /etc/tier/collector.toml
```

## Web server address and port

The `[web]` section enables the listener. Configure it in
`/etc/tier/collector.toml`; if omitted from `[web]`, the bind address and port
default to `127.0.0.1:8080`. Use `0.0.0.0` to listen on all IPv4 interfaces or
`::` to listen on all IPv4 and IPv6 interfaces. You can also specify one IPv4
or IPv6 address. The setting accepts an IP address, not an interface name or
scoped link-local address:

```toml
[web]
bind_address = "0.0.0.0"
# Use "::" instead to listen on all IPv4 and IPv6 interfaces.
port = 8080
```

Restart the collector to apply the change:

```sh
sudo systemctl restart tier-agent@collector.service
```

The collector owns the web listener. Removing `[web]` and restarting the
collector stops listening; adding the section and restarting starts it.

From another host, open `http://<collector-ip>:<port>/` using the collector's
actual address. Bracket IPv6 addresses in URLs, for example
`http://[2001:db8::10]:8080/`. `0.0.0.0` and `::` are bind addresses, not
destination addresses.

The web server has no authentication or TLS. Binding to `0.0.0.0` or `::`
exposes telemetry to any host that can reach the port. Restrict access with a
firewall or place it behind a trusted reverse proxy that provides TLS and
authentication.

The dashboard can label expected senders and set freshness and refresh intervals
with an optional JSON file. Set its path using `dashboard_config` in `[web]`:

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

```toml
[web]
# Add this setting to the existing [web] section:
dashboard_config = "/etc/tier/fleet.json"
```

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

The optional web dashboard shows current gauges and recent events. It is a local
overview, not a time-series database: gauge history, alerting, and offline
replay are not provided.

## Extending telemetry

Use the agent's `exec` setting to collect samples from a local command. Adding a
collector destination requires an in-tree C++ sink implementation; third-party
sinks are not built in, and runtime-loadable plugins are not supported. See the
[Agent adapter guide](agent-adapters.md) for the current interface, integration
steps, constraints, and possible contribution areas.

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

The packaged systemd units are `tier-agent@agent.service` and
`tier-agent@collector.service`. They are
available for explicit activation; the package does not start them
automatically. See [Install](install.md) and
[The Tier network](network.md).
