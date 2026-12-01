#!/bin/sh
# tier-agent exec source: emit this host's current state as tier-agent
# line-protocol on stdout, one sample per line. tier-agent runs this script once
# per `interval` (see the [agent] exec = ... config key) and ships the result.
#
# Format: "<gauge|event> <key> <value>". Gauges are rewritable (last value wins),
# so re-emitting the same keys each tick just refreshes them on the collector.
# Dependency-light: /proc and coreutils only. Keys are namespaced "host.*".
set -eu

# Load average (1-minute) and running/total process counts.
if [ -r /proc/loadavg ]; then
  set -- $(cat /proc/loadavg)
  echo "gauge host.load1 $1"
  echo "gauge host.load5 $2"
  echo "gauge host.procs $4"   # e.g. "2/431" running/total
fi

# Memory: used percentage from MemTotal/MemAvailable.
if [ -r /proc/meminfo ]; then
  total=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
  avail=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
  if [ -n "${total:-}" ] && [ -n "${avail:-}" ] && [ "$total" -gt 0 ]; then
    used_pct=$(awk "BEGIN{printf \"%.1f\", (($total-$avail)/$total)*100}")
    echo "gauge host.mem_used_pct $used_pct"
  fi
fi

# Root filesystem usage percentage.
if command -v df >/dev/null 2>&1; then
  root_pct=$(df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print $5}')
  [ -n "${root_pct:-}" ] && echo "gauge host.disk_root_pct $root_pct"
fi

# Uptime in whole seconds.
if [ -r /proc/uptime ]; then
  up=$(awk '{printf "%d", $1}' /proc/uptime)
  echo "gauge host.uptime_s $up"
fi

# Report systemd unit states as gauges (1 = active, 0 = not).
if command -v systemctl >/dev/null 2>&1; then
  ssh_found=0
  ssh_active=0
  for unit in ssh.service sshd.service; do
    load_state=$(systemctl show --property=LoadState --value "$unit" 2>/dev/null || true)
    [ -n "$load_state" ] && [ "$load_state" != "not-found" ] || continue
    ssh_found=1
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      ssh_active=1
      break
    fi
  done
  if [ "$ssh_found" -eq 1 ]; then
    echo "gauge host.unit.ssh $ssh_active"
  else
    echo "gauge host.unit.ssh 0"
  fi

  if systemctl is-active --quiet tierd 2>/dev/null; then
    echo "gauge host.unit.tierd 1"
  else
    echo "gauge host.unit.tierd 0"
  fi
fi
