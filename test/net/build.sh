#!/usr/bin/env bash
# Stage the tierd + tierctl binaries into test/net/bin and build the localnet
# runtime image (tier-localnet:latest).
#
# The runtime image is Ubuntu 22.04, matching the released .deb, so the binaries
# must share that glibc floor (2.35). By default they are built in the clean-room
# image (packaging/Dockerfile.build), exactly as the release is - a host build on
# a newer distro would link a newer glibc and fail to start in the container.
#
# Set TIERD_BIN and TIERCTL_BIN to reuse binaries already built on a 22.04 host
# (e.g. the release workflow's build/ on the ubuntu-22.04 runner); the clean-room
# build is then skipped. TIER_BIN adds the `tier` client (needed by the gates
# that drive thin clients, e.g. e2e-clients.sh); without it the image has none.
#
# E2E_STAGED=1: test/ci/run-e2e.sh has already staged test/net/bin and built
# the image once for all the gates it runs at once; do nothing (restaging here
# would race the other gates).
set -euo pipefail

if [ "${E2E_STAGED:-0}" = 1 ]; then
  if ! docker image inspect tier-localnet:latest >/dev/null 2>&1; then
    echo "build.sh: E2E_STAGED=1 but there is no tier-localnet:latest image" >&2
    exit 1
  fi
  echo "== using the staged tier-localnet:latest (E2E_STAGED=1) =="
  exit 0
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"

: "${TIERD_BIN:=}"
: "${TIERCTL_BIN:=}"
: "${TIER_BIN:=}"

mkdir -p "$here/bin"
rm -f "$here/bin/tier"  # never ship a stale client from an earlier run

if [ -n "$TIERD_BIN" ] && [ -n "$TIERCTL_BIN" ]; then
  echo "== staging prebuilt binaries =="
  cp "$TIERD_BIN" "$here/bin/tierd"
  cp "$TIERCTL_BIN" "$here/bin/tierctl"
  if [ -n "$TIER_BIN" ]; then
    cp "$TIER_BIN" "$here/bin/tier"
  fi
else
  echo "== clean-room build (Ubuntu 22.04 glibc floor) =="
  # Version 0.0.0 unless TIER_VERSION_OVERRIDE is set (as for a release).
  docker build --build-arg "TIER_VERSION_OVERRIDE=${TIER_VERSION_OVERRIDE:-}" \
    --build-arg "JOBS=${JOBS:-}" \
    -f "$root/packaging/Dockerfile.build" -t tier-localnet-build "$root"
  cid="$(docker create tier-localnet-build)"
  trap 'docker rm "$cid" >/dev/null 2>&1 || true' EXIT
  docker cp "$cid:/src/build/apps/node/tierd" "$here/bin/tierd"
  docker cp "$cid:/src/build/apps/cli/tierctl" "$here/bin/tierctl"
  docker cp "$cid:/src/build/apps/tier/tier" "$here/bin/tier"
fi

echo "== building image tier-localnet:latest =="
docker build -t tier-localnet:latest -f "$here/Dockerfile" "$here"

# Rebuilding the images above moves the tags onto fresh images and leaves the
# previous layers dangling. Prune only ours (matched by the LABEL baked into
# both Dockerfiles), so repeated runs do not accumulate <none> images and no
# unrelated dangling images on the host are touched.
echo "== pruning this harness's dangling images =="
docker image prune -f --filter label=tier.harness=localnet >/dev/null 2>&1 || true
