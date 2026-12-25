# Building and testing tier-core

This guide covers building tier-core from source, running the unit tests, and
running the same test gates as CI, either on the host or inside Docker. If you
only want to run a node, use the packages described in [Install](install.md).

- [Requirements](#requirements)
- [Getting the source](#getting-the-source)
- [Building on the host](#building-on-the-host)
- [Unit tests](#unit-tests)
- [Release builds and packages](#release-builds-and-packages)
- [Running the CI gates in Docker](#running-the-ci-gates-in-docker)
- [End-to-end tests](#end-to-end-tests)
- [Fuzzing and static analysis](#fuzzing-and-static-analysis)
- [Low Memory Build](#low-memory-build)
- [Troubleshooting](#troubleshooting)

## Requirements

- Linux on x86-64. CI and the release build run on Ubuntu 22.04; Ubuntu 24.04
  and newer distributions also work for development builds.
- A C++20 compiler. CI uses the GCC that ships with Ubuntu 22.04. Fuzzing and
  clang-tidy need Clang.
- CMake 3.25 or newer, Git and Perl (the vendored OpenSSL build needs Perl).
- Optional: Ninja. Any CMake generator works; Ninja makes rebuilds faster and
  is what CI and the Docker images use.
- Docker with the Compose plugin, only for the Docker-based gates and the
  end-to-end tests.

On Debian or Ubuntu:

```sh
sudo apt-get install build-essential cmake git perl
sudo apt-get install ninja-build    # optional
```

Ubuntu 22.04 ships CMake 3.22, which is too old. Install a newer one from pip
(`pip3 install "cmake>=3.25"`) or from Kitware's APT repository.

All third-party dependencies are vendored, so no system libraries beyond the
C/C++ toolchain are needed:

| Path            | How it is provided   | Used for                                  |
|-----------------|----------------------|-------------------------------------------|
| `vendor/openssl` | Git submodule        | TLS and crypto primitives (built static)  |
| `vendor/ngtcp2`  | Git submodule        | QUIC transport                            |
| `vendor/lmdb`    | Git submodule        | Node coin store                           |
| `vendor/ftxui`   | Git submodule        | `tier messenger` terminal UI              |
| `vendor/sqlite`  | Checked in (amalgamation) | Wallet, messenger, mailbox, keeper and consensus stores |

## Getting the source

```sh
git clone --recurse-submodules https://github.com/tier-org/tier-core.git
cd tier-core
```

In an existing clone, or after a pull that adds or moves a submodule:

```sh
git submodule update --init --recursive
```

Builds report version `0.0.0`; only release builds carry a real version,
passed as `TIER_VERSION_OVERRIDE` by the release workflow. Tags, `.git` and the
clone depth do not matter for building.

## Building on the host

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j4
```

This uses the default generator (Unix Makefiles). With Ninja installed, add
`-G Ninja` to the first command. The generator is stored in the build
directory, so to switch generators remove the directory first.

`-j4` runs four compile jobs. See [Low Memory Build](#low-memory-build) before
raising it or using a bare `-j`.

`Debug` is the default build type when none is given. Build directories named
`build*` are ignored by Git, so you can keep several side by side (for example
`build` for Debug and `build-release` for Release).

### Build options

| Option                  | Default | Effect |
|-------------------------|---------|--------|
| `TIER_SANITIZE`         | `ON`    | Build Tier code with AddressSanitizer and UndefinedBehaviorSanitizer. Vendored code is never instrumented. |
| `TIER_WERROR`           | `ON`    | Treat compiler warnings as errors. |
| `TIER_MESSENGER`        | `ON`    | Build the `tier messenger` TUI into `tier`. Turn off for a build without FTXUI. |
| `TIER_FUZZ`             | `OFF`   | Build the libFuzzer targets in `fuzz/`. Requires Clang. |
| `TIER_VERSION_OVERRIDE` | empty   | Embed this version string instead of `0.0.0`. |

The defaults are the strict development settings that the CI `test` job uses.
The release build turns sanitizers and `-Werror` off.

### Outputs

| Binary           | Path in the build directory  |
|------------------|------------------------------|
| `tierd`          | `apps/node/tierd`            |
| `tierctl`        | `apps/cli/tierctl`           |
| `tier-agent`     | `apps/agent/tier-agent`      |
| `tier-vanity`    | `apps/vanity/tier-vanity`    |
| `tier`           | `apps/tier/tier`             |

Each binary prints its embedded version with `--version`.

## Unit tests

The everyday loop on the host: an incremental build under a memory cap, then
the tests.

```sh
make build                     # scripts/dev_rebuild.sh: Debug + sanitizers in build/
make unit                      # build, then ctest
make unit ARGS='-R gateway'    # extra arguments go to ctest
JOBS=2 MEM_MAX=3G make unit    # compile jobs and memory cap (defaults 4 and 4G)
TEST_JOBS=4 make unit          # parallel tests (default 1)
```

Or call ctest on an existing build directly:

```sh
ctest --test-dir build --output-on-failure
```

Useful variations:

```sh
ctest --test-dir build -j4                 # run tests in parallel
ctest --test-dir build -R seeds            # only tests whose name matches a regex
ctest --test-dir build -N                  # list tests without running them
ctest --test-dir build --output-junit test-results.xml
```

The unit and integration tests in `tests/` run real nodes, but only on the
loopback interface. They never contact the public network.

## Release builds and packages

The release build is static Release with sanitizers and `-Werror` off, and with
the C++ runtime linked statically:

```sh
cmake -S . -B build-release \
  -DCMAKE_BUILD_TYPE=Release \
  -DTIER_SANITIZE=OFF \
  -DTIER_WERROR=OFF \
  -DCMAKE_EXE_LINKER_FLAGS="-static-libgcc -static-libstdc++"
cmake --build build-release -j
cd build-release && cpack -G DEB
```

The binaries still link glibc dynamically, so they run only on systems with
the same or a newer glibc than the build host. Official packages are built on
Ubuntu 22.04 (glibc 2.35) so that they also run on 24.04. To produce the same
artifact on a newer host, use the clean-room image, which builds, runs the
unit tests and creates the `.deb`:

```sh
docker build -f packaging/Dockerfile.build -t tier-build \
  --build-arg TIER_VERSION_OVERRIDE=X.Y.Z .
mkdir -p out
docker run --rm -v "$PWD/out:/out" tier-build sh -c 'cp /src/build/*.deb /out/'
```

Builds report version `0.0.0` unless `TIER_VERSION_OVERRIDE` is given. The
release workflow passes the version from the release tag; pass it yourself only
when you build a package meant to carry a version.

## Running the CI gates in Docker

The root `Makefile` reproduces the CI jobs in `.github/workflows/ci.yml` inside
the same Ubuntu images the runners use, so the results do not depend on the
host compiler.

| Target            | CI job | What it does |
|-------------------|--------|--------------|
| `make run-unit`   | `test` | Ubuntu 22.04, Debug with sanitizers and `-Werror`, full `ctest` (tests in parallel, `JOBS` of them) |
| `make run-e2e`    | `e2e-build`, `e2e` | e2e binaries built in Ubuntu 22.04, then the Docker mesh gates listed below, all at once (in CI each script on its own machine) |
| `make run-fuzz`   | `fuzz` | Clang with sanitizers, each libFuzzer target for 30 seconds |
| `make run-tidy`   | `tidy` | Ubuntu 24.04, clang-tidy 18, every finding is an error; reruns re-check only changed files (see below) |
| `make run-tests`  | all    | All four gates in sequence (`PARALLEL=1`: partly at once, see below), with a summary table at the end |
| `make report`     | -      | Print the last `run-tests` summary again |
| `make ci-images`  | -      | Rebuild the two runner images |

The images (`test/ci/Dockerfile.ubuntu22`, `test/ci/Dockerfile.ubuntu24`) hold
only the toolchain. Each run mounts your working tree read-only at `/src` and a
build directory `build-ci/<gate>/` from the host, so a second run rebuilds only
what changed, exactly like a host build. `CLEAN=1` wipes the gate's build
directory first, for a from-scratch run like CI's.

Output streams to the terminal. `make run-tests` also keeps each gate's output
in `test/ci/artifacts/logs/<gate>-console.log`; a single gate writes its log
there only with `QUIET=1` (fuzz always keeps one log per target). The JUnit
report, the fuzz corpus and any crash artifacts are kept there too. Ctrl+C stops
the current gate and the rest of `run-tests`.

`make run-tidy` builds only the vendored OpenSSL (clang-tidy needs the compile
database and the headers, not the objects; the CI job does the same), and runs
clang-tidy through [ctcache](https://github.com/matus-chochlik/ctcache), pinned
in the 24.04 image: a file whose preprocessed source, flags and `.clang-tidy`
are unchanged since a clean check is skipped. Its cache is in
`build-ci/tidy/ctcache` (`CLEAN=1` empties it); `CTCACHE_DISABLE=1` checks every
file. The GitHub tidy job always checks every file.

Progress is printed as the run goes: `gate [N/M]` with each gate's outcome and
time, `e2e [N/M]` per e2e script, `N/M.` per step inside an e2e script, and
`fuzz [N/M]` per fuzz target. Every total is counted from the real list, never
written in.

`PARALLEL=1 make run-tests` shortens the run on a machine with many cores:

1. The CI images are built once.
2. Phase 1: the unit, fuzz, e2e-binary and tidy builds at once (and tidy's
   check), each build with a quarter of the cores and tidy, which compiles
   only OpenSSL, with half of them (`JOBS` overrides both).
3. Phase 2: the e2e gates, which wait on timeouts and so must not compete with
   compilers, beside the unit tests and the fuzz targets.

Each terminal line is prefixed with its gate (`[unit]`, `[e2e]`, ...), every
30 seconds a summary shows each gate's state, its last `[N/M]` position (e2e
script, fuzz target, ctest test or build step) and the last line of its log, and
the per-gate logs and the summary table are the same as in a sequential run. A
gate whose build failed is not run in phase 2. A single gate can be split the
same way: `PHASE=build make run-unit`, then `PHASE=test make run-unit`.

Without limits these targets build with as many parallel jobs as the machine
has cores. On a small host set `JOBS` and `MEM_MAX`, see
[Low Memory Build](#low-memory-build):

```sh
JOBS=2 MEM_MAX=4G make run-tests
```

## End-to-end tests

The end-to-end tests in `test/net/` start small Tier networks in Docker
containers and drive them with `tierctl` (and `tier`, in `e2e-clients.sh`,
`e2e-multisig.sh` and `e2e-instruments.sh`). Each network runs on its own internal Docker bridge and
subnet with no route to the internet, uses a private network name
(`localnet`) and replaces the baked-in production seeds with `TIER_SEEDS` or
the seeds of a mounted config. The tests cannot reach the public Tier network.

| Script            | What it checks |
|-------------------|----------------|
| `e2e.sh`          | Four-node dual-stack mesh converges; sealed messages in every crypto suite are delivered |
| `e2e-roles.sh`    | Client-to-client discovery through communicators |
| `e2e-multi.sh`    | Several user identities hosted on one node |
| `e2e-mesh.sh`     | All-role mesh: delivery and receipts |
| `e2e-agent.sh`    | `tier-agent` telemetry through a communicator to a collector |
| `e2e-payments.sh` | Spending genesis coins and rejecting double spends |
| `e2e-clients.sh`  | `tier messenger` and `tier wallet` between clients on different nodes: offline and live messages, receipts, payments (genesis, multi-hop, two-input, merge) |
| `e2e-wallet.sh`   | `tierctl wallet`: delivery, a stale copy's double spend rejected, multi-hop spend, offline recipient and resend |
| `e2e-multisig.sh` | The genesis 2-of-4 multisig through the live committee, registry shard and keepers: the executor lease, the multisig's coins from keepers, a payout paid by the executor's approval, a deposit kept by keepers, a 1000-payment payout list found with keepers (`--keep`), withdraw, an executor handover, a signer change (same address, old proposals stale, threshold 3), a cancel that takes the slot, the background executor (`multisig run --once`) and a message kept by keepers while the recipient's node is down |
| `e2e-instruments.sh` | An instrument (token) through the registry shard: create and show, a mint delivered, a payment of it (no TIER fee), an additional mint from a list and the supply cap, freeze and thaw, pause and unpause, a metadata update, a burn, the mint and freeze authorities handed to the genesis multisig (a mint, a seizure and a thaw by proposal and approval), a seizure by key with a coin commit the holder exported, and the update authority renounced |

Every script runs in CI and in `make run-e2e` (binaries from
`build-ci/e2e/`), all at the same time, so the e2e gate takes about as long as
the slowest script. In CI the job `e2e-build` builds the binaries once and the
job `e2e` runs every script on its own machine. `make run-e2e`
(`test/ci/run-e2e.sh`) stages the binaries and builds both runtime images once,
then starts every script on this machine with `E2E_STAGED=1`, which makes a
script skip its own staging. Each script has its own compose project, container
names, subnets and work dir, so they do not collide. Every output line is
prefixed with its script and kept in `test/ci/artifacts/logs/<script>.log`;
`e2e [N/M]` reports each script as it ends, a failure does not stop the others,
and the full log of every failed script is printed again at the end.
`E2E_JOBS=<n>` caps how many run at once (default: all), for a machine short of
CPU or memory, where the scripts' timeouts could otherwise fire. `test/ci/check-e2e-gates.sh` fails
both if a `test/net/e2e*.sh` is missing from `E2E_SCRIPTS` in the Makefile or
from the matrix of the e2e job in `.github/workflows/ci.yml`. To run a subset, list the scripts:

```sh
make run-e2e E2E_SCRIPTS=e2e-wallet.sh
make run-e2e E2E_SCRIPTS="e2e-payments.sh e2e-wallet.sh"
```

Run any script directly to run it on its own (it then does its own clean-room
build, see below):

```sh
./test/net/e2e.sh
```

Each script tears its containers down on exit, including on failure. Most
scripts accept timeouts and switches as environment variables, documented in
the header comment of each script.

### Where the binaries come from

The containers run Ubuntu 22.04, so the binaries must be built against its
glibc. `make run-e2e` builds them incrementally in the Ubuntu 22.04 CI image
(`test/ci/build-e2e.sh`, flags as in CI) and passes them to every script. A
script run on its own, without binaries passed in, makes `test/net/build.sh`
build `tierd`, `tierctl` and `tier` from scratch in the clean-room image
(`packaging/Dockerfile.build`).

To save the rebuild, pass binaries you have already built:

```sh
TIERD_BIN=$PWD/build-release/apps/node/tierd \
TIERCTL_BIN=$PWD/build-release/apps/cli/tierctl \
  ./test/net/e2e-wallet.sh
```

`e2e-agent.sh` also takes `TIER_AGENT_BIN`; `e2e-clients.sh`,
`e2e-multisig.sh`, `e2e-instruments.sh` and the playground need `TIER_BIN` (the `tier` client) with
them. The binaries must be a static
Release build (sanitizer builds do not start in the thin runtime image) made
against glibc 2.35 or older. A host build on a newer distribution links a newer
glibc and `tierd` fails to start in the container. On such a host, build them
in an Ubuntu 22.04 container as shown in
[Low Memory Build](#low-memory-build), or let `build.sh` do the clean-room
build.

### Docker IPv6

The mesh tests use dual-stack networks. Recent Docker releases (tested with
Docker 29) honour the per-network `enable_ipv6` setting without extra setup.
Older daemons, such as the one on the GitHub runners, need IPv6 enabled once
in `/etc/docker/daemon.json`; `make docker-ipv6` does that and restarts
Docker.

### A local network for manual testing

```sh
make localnet-up       # build and start an isolated four-node mesh
make localnet-status   # tierctl peers on every node
make localnet-down     # stop and remove it
```

`./test/net/localnet.sh logs` follows the daemon logs.

## Fuzzing and static analysis

Both need Clang and are easiest to run through `make run-fuzz` and
`make run-tidy`. To run them on the host, follow `test/ci/run-fuzz.sh` and
`test/ci/run-tidy.sh`, which contain the exact configure flags. Fuzz builds
need `-DTIER_FUZZ=ON -DTIER_SANITIZE=ON` and Clang, and are linked with
`-no-pie` (the script explains why).

The fuzz targets are listed only in `fuzz/CMakeLists.txt`. The `fuzz_all`
target builds all of them, and the runner (`test/ci/fuzz-targets.sh`) runs
every target that file declares. A new fuzzer needs only its
`add_executable`. A `fuzz/fuzz_*.cpp` without one fails the run.

## Low Memory Build

A full build can need a lot of RAM. A single compiler process for a Debug
build with sanitizers can take several hundred megabytes, and the defaults run
many of them at once:

- `cmake --build build -j` with no number means "no limit" for Make and
  "default" for Ninja, which is the number of cores plus two.
- The `make run-*` targets and `packaging/Dockerfile.build` also build with one
  job per core.

On a machine with 8 cores and 14 GB that is already busy, that is enough to
trigger the kernel OOM killer, which then kills other processes on the host
(browsers, editors), not only the compiler.

The steps below trade build time for a bounded memory footprint. They were
tested with a 1 GB cap: a full Debug build with sanitizers took about
5 minutes on an 8-core machine, and the full unit test suite passed under the
same cap.

### Keep the build directory off tmpfs

On many distributions `/tmp` is a tmpfs, so files written there live in RAM.
A build directory is 1.5 GB or more. In `/tmp` it competes with the compiler
for memory and counts against any cgroup memory limit, so a capped build gets
killed even though no single compiler process is large. Put build directories
on disk, for example inside the repository (`build-*/` is ignored by Git).
Check with:

```sh
df -h /tmp    # "tmpfs" in the first column means RAM
```

### Limit parallelism

The simplest step is to build with fewer jobs:

```sh
cmake --build build -j1
```

or, for every `cmake --build` in the shell:

```sh
export CMAKE_BUILD_PARALLEL_LEVEL=1
```

This does not limit the vendored OpenSSL step, which always runs one job per
core. It compiles C code with low memory use and fits within the 1 GB cap
above.

### Hard memory cap on the host

Limiting jobs does not guarantee anything. To make sure a build can never take
memory from the rest of the system, run it in its own cgroup with
`systemd-run`. If the build goes over the limit, the kernel kills a process
inside that cgroup only, and the build fails instead of the desktop.

```sh
systemd-run --user --scope -p MemoryMax=1G -p MemorySwapMax=0 \
  cmake --build build -j1

systemd-run --user --scope -p MemoryMax=1G -p MemorySwapMax=0 \
  ctest --test-dir build -j1 --output-on-failure
```

`MemorySwapMax=0` keeps the build from pushing the rest of the system into
swap. Raise `MemoryMax` together with the job count; 1 GB per job is a safe
starting point. A build killed by the limit shows up as
`Killed` or `Terminated` in the output, and
`journalctl --user -n 20` shows a line like
`run-...scope: Failed with result 'oom-kill'`.

Building with `-DTIER_SANITIZE=OFF` lowers memory use further, at the cost of
not catching memory errors in tests.

### Limit the make run-* gates

The CI gates build with as many jobs as the machine has cores, which is what
the CI runners want but can exhaust memory on a small host. Two variables cap
them; unset, the gates behave as in CI:

- `JOBS` - build (and clang-tidy and `ctest`) parallelism, passed into every
  gate container, the e2e binary build and the clean-room build. With
  `PARALLEL=1` it is per gate.
- `MEM_MAX` - hard memory cap (`docker run --memory`, swap disabled) for the
  unit, fuzz and tidy containers and the e2e binary build. The same variable
  caps the host build of `make build` / `make unit` (default 4G there).

```sh
JOBS=2 MEM_MAX=4G make run-tests
JOBS=1 MEM_MAX=3G make run-unit
```

If a container hits `MEM_MAX`, the compiler is killed and the gate fails;
lower `JOBS` first. The clean-room build of a
directly run e2e script is a `docker build`, which `MEM_MAX` cannot cap; use
`make run-e2e` instead. `DOCKER_RUN_FLAGS` passes any other flags to the gate
containers.

### Hard memory cap in Docker

Docker applies the same kind of limit per container with `-m` and
`--memory-swap` (set both to the same value to disallow swap). This also gives
binaries built against Ubuntu 22.04 glibc, which the end-to-end tests need.

Build the runner image once:

```sh
make ci-image-22
```

Then build with the source mounted read-only and the build directory on disk.
Running as your own user keeps the output files owned by you:

```sh
mkdir -p build-docker

docker run --rm -m 1g --memory-swap 1g \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/src:ro" -v "$PWD/build-docker:/build" \
  tier-ci-ubuntu22:latest sh -c "
    cmake -S /src -B /build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DTIER_SANITIZE=OFF -DTIER_WERROR=OFF \
      -DCMAKE_EXE_LINKER_FLAGS='-static-libgcc -static-libstdc++' &&
    cmake --build /build -j1 --target tierd tierctl tier-agent tier"
```

For `make run-e2e` this is not needed: it builds its binaries in the same
image and takes the same caps, `JOBS=1 MEM_MAX=1g make run-e2e`. The manual
build is for running one script on its own, so that `build.sh` skips its own
uncapped clean-room build:

```sh
TIERD_BIN=$PWD/build-docker/apps/node/tierd \
TIERCTL_BIN=$PWD/build-docker/apps/cli/tierctl \
TIER_BIN=$PWD/build-docker/apps/tier/tier \
  ./test/net/e2e-clients.sh
```

The containers of the test networks themselves are small and need no limit.

The unit test gate works the same way with a Debug build:

```sh
mkdir -p build-docker-debug

docker run --rm -m 1g --memory-swap 1g \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/src:ro" -v "$PWD/build-docker-debug:/build" \
  tier-ci-ubuntu22:latest sh -c "
    cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Debug &&
    cmake --build /build -j1 &&
    ctest --test-dir /build -j1 --output-on-failure"
```

## Troubleshooting

**`vendor/<name> is empty; run git submodule update --init ...`**
A submodule is not checked out. Run `git submodule update --init --recursive`.

**Build fails with a `-Werror=...` warning**
The default build treats warnings as errors, and CI builds with the GCC from
Ubuntu 22.04. A newer compiler can report warnings that CI does not. To get a
local build going, configure with `-DTIER_WERROR=OFF`, or downgrade a single
warning, for example `-DCMAKE_CXX_FLAGS=-Wno-error=sign-conversion`. Please fix
or report the warning so that CI stays clean.

**`The current CMakeCache.txt directory ... is different than the directory ... where CMakeCache.txt was created`**
(or `The source ... does not match the source ... used to generate cache`, or
`Not a file: .../CMakeFiles/VerifyGlobs.cmake`)
The build directory was configured from a different checkout path, for example
after the repository was copied or moved together with its `build*`
directories. CMake caches absolute paths, so such a directory cannot be reused.
Remove it and configure again:

```sh
rm -rf build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
```

**`CMake was unable to find a build program corresponding to "Ninja"`**
The command uses `-G Ninja` but Ninja is not installed. The
`CMAKE_C_COMPILER not set` errors that follow are a consequence of the same
failure. Either install `ninja-build` or drop `-G Ninja`, and remove the build
directory before configuring again.

**The build or the tests get killed, or the whole machine freezes**
The system ran out of memory. See [Low Memory Build](#low-memory-build).

**`tierd` exits immediately in an end-to-end test container**
The binaries were built on a host with a newer glibc than the Ubuntu 22.04
container, or they are a sanitizer build. Unset `TIERD_BIN`/`TIERCTL_BIN` to
let `build.sh` do the clean-room build, or build them in an Ubuntu 22.04
container.
