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
| `vendor/ftxui`   | Git submodule        | `tier-messenger` terminal UI              |
| `vendor/sqlite`  | Checked in (amalgamation) | `tierctl` wallet and messenger stores |

## Getting the source

```sh
git clone --recurse-submodules https://github.com/tier-org/tier-core.git
cd tier-core
```

In an existing clone, or after a pull that adds or moves a submodule:

```sh
git submodule update --init --recursive
```

The build version is derived from the nearest `vX.Y.Z` Git tag, so the clone
needs its tags. A shallow clone or a source tree without `.git` fails at
configure time; see [Troubleshooting](#troubleshooting).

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
| `TIER_MESSENGER`        | `ON`    | Build `tier-messenger`. Turn off for a node-only build without FTXUI. |
| `TIER_FUZZ`             | `OFF`   | Build the libFuzzer targets in `fuzz/`. Requires Clang. |
| `TIER_VERSION_OVERRIDE` | empty   | Use this version string instead of deriving one from Git. |

The defaults are the strict development settings that the CI `test` job uses.
The release build turns sanitizers and `-Werror` off.

### Outputs

| Binary           | Path in the build directory  |
|------------------|------------------------------|
| `tierd`          | `apps/node/tierd`            |
| `tierctl`        | `apps/cli/tierctl`           |
| `tier-messenger` | `apps/messenger/tier-messenger` |
| `tier-agent`     | `apps/agent/tier-agent`      |
| `tier-vanity`    | `apps/vanity/tier-vanity`    |
| `tier`           | `apps/tier/tier`             |

Each binary prints its embedded version with `--version`.

## Unit tests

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
  --build-arg TIER_VERSION_OVERRIDE="$(git describe --tags --abbrev=0 | sed 's/^v//')" .
mkdir -p out
docker run --rm -v "$PWD/out:/out" tier-build sh -c 'cp /src/build/*.deb /out/'
```

The Docker build context excludes `.git`, so the version has to be passed in
as `TIER_VERSION_OVERRIDE`. `test/net/build.sh` shows how to derive the full
development version (`X.Y.Z-dev.N+gHASH`) on the host.

## Running the CI gates in Docker

The root `Makefile` reproduces the CI jobs in `.github/workflows/ci.yml` inside
the same Ubuntu images the runners use. Nothing is built on the host, and the
results do not depend on the host compiler.

| Target            | CI job | What it does |
|-------------------|--------|--------------|
| `make run-unit`   | `test` | Ubuntu 22.04, Debug with sanitizers and `-Werror`, full `ctest` |
| `make run-e2e`    | `e2e`  | Clean-room binaries, then the Docker mesh gates listed below |
| `make run-fuzz`   | `fuzz` | Clang with sanitizers, each libFuzzer target for 30 seconds |
| `make run-tidy`   | `tidy` | Ubuntu 24.04, clang-tidy 18, every finding is an error |
| `make run-tests`  | all    | All four gates in sequence, with a summary table at the end |
| `make report`     | -      | Print the last `run-tests` summary again |
| `make ci-images`  | -      | Rebuild the two runner images |

The images are defined in `test/ci/Dockerfile.ubuntu22` and
`test/ci/Dockerfile.ubuntu24`. They copy the source tree in at image build
time, so every run starts from a clean checkout of your working tree (minus
anything in `.dockerignore`). Logs, the JUnit report, the fuzz corpus and any
crash artifacts go to `test/ci/artifacts/`.

These targets build with as many parallel jobs as the machine has cores and
set no memory limit. On machines with little RAM, see
[Low Memory Build](#low-memory-build).

## End-to-end tests

The end-to-end tests in `test/net/` start small Tier networks in Docker
containers and drive them with `tierctl`. Each network runs on an internal
Docker bridge with no route to the internet, uses a private network name
(`TIER_NETWORK=localnet`) and replaces the baked-in production seeds with
`TIER_SEEDS`. The tests cannot reach the public Tier network.

| Script            | In CI | What it checks |
|-------------------|-------|----------------|
| `e2e.sh`          | yes   | Four-node dual-stack mesh converges; sealed messages in every crypto suite are delivered |
| `e2e-roles.sh`    | yes   | Client-to-client discovery through communicators |
| `e2e-multi.sh`    | yes   | Several user identities hosted on one node |
| `e2e-mesh.sh`     | yes   | All-role mesh: delivery and receipts |
| `e2e-agent.sh`    | yes   | `tier-agent` telemetry through a communicator to a collector |
| `e2e-payments.sh` | yes   | Spending genesis coins and rejecting double spends |
| `e2e-wallet.sh`   | no    | `tierctl wallet`: delivery, multi-hop spend, offline recipient and resend |

`make run-e2e` runs every script marked "In CI". Run any script directly to run
it on its own:

```sh
./test/net/e2e.sh
```

Each script tears its containers down on exit, including on failure. Most
scripts accept timeouts and switches as environment variables, documented in
the header comment of each script.

### Where the binaries come from

The containers run Ubuntu 22.04. By default `test/net/build.sh` builds `tierd`
and `tierctl` in the clean-room image (`packaging/Dockerfile.build`), so the
binaries match that glibc.

To save the rebuild, pass binaries you have already built:

```sh
TIERD_BIN=$PWD/build-release/apps/node/tierd \
TIERCTL_BIN=$PWD/build-release/apps/cli/tierctl \
  ./test/net/e2e-wallet.sh
```

`e2e-agent.sh` also takes `TIER_AGENT_BIN`. The binaries must be a static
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

### Hard memory cap in Docker

Docker applies the same kind of limit per container with `-m` and
`--memory-swap` (set both to the same value to disallow swap). This also gives
binaries built against Ubuntu 22.04 glibc, which the end-to-end tests need.

Build the runner image once:

```sh
docker build -f test/ci/Dockerfile.ubuntu22 -t tier-ci-ubuntu22:latest .
```

Then build with the source mounted read-only and the build directory on disk.
Running as your own user keeps the output files owned by you. The container
has no `.git`, so pass the version explicitly:

```sh
version="$(git describe --tags --abbrev=0 | sed 's/^v//')"
mkdir -p build-docker

docker run --rm -m 1g --memory-swap 1g \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/src:ro" -v "$PWD/build-docker:/build" \
  tier-ci-ubuntu22:latest sh -c "
    cmake -S /src -B /build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DTIER_SANITIZE=OFF -DTIER_WERROR=OFF \
      -DTIER_VERSION_OVERRIDE=$version \
      -DCMAKE_EXE_LINKER_FLAGS='-static-libgcc -static-libstdc++' &&
    cmake --build /build -j1 --target tierd tierctl tier-agent"
```

Run the end-to-end tests with those binaries, so that `build.sh` skips its own
uncapped clean-room build:

```sh
TIERD_BIN=$PWD/build-docker/apps/node/tierd \
TIERCTL_BIN=$PWD/build-docker/apps/cli/tierctl \
TIER_AGENT_BIN=$PWD/build-docker/apps/agent/tier-agent \
  make run-e2e
```

The containers of the test networks themselves are small and need no limit.

The unit test gate works the same way with a Debug build:

```sh
mkdir -p build-docker-debug

docker run --rm -m 1g --memory-swap 1g \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/src:ro" -v "$PWD/build-docker-debug:/build" \
  tier-ci-ubuntu22:latest sh -c "
    cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Debug \
      -DTIER_VERSION_OVERRIDE=$version &&
    cmake --build /build -j1 &&
    ctest --test-dir /build -j1 --output-on-failure"
```

## Developer scripts

Wrappers in `scripts/` for day-to-day work. They cap memory and build
parallelism, keep going past a failed suite or gate, and end with a summary
table. Logs go to `test/ci/artifacts/logs/`.

| Script | What it runs |
|---|---|
| `scripts/dev_rebuild.sh` | host build (Debug, sanitizers) under a memory cap |
| `scripts/dev_test_unit.sh [ctest args]` | rebuild, then ctest on the host |
| `scripts/dev_test_e2e.sh [gates]` | Docker e2e gates: `ci` (default), `all`, or names |
| `scripts/dev_test_fuzz.sh` | the fuzz gate (`make run-fuzz`) with a container memory cap |
| `scripts/dev_test_tidy.sh` | the clang-tidy gate (`make run-tidy`) with a container memory cap |
| `scripts/dev_test.sh [suites]` | `unit e2e fuzz tidy` in sequence, one summary |

e2e gate names: `mesh roles multi allroles agent payments` (the CI set) and
`wallet` (not in CI). Examples:

```sh
scripts/dev_test_unit.sh -R 'gateway|tier'
scripts/dev_test_e2e.sh payments wallet
scripts/dev_test.sh unit tidy
JOBS=2 MEM_MAX=3G scripts/dev_test.sh
```

All of them read `JOBS` (build parallelism, default 4) and `MEM_MAX` (memory
cap, default 4G; `0` disables it). For the e2e gates the cap is `JOBS` only:
`docker build` cannot be memory-limited under BuildKit. `dev_test_unit.sh` uses
the host compiler; for the exact CI unit job (Ubuntu 22.04, GCC 11) run
`make run-unit`.

## Troubleshooting

**`vendor/<name> is empty; run git submodule update --init ...`**
A submodule is not checked out. Run `git submodule update --init --recursive`.

**`Cannot determine version: no reachable vX.Y.Z tag`**
The clone has no tags (shallow clone, or tags not fetched). Run
`git fetch --tags`, or configure with `-DTIER_VERSION_OVERRIDE=X.Y.Z`.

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
