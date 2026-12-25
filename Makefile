# Entry points for building and testing. Two kinds:
#
# Host (fast edit-build-test loop, your compiler, under a memory cap):
#   make build        # incremental Debug + ASan/UBSan build in build/
#   make unit         # build, then ctest (ARGS='-R gateway' to filter)
#
# CI gates (the GitHub jobs, in the same Ubuntu images: 22.04 for unit/e2e/
# fuzz, 24.04 for tidy). The source is mounted, not copied, and each gate keeps
# its build directory in build-ci/<gate>/, so a rerun rebuilds only what
# changed. CLEAN=1 wipes that directory first (a from-scratch run, as in CI):
#   make run-tests    # unit + e2e + fuzz + tidy, summary table at the end
#                     # PARALLEL=1: builds at once, then e2e beside the rest
#   make run-unit     # Debug + ASan/UBSan + ctest
#   make run-e2e      # e2e binaries (22.04) + the Docker e2e gates
#   make run-fuzz     # libFuzzer targets, 30s each
#   make run-tidy     # clang-tidy 18 with warnings-as-errors
#   make report       # reprint the last run-tests summary
#   make docker-ipv6  # one-time Docker daemon setup for the e2e gates
#
# Resource limits (for a small host):
#   JOBS=N            build parallelism (host and containers); unset = all cores
#                     in the containers, 4 on the host
#   MEM_MAX=4g        memory cap: the containers of run-unit/fuzz/tidy and the
#                     e2e binary build, and the host build (default 4G there)
# e.g.  JOBS=2 MEM_MAX=4g make run-tests

CI_IMAGE_22 ?= tier-ci-ubuntu22:latest
CI_IMAGE_24 ?= tier-ci-ubuntu24:latest
FUZZ_ARTIFACTS ?= test/ci/artifacts
BUILD_CI ?= build-ci
JOBS ?=
MEM_MAX ?=
CLEAN ?=
ARGS ?=
# Extra `docker run` flags for the gate containers.
DOCKER_RUN_FLAGS ?=
export JOBS MEM_MAX

# The e2e gates: every test/net/e2e*.sh, each also a step of the GitHub e2e
# job (test/ci/check-e2e-gates.sh fails the run otherwise). Override to run a
# subset, e.g. E2E_SCRIPTS=e2e-wallet.sh.
E2E_SCRIPTS ?= e2e.sh e2e-roles.sh e2e-multi.sh e2e-mesh.sh e2e-agent.sh e2e-payments.sh e2e-clients.sh e2e-wallet.sh e2e-multisig.sh

# --init: a real PID 1 in the container, so Ctrl+C stops the gate. Runs as the
# calling user so build-ci/ and the artifacts stay owned by them.
DOCKER_RUN = docker run --rm --init \
	--user "$$(id -u):$$(id -g)" -e HOME=/tmp \
	-e QUIET -e JOBS -e PHASE -e CTCACHE_DISABLE -e TIER_VERSION_OVERRIDE \
	$(if $(MEM_MAX),--memory=$(MEM_MAX) --memory-swap=$(MEM_MAX)) \
	$(DOCKER_RUN_FLAGS) \
	-v "$(CURDIR):/src:ro" -v "$(abspath $(FUZZ_ARTIFACTS)):/artifacts"

# Prepare build-ci/<gate> (wiped with CLEAN=1) and the artifacts directory.
define gate_dirs
	@$(if $(CLEAN),rm -rf "$(BUILD_CI)/$(1)";) mkdir -p "$(BUILD_CI)/$(1)" "$(FUZZ_ARTIFACTS)"
	@# Old runs wrote artifacts as root; files we cannot overwrite would fail the gate.
	@find "$(FUZZ_ARTIFACTS)" -maxdepth 2 -type f ! -user "$$(id -u)" -delete 2>/dev/null || true
endef

E2E_BIN = $(abspath $(BUILD_CI)/e2e)

.PHONY: help build unit ci-images ci-image-22 ci-image-24 \
        run-tests run-unit run-e2e run-e2e-bins run-fuzz run-tidy report docker-ipv6 \
        e2e e2e-agent localnet-up localnet-status localnet-down \
        playground-up playground-tmux playground-addrs playground-status playground-down playground-reset

help:
	@sed -n '1,26p' Makefile | sed 's/^# \{0,1\}//'

# --- host ------------------------------------------------------------------

build:
	scripts/dev_rebuild.sh

unit:
	scripts/dev_test_unit.sh $(ARGS)

# --- CI gates in Docker ----------------------------------------------------

ci-images: ci-image-22 ci-image-24

ci-image-22:
	docker build -f test/ci/Dockerfile.ubuntu22 -t $(CI_IMAGE_22) test/ci

ci-image-24:
	docker build -f test/ci/Dockerfile.ubuntu24 -t $(CI_IMAGE_24) test/ci

# Gates run one after another by default; PARALLEL=1 runs them side by side
# (see docs/build.md). Output streams to the terminal and to
# test/ci/artifacts/logs/; a table ends the run.
run-tests:
	@bash test/ci/run-gates.sh

# CI job "test": Debug with the project defaults (sanitizers on, Werror on).
run-unit: ci-image-22
	$(call gate_dirs,unit)
	$(DOCKER_RUN) -e BUILD_DIR=/build -v "$(abspath $(BUILD_CI)/unit):/build" \
		$(CI_IMAGE_22) bash /src/test/ci/run-unit.sh

# The binaries the e2e gates stage, built like CI job "e2e" in the 22.04 image
# (a host build would link a newer glibc and fail in the 22.04 runtime images).
run-e2e-bins: ci-image-22
	$(call gate_dirs,e2e)
	$(DOCKER_RUN) -e BUILD_DIR=/build -v "$(E2E_BIN):/build" \
		$(CI_IMAGE_22) bash /src/test/ci/build-e2e.sh

# CI job "e2e": every mesh gate, stopping at the first failure. Docker IPv6
# must be enabled once first (make docker-ipv6).
run-e2e: run-e2e-bins
	@bash test/ci/check-e2e-gates.sh
	@set -e; total=$(words $(E2E_SCRIPTS)); n=0; for t in $(E2E_SCRIPTS); do \
		n=$$((n + 1)); start=$$(date +%s); \
		echo "== e2e [$$n/$$total] $$t =="; \
		if TIERD_BIN="$(E2E_BIN)/apps/node/tierd" \
		TIERCTL_BIN="$(E2E_BIN)/apps/cli/tierctl" \
		TIER_AGENT_BIN="$(E2E_BIN)/apps/agent/tier-agent" \
		TIER_BIN="$(E2E_BIN)/apps/tier/tier" \
		./test/net/$$t; then \
			echo "== e2e [$$n/$$total] $$t: ok in $$(( $$(date +%s) - start ))s =="; \
		else \
			echo "== e2e [$$n/$$total] $$t: FAILED in $$(( $$(date +%s) - start ))s (later scripts not run) =="; \
			exit 1; \
		fi; \
	done

# CI job "fuzz": Clang + sanitizers inside the 22.04 image. Corpus and any
# timeout/crash artifacts land in $(FUZZ_ARTIFACTS) for post-mortem analysis.
run-fuzz: ci-image-22
	$(call gate_dirs,fuzz)
	$(DOCKER_RUN) -e BUILD_DIR=/build -v "$(abspath $(BUILD_CI)/fuzz):/build" \
		$(CI_IMAGE_22) bash /src/test/ci/run-fuzz.sh

# CI job "tidy": Clang build for a complete compile database, then clang-tidy 18.
run-tidy: ci-image-24
	$(call gate_dirs,tidy)
	$(DOCKER_RUN) -e BUILD_DIR=/build -v "$(abspath $(BUILD_CI)/tidy):/build" \
		$(CI_IMAGE_24) bash /src/test/ci/run-tidy.sh

# Reprint the last report without rerunning anything.
report:
	@test -f $(FUZZ_ARTIFACTS)/summary.md && cat $(FUZZ_ARTIFACTS)/summary.md \
		|| echo 'no summary yet: run make run-tests'

# One-time host setup needed by run-e2e. Restarts Docker.
docker-ipv6:
	sudo mkdir -p /etc/docker
	@[ -f /etc/docker/daemon.json ] || echo '{}' | sudo tee /etc/docker/daemon.json >/dev/null
	merged="$$(sudo jq '. + {experimental: true, ipv6: true, "fixed-cidr-v6": "fd00:d0cc::/64", ip6tables: true}' /etc/docker/daemon.json)"; \
	echo "$$merged" | sudo tee /etc/docker/daemon.json >/dev/null; \
	sudo systemctl restart docker || { sudo journalctl -xeu docker.service --no-pager | tail -n 60; exit 1; }; \
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do docker info >/dev/null 2>&1 && break; sleep 1; done; \
	docker info >/dev/null

# Build, converge, assert full discovery + dual-stack, tear down. Non-zero exit
# on failure - run this before cutting a release. Uses the default 'build' dir.
e2e:
	./test/net/e2e.sh

# tier-agent telemetry gate: agent -> communicator relay -> collector, read back
# through the collector query socket (IPv4-only, no daemon IPv6 setup needed).
e2e-agent:
	./test/net/e2e-agent.sh

# A local, isolated four-node mesh for manual inspection.
localnet-up:
	./test/net/localnet.sh up

localnet-status:
	./test/net/localnet.sh status

localnet-down:
	./test/net/localnet.sh down

# Mainnet-like local playground (test/net/playground/README.md). Reuses the
# build-ci/e2e binaries; run `make run-e2e-bins` first.
PLAYGROUND = TIERD_BIN="$(E2E_BIN)/apps/node/tierd" TIERCTL_BIN="$(E2E_BIN)/apps/cli/tierctl" \
	TIER_BIN="$(E2E_BIN)/apps/tier/tier" ./test/net/playground/playground.sh
playground-up:
	$(PLAYGROUND) up
playground-tmux:
	$(PLAYGROUND) tmux
playground-addrs:
	$(PLAYGROUND) addrs
playground-status:
	$(PLAYGROUND) status
playground-down:
	$(PLAYGROUND) down
playground-reset:
	$(PLAYGROUND) reset
