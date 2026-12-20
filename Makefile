# Convenience wrappers around the CI gates in .github/workflows/ci.yml and the
# Docker mesh harness in test/net. The run-* targets reproduce the four CI jobs
# locally in the same Ubuntu images the runners use (22.04 for test/e2e/fuzz,
# 24.04 for tidy); nothing is built on the host:
#
#   make run-tests    # unit + e2e + fuzz + tidy, compact report at the end
#   make run-unit     # Debug + ASan/UBSan + ctest
#   make run-e2e      # clean-room binaries + all five Docker e2e gates
#   make run-fuzz     # nine libFuzzer targets, 30s each
#   make run-tidy     # clang-tidy 18 with warnings-as-errors
#   make report       # reprint the last run-tests summary
#   make docker-ipv6  # one-time Docker daemon setup for the e2e gates

CI_IMAGE_22 ?= tier-ci-ubuntu22:latest
CI_IMAGE_24 ?= tier-ci-ubuntu24:latest
FUZZ_ARTIFACTS ?= test/ci/artifacts
# Extra `docker run` flags for the gate containers, e.g. a memory cap
# (scripts/dev_test_*.sh set --memory). JOBS, if set in the environment, is
# passed in and caps build parallelism; unset (CI) means unbounded as before.
DOCKER_RUN_FLAGS ?=

E2E_SCRIPTS := e2e.sh e2e-roles.sh e2e-multi.sh e2e-mesh.sh e2e-agent.sh e2e-payments.sh

.PHONY: help ci-images ci-image-22 ci-image-24 \
        run-tests run-unit run-e2e run-fuzz run-tidy report docker-ipv6 \
        e2e e2e-agent localnet-up localnet-status localnet-down

# Images carry the source via COPY (see .dockerignore), so every gate gets a
# fresh checkout and writes only inside the container.
ci-images: ci-image-22 ci-image-24

ci-image-22:
	docker build -f test/ci/Dockerfile.ubuntu22 -t $(CI_IMAGE_22) .

ci-image-24:
	docker build -f test/ci/Dockerfile.ubuntu24 -t $(CI_IMAGE_24) .

help:
	@echo "make run-tests    - all gates; final table in test/ci/artifacts/summary.md"
	@echo "make run-unit     - CI ubuntu-22.04: Debug + ASan/UBSan + ctest"
	@echo "make run-e2e      - clean-room binaries and the five Docker e2e gates"
	@echo "make run-fuzz     - CI ubuntu-22.04: nine libFuzzer targets, 30s each"
	@echo "make run-tidy     - CI ubuntu-24.04: clang-tidy 18, warnings as errors"
	@echo "make report       - reprint the last run-tests summary"
	@echo "make ci-images    - rebuild the two runner images"
	@echo "make docker-ipv6  - one-time Docker daemon setup for e2e"
	@echo "make e2e|e2e-agent|localnet-up|localnet-status|localnet-down - manual mesh harness"

# Sequential on purpose: the gates share the Docker daemon and CPU. run-gates.sh
# keeps each gate's output in test/ci/artifacts/logs and prints one final table.
run-tests:
	@bash test/ci/run-gates.sh

# CI job "test": Debug with the project defaults (sanitizers on, Werror on).
run-unit: ci-image-22
	mkdir -p $(FUZZ_ARTIFACTS)
	docker run --rm -e QUIET -e JOBS $(DOCKER_RUN_FLAGS) -v "$(abspath $(FUZZ_ARTIFACTS)):/artifacts" \
		$(CI_IMAGE_22) bash test/ci/run-unit.sh

# CI job "e2e": every mesh gate. Do NOT pass host-built binaries here: CI builds
# them on ubuntu-22.04, but a newer host links glibc >2.35 and tierd then dies in
# the ubuntu:22.04 runtime image. Without the env vars, test/net/build.sh does the
# clean-room Ubuntu 22.04 build, which is the local equivalent of CI's runner.
# Docker IPv6 must be enabled once first (make docker-ipv6).
run-e2e:
	@for t in $(E2E_SCRIPTS); do echo "== $$t =="; ./test/net/$$t || exit 1; done

# CI job "fuzz": Clang + sanitizers inside the 22.04 image. Corpus and any
# timeout/crash artifacts land in $(FUZZ_ARTIFACTS) for post-mortem analysis.
run-fuzz: ci-image-22
	mkdir -p $(FUZZ_ARTIFACTS)
	docker run --rm -e QUIET -e JOBS $(DOCKER_RUN_FLAGS) -v "$(abspath $(FUZZ_ARTIFACTS)):/artifacts" \
		$(CI_IMAGE_22) bash test/ci/run-fuzz.sh

# CI job "tidy": Clang build for a complete compile database, then clang-tidy 18.
run-tidy: ci-image-24
	mkdir -p $(FUZZ_ARTIFACTS)
	docker run --rm -e QUIET -e JOBS $(DOCKER_RUN_FLAGS) -v "$(abspath $(FUZZ_ARTIFACTS)):/artifacts" \
		$(CI_IMAGE_24) bash test/ci/run-tidy.sh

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
