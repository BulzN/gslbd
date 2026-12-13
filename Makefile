# Developer entry points. Production target is Linux; on macOS the Linux-only
# targets run in Docker with the host module cache mounted.

TEST_IMAGE ?= gslbd-test
RUN_FLAGS  := --rm -v "$(CURDIR)":/src -v "$(shell go env GOMODCACHE)":/go/pkg/mod -w /src -e GOFLAGS=-mod=mod
DOCKER     := docker run $(RUN_FLAGS) $(TEST_IMAGE)
PRIV       := docker run --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN $(RUN_FLAGS) $(TEST_IMAGE)

.PHONY: all test lint fuzz bench dst test-image e2e e2e-local loadtest chaos generate image k8s-e2e vuln sbom check

all: check

test:
	go test -race -count=1 ./...

lint:
	golangci-lint run ./...
	GOOS=linux golangci-lint run ./...

fuzz:
	go test ./internal/dnsserver -run '^$$' -fuzz FuzzHandle -fuzztime 60s

bench:
	go test ./internal/dnsserver -run '^$$' -bench Handle -cpu 1,4,8

# Deterministic simulation (internal/sim): the real health checker, DNS
# answer path, RRL and DNSSEC signer in wasip1 under wazero, the seed the
# only source of time and randomness. A failing seed is shrunk and printed
# with its replay command.
SEEDS ?= 256
dst:
	go test ./internal/sim -count=1 -v -run 'TestDST|TestFailureDetectorQoS' -dst.seeds=$(SEEDS)

# The container the Linux suites run in (e2e/image/Dockerfile); cached.
test-image:
	docker build -q -t $(TEST_IMAGE) e2e/image >/dev/null

# End-to-end suite against the real binary (race-enabled), in Linux.
e2e: test-image
	$(DOCKER) go test -count=1 -v ./e2e

# Same, when already on Linux.
e2e-local:
	go test -count=1 -v ./e2e

# Per-node capacity at zero errors: the E2E load test with an optimised
# (non-race) binary. Same-host loopback; real capacity needs separate load
# generators and a real NIC (see README, Capacity).
loadtest: test-image
	$(DOCKER) sh -c 'E2E_NORACE=1 E2E_LOAD_SECONDS=10 go test -count=1 -v -run LoadZeroErrors ./e2e'

# The chaos suite with network faults (tc netem on loopback) and the XDP
# pre-filter (BPF_PROG_TEST_RUN, attach to lo): needs CAP_NET_ADMIN,
# CAP_BPF and iproute2, so it runs in a container with those capabilities.
chaos: test-image
	$(PRIV) sh -c 'go test -count=1 -v ./internal/xdpfilter && go test -count=1 -v -run "Chaos|XDP" ./e2e'

# Regenerate the XDP objects (bpf2go) after editing internal/xdpfilter/bpf.
generate: test-image
	$(DOCKER) sh -c 'cd internal/xdpfilter && go generate ./...'

# OCI image (Red Hat hardened static base, FIPS module, non-root, pinned digests).
image:
	docker build -t gslbd:dev .

# SBOM and CVE scan of that image. Syft and Grype are pinned by digest.
# A High or Critical in a Go module that has a fixed release fails the
# target. Findings in the pinned Red Hat base are written to dist/ and
# printed; they are not a failed build.
SYFT_IMAGE  := anchore/syft@sha256:825cad3a952c87676a6d07e9a3bb05ac9c401d598360070e970aa46d54c1727e
GRYPE_IMAGE := anchore/grype@sha256:e4e8ddb34f01da61a7b25155dcd71a1851802077a564b624c61f2f534d9c9c0b
sbom: image
	mkdir -p dist
	go mod verify
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$(CURDIR)/dist":/out $(SYFT_IMAGE) gslbd:dev -o spdx-json=/out/gslbd.spdx.json
	docker run --rm -v "$(CURDIR)/dist":/out $(GRYPE_IMAGE) sbom:/out/gslbd.spdx.json -o json --file /out/grype.json
	python3 scripts/grype-gate.py dist/grype.json

# Real Kubernetes API server (kind) with the restricted Pod Security
# Standard enforced: rollout, DNS, metrics, disruption, ConfigMap reload.
k8s-e2e:
	./scripts/kind-e2e.sh

# Known vulnerabilities in the dependency graph and the standard library.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Everything a change must pass before it counts as done.
check: lint vuln test dst e2e chaos k8s-e2e
