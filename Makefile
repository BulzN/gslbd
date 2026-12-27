# Developer entry points. Production target is Linux; on macOS the Linux-only
# targets run in Docker with the host module cache mounted.

TEST_IMAGE ?= gslbd-test
# safe.directory: in CI the checkout belongs to the runner user, not to root in
# the container, and git then refuses to give go build the VCS revision.
RUN_FLAGS  := --rm -v "$(CURDIR)":/src -v "$(shell go env GOMODCACHE)":/go/pkg/mod -w /src -e GOFLAGS=-mod=mod \
	-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src
DOCKER     := docker run $(RUN_FLAGS) $(TEST_IMAGE)
# apparmor=unconfined: Docker's default AppArmor profile denies the mount that
# ip netns add needs, even with CAP_SYS_ADMIN (Ubuntu hosts, CI included).
PRIV       := docker run --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN \
	--ulimit memlock=-1 --security-opt apparmor=unconfined --device /dev/net/tun $(RUN_FLAGS) $(TEST_IMAGE)

.PHONY: all test lint secrets fuzz bench dst determinism test-image e2e e2e-local loadtest chaos bpf corpus image k8s-e2e vuln vex sbom check

all: check

# The tools are pinned, so a new linter release cannot turn main red
# overnight. Bump them on purpose.
GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION   := v1.11.0
OSV_SCANNER_VERSION   := v2.8.1
GITLEAKS_VERSION      := v8.30.1
GOLANGCI_LINT         := $(CURDIR)/.bin/$(GOLANGCI_LINT_VERSION)/golangci-lint
GITLEAKS              := $(CURDIR)/.bin/gitleaks-$(GITLEAKS_VERSION)/gitleaks

# Unit tests. The e2e package is left to make e2e, whose image has the tools
# the suite drives (delv, unbound, iproute2). On Linux, go test ./... would
# run it a second time.
test:
	go test -race -count=1 $$(go list ./... | grep -v '/e2e$$')

# Installed rather than go run, because GOOS=linux would cross-compile the
# linter itself.
$(GOLANGCI_LINT):
	GOBIN=$(dir $@) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

lint: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) run ./...
	GOOS=linux $(GOLANGCI_LINT) run ./...

$(GITLEAKS):
	GOBIN=$(dir $@) go install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)

# No secret in any commit of any branch, nor in what is staged or changed
# but not yet staged: run it after git add and before git commit. A public
# test vector is marked gitleaks:allow on its line; .gitleaksignore lists
# the commits that hold one from before the mark.
secrets: $(GITLEAKS)
	$(GITLEAKS) git --no-banner --redact --log-opts="--all" .
	$(GITLEAKS) git --no-banner --redact --pre-commit --staged .
	$(GITLEAKS) git --no-banner --redact --pre-commit .

fuzz:
	go test ./internal/dnsserver -run '^$$' -fuzz FuzzHandle -fuzztime 60s

bench:
	go test ./internal/dnsserver -run '^$$' -bench Handle -cpu 1,4,8

# Deterministic simulation (internal/sim): the real health checker, DNS
# answer path, RRL and DNSSEC signer in wasip1 under wazero, the seed the
# only source of time and randomness. A failing seed is shrunk and printed
# with its replay command. The run is CPU bound: 256 seeds took 5.5 to over
# 10 minutes on the same 4-CPU CI runner type, so go test's default
# 10-minute timeout is not a budget.
SEEDS ?= 256
dst:
	go test ./internal/sim -count=1 -timeout 30m -v -run 'TestDST|TestFailureDetectorQoS' -dst.seeds=$(SEEDS)

# The rendezvous hashing vectors on six architectures (qemu in Docker):
# the same bits on arm64, amd64, s390x, ppc64le, riscv64 and 386.
determinism:
	scripts/determinism.sh

# The container the Linux suites run in (e2e/image/Dockerfile); cached.
test-image:
	docker build -q -t $(TEST_IMAGE) e2e/image >/dev/null

# The compiled XDP program, see bpf below. Make needs this before the rules that use it.
BPF := $(addprefix internal/xdpfilter/bpf/filter_,el.o eb.o)

# End-to-end suite against the real binary (race-enabled), in Linux.
e2e: test-image $(BPF)
	$(DOCKER) go test -count=1 -v ./e2e

# Same, when already on Linux.
e2e-local:
	go test -count=1 -v ./e2e

# Per-node capacity at zero errors: the E2E load test with an optimised
# (non-race) binary. Same-host loopback; real capacity needs separate load
# generators and a real NIC (see docs/measurements.md).
loadtest: test-image $(BPF)
	$(DOCKER) sh -c 'E2E_NORACE=1 E2E_LOAD_SECONDS=10 go test -count=1 -v -run LoadZeroErrors ./e2e'

# The chaos suite with network faults (tc netem on loopback) and the XDP
# pre-filter (BPF_PROG_TEST_RUN, attach to lo): needs CAP_NET_ADMIN,
# CAP_BPF and iproute2, so it runs in a container with those capabilities.
chaos: test-image $(BPF)
	$(PRIV) sh -c 'go test -count=1 -v ./internal/xdpfilter ./internal/anycast && go test -count=1 -v -run "Chaos|XDP" ./e2e'

# Regenerate the scapy packet corpus of the XDP filter. The expectations in
# internal/xdpfilter/testdata/corpus.py are written by hand, the packets by
# scapy. Commit the result.
corpus: test-image
	$(DOCKER) sh -c 'python3 internal/xdpfilter/testdata/corpus.py > internal/xdpfilter/testdata/corpus.jsonl'

# The XDP program, for both byte orders, from its C source. The objects are not
# committed, because nobody can review a binary. The Dockerfile has the same
# command for a release.
bpf: $(BPF)
internal/xdpfilter/bpf/filter_%.o: internal/xdpfilter/bpf/filter.c | test-image
	$(DOCKER) sh scripts/bpf-build.sh $* $@

# OCI image (Red Hat hardened static base, FIPS module, non-root, pinned digests).
# The index covers the platforms those bases publish: amd64, arm64, s390x.
# ppc64le and riscv64 are not in the base, so they are not in the image.
# dist/ is gitignored. gslbd:dev is the host platform, for kind and sbom.
PLATFORMS ?= linux/amd64,linux/arm64,linux/s390x
HOST_PLATFORM ?= linux/$(shell docker version --format '{{.Server.Arch}}')
BUILDER ?= linux_builder
image:
	mkdir -p dist
	rm -rf dist/gslbd-oci
	docker buildx build --builder $(BUILDER) \
		--platform $(PLATFORMS) \
		--provenance=false --sbom=false \
		-o type=oci,tar=false,dest=dist/gslbd-oci \
		.
	docker buildx imagetools inspect oci-layout://$(CURDIR)/dist/gslbd-oci
	docker buildx build --builder $(BUILDER) \
		--platform $(HOST_PLATFORM) \
		--provenance=false --sbom=false \
		-t gslbd:dev --load \
		.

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

# Dependencies, by the policy in CONTRIBUTING.md. govulncheck fails on a known
# vulnerability that the code can reach. osv-scanner fails on any, reachable or
# not, on a module reported as malicious (OpenSSF malicious-packages), and on a
# license that is not in the list. An exception goes into osv-scanner.toml, with
# its reason.
LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,ISC,Apache-2.0
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	go run github.com/google/osv-scanner/v2/cmd/osv-scanner@$(OSV_SCANNER_VERSION) scan source --licenses="$(LICENSES)" -L go.mod

# OpenVEX: the known vulnerabilities in the dependencies, and whether gslbd is
# affected. No entries: none is known.
vex:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -format openvex ./cmd/gslbd

# Everything a change must pass before it counts as done.
check: lint secrets vuln test dst e2e chaos k8s-e2e
