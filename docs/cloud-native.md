# Cloud-native and industry standards

There is no such thing as a CNCF-compliant application. The CNCF runs
conformance programmes for Kubernetes distributions, and graduation
criteria for projects, governance, a security audit, the OpenSSF Best
Practices badge. For a DNS server, the standards that do exist are the
ones below. The rows are here so that a claim can be checked, not so that
the word compliant can be printed on the page.

Each row says what was checked, and how. A gap means the work is not done.
It does not mean the work is half done.

## Runtime contract

| Standard | Requirement | gslbd | Verified by |
|---|---|---|---|
| OCI image spec | Portable image, labels | Multi-stage `Dockerfile` with `org.opencontainers.image.*` labels. `make image` writes an index of linux/amd64, linux/arm64, and linux/s390x. ppc64le and riscv64 are not in the Red Hat base, so they are not in the image. amd64 is `GOAMD64=v1` | `docker buildx imagetools inspect` on `dist/gslbd-oci` |
| Minimal, hardened image (CIS Docker Benchmark §4) | Non-root, minimal base, no shell, no secrets | Red Hat `hi/static`, UID/GID 65532, 50.8 MB (50,789,755 bytes measured, arm64). Builder `hi/go:1.27-fips-builder`. Both bases pinned by digest. The binary links Go Cryptographic Module v1.0.0 (`scripts/fips-module`) | Smoke test, `--read-only --cap-drop ALL --security-opt no-new-privileges`. `app.gslb.example.com` A returned a configured address. Startup log `fips140: true` |
| Kubernetes Pod Security Standards, **restricted** | runAsNonRoot, no privilege escalation, drop ALL capabilities, seccomp RuntimeDefault | `deploy/kubernetes/gslbd.yaml`. The namespace *enforces* restricted, so admission would reject a non-compliant pod | `make k8s-e2e` (kind) |
| Unprivileged ports | No capabilities for port 53 | Listens on 5353. The Service maps 53 → 5353 | kind |
| Probes | startup / readiness / liveness with distinct meanings | `/readyz` (serving, false during drain). `/healthz` goes through the DNS data path | kind, `TestLiveness` |
| Graceful termination | SIGTERM → stop receiving traffic → finish → exit 0 within the grace period | `lifecycle.shutdown_delay`, readiness fails at once, DNS keeps answering, then a clean exit | `TestShutdownDrain`, `docker stop` |
| Zero-downtime upgrades | No dropped requests | Rolling update with `maxUnavailable: 0`. On VMs, SIGUSR2 socket handover | kind (disruption), `TestZeroLossUpgrade` |
| ConfigMap updates | Atomic `..data` symlink swap, no signal | `lifecycle.watch_interval`. A broken update is rejected once | `TestConfigWatchSymlink`, kind (this run, new address after 86 s, 0 restarts) |
| Resource management | Requests and limits. Respect cgroups | Memory limit → GOMEMLIMIT. GOMAXPROCS from the CPU quota. No CPU limit (CFS throttling hurts tail latency) | `TestChaosStarvation` |
| Availability | Several replicas, disruption budget, spread | 3 replicas, PDB `minAvailable: 2`, topology spread over hosts and zones | kind (pod deleted, PDB honoured) |
| XDP pre-filter | Needs CAP_BPF and CAP_NET_ADMIN | Off in the Kubernetes manifests. It can't run under the restricted standard. It belongs on edge DNS nodes (VM or bare metal, behind anycast), where large floods arrive. The capabilities are granted to the process only. Requirements, sizing and limits are in [xdp.md](xdp.md) | `make chaos` |
| NetworkPolicy | Least-privilege ingress | DNS open. Admin only from monitoring pods | Declared only, kind's CNI is not a test of enforcement |

## Twelve-factor app

| Factor | gslbd |
|---|---|
| III Config | One file. Its path comes from `-config` or `GSLBD_CONFIG`. The format is validated by a CUE schema |
| VI Processes | Stateless, health is re-probed on start. Config generations live in memory |
| VII Port binding | Self-contained DNS and HTTP listeners |
| IX Disposability | Ready 24 ms after start (`TestChaosKillRestart`). Graceful SIGTERM. Crash-safe (SIGKILL → immediate restart on the same ports) |
| XI Logs | One OpenTelemetry log record per line on stderr. Never written to files |
| XII Admin processes | `gslbd -check` (config, health math, deployment warnings) runs in the same image |

## Observability

| Standard | gslbd | Gap |
|---|---|---|
| OpenTelemetry OTLP/HTTP metrics, semantic conventions (`go.*`, `network.transport`) | Done, validated against the official protobufs | none |
| OpenTelemetry log data model | Done | none |
| Prometheus text exposition, OpenMetrics 1.0 | Done, the same metrics with fixed cardinality. A scraper that asks for `application/openmetrics-text` gets it, every other one the older text format (`TestOpenMetrics`). The output was read with the parser of the official Python client | none |
| Tracing | Not applicable per query (spans per UDP packet would cost more than the query) | none |

## Supply chain and project hygiene (OpenSSF, SLSA)

| Item | Status |
|---|---|
| Known vulnerabilities, malicious modules, licenses (`govulncheck`, `osv-scanner`) | Clean (`make vuln`, the policy is in [CONTRIBUTING.md](../CONTRIBUTING.md#dependencies)). Each release has an OpenVEX file. `golang.org/x/net` v0.63.0 was GO-2026-7051 (IDNA CPU use, reached from CUE lookup). v0.64.0 fixes it |
| Pinned dependencies (Scorecard) | Base images by digest. Go modules by `go.sum`. Syft and Grype by digest. Actions by commit |
| Reproducible build | `-trimpath -buildvcs=false -buildid=`, CGO off, `scripts/fips-build.sh` |
| Fuzzing, static analysis, tests (Best Practices badge) | Fuzzing, golangci-lint with gosec, CodeQL, race detector, E2E, chaos, kind, and `make dst` |
| Binaries in the repository | None. The image build and `make bpf` compile the XDP programs from their C source. `go build` alone works without clang, and the result says that it has no XDP filter when a configuration asks for one |
| SBOM | `make sbom` writes `dist/gslbd.spdx.json` (Syft SPDX) and `dist/grype.json`. Syft v1.38.0 and Grype v0.104.0 are pinned by digest in the Makefile. A High or Critical in a Go module that has a fixed release fails the target. Unfixed findings are printed and left in `dist/`. This image's scan reported 0 matches. Grype warns it cannot name a distribution, the runtime image has no OS release files, so this is not a scan of the builder's RPMs. `dist/` is not committed. sfw is not used, the free edition does not cover this module graph |
| Signed images and files (Sigstore cosign, keyless) | From v0.4.0 on. `.github/workflows/build.yml` signs the image index, every platform image in it, and `SHA256SUMS`. There is no key to lose: the certificate names the workflow file and the tag |
| SLSA provenance | From v0.4.0 on, for the image and the tarballs, together with an SPDX bill of materials. The design is that of SLSA v1 **Build Level 3** on GitHub: hosted runners, a reusable workflow that isolates the build from its caller, and signing in a job of its own that runs no code of this repository, so that the build cannot reach the identity it is signed with. The image gets its tags only after that. The level is this project's own reading of the specification. Nobody has audited it |
| OpenSSF Scorecard | `.github/workflows/scorecard.yml` runs it weekly and on every push to `main`, and publishes the result. What it can and cannot reach is [below](#openssf-scorecard) |
| OpenSSF OSPS Baseline (v2026.08.28) and Best Practices | [.bestpractices.json](../.bestpractices.json) holds the status and evidence for the Passing, Silver, Gold and 64 OSPS Baseline controls. All Passing, Baseline Level 1 and Baseline Level 2 controls are met; one Baseline Level 3 control (`OSPS-QA-07.01`, non-author approval) and one Silver control (`access_continuity`) cannot be met while there is one maintainer |
| Policies | [SECURITY.md](../SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [MAINTAINERS.md](../MAINTAINERS.md), [CHANGELOG.md](../CHANGELOG.md) and the [threat model](threat-model.md) |
| Version control and CI | `.github/workflows/ci.yml` runs lint, secrets, vuln, test, dst, e2e, chaos and k8s-e2e on every push to `main` and every pull request. Dependabot covers modules, actions and the Dockerfile |

## Verify a release

Releases up to v0.3.0 are not signed. From v0.4.0 on, one command says that a
file or an image was built by this repository's workflow from the tagged commit.
It needs the [GitHub CLI](https://cli.github.com).

```sh
v=0.5.0
gh attestation verify "gslbd_${v}_linux_amd64.tar.gz" --repo BulzN/gslbd \
  --signer-workflow BulzN/gslbd/.github/workflows/build.yml
gh attestation verify "oci://ghcr.io/bulzn/gslbd:${v}" --repo BulzN/gslbd \
  --signer-workflow BulzN/gslbd/.github/workflows/build.yml
```

`--signer-workflow` matters. Without it, a provenance made by any workflow of
the repository would pass.

With [cosign](https://docs.sigstore.dev/cosign/) instead, for an admission
policy in a cluster for example, the same identity is written out.

```sh
cosign verify "ghcr.io/bulzn/gslbd:${v}" \
  --certificate-identity "https://github.com/BulzN/gslbd/.github/workflows/build.yml@refs/tags/v${v}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/BulzN/gslbd/.github/workflows/build.yml@refs/tags/v${v}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c SHA256SUMS
```

The workflow runs these commands on its own output before it publishes.

## OpenSSF Scorecard

Scorecard rates practices, not the code. On the files of this repository, which
is all it sees locally, version 5 gives 9.7 of 10. On GitHub it also looks at
settings and history, and there some checks stay low for a project of one
person. They are listed so that nobody reads the total as a verdict.

| Check | Result to expect | Why |
|---|---|---|
| Binary-Artifacts | 10 | No binary is committed |
| Branch-Protection | 4 | A ruleset forbids deleting and force-pushing `main`, and requires a pull request with up-to-date status checks. The next level needs a second person who approves changes |
| Code-Review, Contributors | 0 | One maintainer. An approval by oneself is not a review |
| Maintained | 0 until the repository is 90 days old | Age |
| Signed-Releases | Grows with each release from v0.4.0 on | It looks at the last five, and the first ones are not signed |
| CII-Best-Practices | 2 while the form at [bestpractices.dev](https://www.bestpractices.dev/projects/18883/passing) is in progress, 5 with the passing badge | It counts the passing, silver and gold badges only. The Baseline is not looked at |
