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
| Minimal, hardened image (CIS Docker Benchmark §4) | Non-root, minimal base, no shell, no secrets | Red Hat `hi/static`, UID/GID 65532, 48.8 MB (48,786,600 bytes measured). Builder `hi/go:1.27-fips-builder`. Both bases pinned by digest. The binary links Go Cryptographic Module v1.0.0 (`scripts/fips-module`) | Smoke test, `--read-only --cap-drop ALL --security-opt no-new-privileges`. `app.gslb.example.com` A returned a configured address. Startup log `fips140: true` |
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
| Prometheus text exposition | Done (same metrics, fixed cardinality) | The OpenMetrics format (`# EOF`, `application/openmetrics-text`) is not offered |
| Tracing | Not applicable per query (spans per UDP packet would cost more than the query) | none |

## Supply chain and project hygiene (OpenSSF, SLSA)

| Item | Status |
|---|---|
| Known vulnerabilities (`govulncheck`) | Clean (`make vuln`). `golang.org/x/net` v0.63.0 was GO-2026-7051 (IDNA CPU use, reached from CUE lookup). v0.64.0 fixes it |
| Pinned dependencies (Scorecard) | Base images by digest. Go modules by `go.sum`. Syft and Grype by digest |
| Reproducible build | `-trimpath -buildvcs=false -buildid=`, CGO off, `scripts/fips-build.sh` |
| Fuzzing, static analysis, tests (Best Practices badge) | Fuzzing, golangci-lint with gosec, race detector, E2E, chaos, kind, and `make dst` |
| SBOM | `make sbom` writes `dist/gslbd.spdx.json` (Syft SPDX) and `dist/grype.json`. Syft v1.38.0 and Grype v0.104.0 are pinned by digest in the Makefile. A High or Critical in a Go module that has a fixed release fails the target. Unfixed findings are printed and left in `dist/`. This image's scan reported 0 matches. Grype warns it cannot name a distribution, the runtime image has no OS release files, so this is not a scan of the builder's RPMs. `dist/` is not committed. sfw is not used, the free edition does not cover this module graph |
| Signed images and SLSA provenance (cosign) | **Gap**, needs a registry |
| OpenSSF Scorecard | **Gap**, needs a public repository |
| LICENSE, SECURITY.md (vulnerability reporting), CONTRIBUTING | Present. SECURITY.md points to GitHub private reporting, which must be enabled on the repository |
| Version control and CI | `.github/workflows/ci.yml` runs lint, vuln, test, dst, e2e and chaos once the repository is on GitHub. Actions are pinned by commit. Dependabot covers modules, actions and the Dockerfile |
