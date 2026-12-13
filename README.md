# gslbd

An authoritative DNS server whose answers follow active health checks, client
location and operator policy. It's a clean-room Go implementation, built so
that a query costs **zero heap allocations** and throughput **grows with core
count**.

## Status

Working and tested:

- Authoritative DNS over UDP and TCP, with correct negative answers (NXDOMAIN
  vs. NODATA with SOA, empty non-terminals), 0x20 case echo, EDNS(0),
  BADVERS, TC fallback, REFUSED outside its zones, and no answers to responses
- EDNS Client Subnet (RFC 7871), with the response scope set correctly
- One selection model that covers round robin, weighted, failover, geo
  steering with ordered fallback regions, sticky client affinity, an
  up-threshold, and fail-open
- Linux UDP served with batched `recvmmsg`/`sendmmsg` on the runtime netpoller,
  with `IPV6_PKTINFO`/`IP_PKTINFO` so wildcard binds reply from the address
  that was queried
- TCP/HTTP/HTTPS health checks with rise/fall thresholds, jitter, a global
  in-flight limit, and dedup of shared targets. Errors from the prober's own
  host (EMFILE, ENOBUFS, ...) never count against a backend, and transition
  logs are rate limited per target
- Slow start after recovery (`rampup`) and a warm standby share (`warmup`),
  both from Vinyl Cache's shard director
- `gslbd -check` prints what each health check means: worst-case detection
  and recovery time, false-down rate, and a Little's-law sizing warning for
  the probe concurrency
- Hot reload (SIGHUP) without health resets, and zero-loss upgrades
  (SIGUSR2) that hand the live sockets to the new binary
- OpenTelemetry: OTLP/HTTP metrics push (dependency-free), ~45 fixed series
  whatever the configuration size, exponential histograms, logs in the OTel
  log data model; Prometheus text on the admin port from the same metrics
- A liveness check that goes through the DNS data path, a JSON status API,
  pprof, and GOMEMLIMIT taken from the cgroup
- Configuration in YAML or **CUE**, validated against one embedded CUE
  schema (`internal/config/schema.cue`). Errors carry file:line:column.
  Operators can run the same schema with `cue vet`
- Configuration generations: every applied configuration is retained and
  can be switched back to instantly over the admin API (Vinyl's
  `vcl.load` / `vcl.use`)
- A live query log in the style of Vinyl's VSL, with a VSL-like query
  language. It records nothing unless someone is reading
- Response Rate Limiting (BIND's RRL, ICANN SSAC SAC065) using the GCRA
  algorithm: one shared table updated with compare-and-swap, exact per-key
  rates, 12 ns per decision (48 ns with every core on one key). Truncated
  slips send real clients to TCP; clients with a valid DNS cookie are
  exempt, and client-cookie-only clients get BADCOOKIE so they can earn
  that exemption
- **In-kernel flood filter (XDP)**: a per-source-network query budget
  (GCRA, exact across CPUs through compare-and-swap) enforced in the network
  driver, plus a DNS server-cookie check (SipHash-2-4) so a random-source
  flood is held to a per-CPU budget, plus drops for runts and DNS responses
  aimed at us. Settings and exempt networks update live. Numbers are in
  [Capacity](#numbers) and come from `TestXDPFloodFilter`
- DNSSEC: pre-signed static RRsets and an NSEC chain, address signatures
  cached per RRset, BIND key files, KSK/ZSK rollover by key timing. See
  [docs/compliance.md](docs/compliance.md#dnssec)
- Deterministic simulation of the real checker, answer path, RRL and signer
  (`make dst`). What 256 seeds do and do not cover is under
  [Testing](#testing)
- Latency control: UDP queries that waited longer than `dns.shed_after` in
  the kernel buffer (read from kernel receive timestamps) are shed unanswered
  instead of answered late (CoDel's idea), and every query's wait is recorded
  in a queue-delay histogram
- Health probes that ran far past their timeout because gslbd itself was
  frozen (SIGSTOP, VM pause) never count against the backend
- Cloud-native: Red Hat hardened static image (FIPS 140-3 module in the
  binary, non-root, digest-pinned, 48.8 MB measured), Kubernetes manifests
  that pass the enforced "restricted" Pod Security Standard on a real
  cluster, a drain delay after SIGTERM, ConfigMap reloads without a signal,
  and `GSLBD_CONFIG`. See [docs/cloud-native.md](docs/cloud-native.md)
- Standards: DNS cookies (RFC 7873/9018, verified against the RFC's test
  vectors), Extended DNS Errors (RFC 8914), NSID (RFC 5001), edns-tcp-keepalive
  (RFC 7828), RFC 9619/9824 query rules, RFC 9715 fragmentation settings, and
  RFC 9210 per-source TCP limits. The full matrix with tests is in
  [docs/compliance.md](docs/compliance.md)

Verification:

- Every feature has an end-to-end test against the real binary, plus a chaos
  suite (see [Testing](#testing)). A mutation check confirmed the chaos tests
  catch the regressions they target.
- Responses are checked against `miekg/dns` as an independent oracle.
- The parser has been fuzzed for about 16M executions with no crash.
- The race detector is clean on macOS and Linux.
- golangci-lint, including gosec, reports nothing.

## Numbers

These are measured on an Apple M4 with the same scenario for both: 4 weighted
IPv4 backends behind live health state, and an EDNS query. The OpenGSLB
figures **exclude** wire parse/pack, while the gslbd figures **include** them.

| | ns/query, 1 core | ns/query, 8 cores | allocs/query | bytes/query |
|---|---|---|---|---|
| OpenGSLB `ServeDNS` | 1472 | 882 (slower than 4 cores: 653) | 64 | 1800 |
| gslbd `handle` | 65 | 12 | 0 | 0 |
| gslbd with ECS + geo + affinity | 99 | — | 0 | 0 |

Under load on Linux (Docker on the M4, loopback), the CPU profile is the
most important number in this file. **85% of gslbd's CPU is in the kernel's
send and receive syscalls, and all of the DNS logic is 5.7%.**

Batch size sweep. gslbd was pinned to 2 saturated CPUs and the load
generator to 8; each figure is a single run:

| `recvmmsg`/`sendmmsg` batch | 1 | 4 | 16 | 32 | **64** | 128 |
|---|---|---|---|---|---|---|
| CPU per query (ns) | 1204 | 1274 | 1020 | 853 | **809** | 814 |
| queries/s | 851K | 783K | 1.00M | 1.18M | **1.27M** | 1.27M |

The fit is C(B) = a + b/B, with a ≈ 800 ns of per-packet kernel work and
b ≈ 400 ns per syscall pair. netmap's paper measured the same per-call cost
(b ≈ 390 ns). Batch 64 is on the floor, so batching is finished. Pinned to a
single core, gslbd was saturated at **1.18M queries/s** (850 ns per query).
With 2–5 cores, gslbd sat at about 50% CPU, so the load generator was the
limit. Measuring scaling across cores needs separate machines.

In-kernel flood filter (`TestXDPFloodFilter`). One /24 floods identical
queries for 3 s while another network sends normal traffic, once without
the filter and once with it, in both XDP attach modes. Generic mode is on
loopback with 4 flood senders. Native (driver) mode is on a veth pair with
gslbd in its own network namespace, with 1 sender (reason below). Four runs
of each:

| | Flood packets | gslbd CPU | Legitimate network |
|---|---|---|---|
| Generic, without the filter | 8.9–9.2M (~3M/s) | 9.6–12.5 CPU-s (~4 cores) | 5–8 failed of ~30 |
| Generic, with the filter (200/s per /24) | 12.4–12.6M (~4.1M/s) | **0.02–0.03 CPU-s** | **0 failed** of 40 |
| Native, without the filter | 4.7–4.8M (~1.6M/s) | 3.1 CPU-s | 0–5 failed of ~37 |
| Native, with the filter | 5.4–5.5M (~1.8M/s) | **0.01–0.02 CPU-s** | **0 failed** of 40 |

Each run passed exactly 840 packets: 200/s × 3 s + 200 of burst + 40
legitimate queries. Everything else was dropped in the kernel. The test
checks that the kernel reports the program attached in driver mode, so it
can't silently fall back to generic.

**XDP has a capacity, and past it drops are indiscriminate.** With 4
senders, the veth's single receive queue (one core, which copies each packet
because it lacks XDP headroom: ~2.7 Mpps) overflowed its 256-entry ring.
4.2M packets died before the program ran, legitimate queries among them,
and the legitimate network lost 5 of 26. On a real NIC the same thing shows
up as RX ring overflows (`rx_missed`). Filtering capacity is the number of
receive queues × the per-core XDP rate. The XDP paper measured 24 Mpps per
core for a bare drop on a 100G NIC [40]. This program parses headers and
does two map lookups per packet, so expect less; it hasn't been measured. A flood beyond that needs more
queues and cores, or scrubbing upstream (anycast spreading it, the provider).
The test uses one sender in native mode because a sender spends more per
packet than the receiving queue, so it can't overflow the queue on any CPU.
The test records packets lost before XDP and prints them on failure.

Native mode on a veth is a real driver hook, but veth's copy makes it
pessimistic. A physical NIC (or virtio_net in a cloud VM) runs XDP on its
DMA pages before any socket buffer exists. That is still untested here:
OrbStack machines share the host VM's kernel and only have veth interfaces.
Measuring it is part of the real-hardware test.

Selection cost against pool size (state package benchmark, M4):

| backends | 2 | 4 | 16 | 64 | 100 |
|---|---|---|---|---|---|
| weighted random (ns) | 23 | 28 | 48 | 139 | 219 |
| affinity / weighted HRW (ns) | 30 | 40 | 119 | 421 | 673 |

Both are linear. Up to about 16 backends, selection costs under 15% of the
per-packet kernel cost. At 100 backends with affinity it costs almost as much
as the kernel. That is where a precomputed O(1) table pays off (roadmap).

The E2E load test (`make loadtest`) runs an optimised binary and its Go
client on the same 10-vCPU VM. It held **895K queries/s for 10 s with zero
errors**: no timeouts, no wrong answers, and no kernel UDP buffer drops.

Each benchmark has its own command:

- gslbd hot path: `go test ./internal/dnsserver -run '^$' -bench Handle -cpu 1,4,8`
- OpenGSLB: run its own handler benchmark under the same conditions.

## Testing

Nothing counts as done without an end-to-end test. `make check` runs lint,
vulnerability scan, the unit tests with the race detector, the deterministic
simulation, the E2E suite, the chaos suite and the kind suite. Nothing runs
that automatically: there is no CI.

The suite in [e2e/](e2e/) works like this:

- It builds the real `gslbd` with the race detector, which halts on the first
  race.
- It starts gslbd as a process with a config file.
- It drives gslbd with real UDP/TCP DNS clients, real HTTP health endpoints on
  `127.0.0.x`, and real signals.

It runs on Linux only; on macOS, `make e2e` runs it in Docker.

| What is proven | Test |
|---|---|
| DNS semantics over UDP and TCP, truncation and TCP fallback, metric accuracy | `TestDNSProtocol` |
| Garbage, runts and responses dropped; TCP pipelining; idle and oversized TCP closed | `TestHostileInput` |
| Health checks drive failover and recovery within a detection-time bound; SERVFAIL; status API errors | `TestHealthFailover` |
| Geo steering with ECS scope, fallback regions, `up_threshold`, and affinity that moves only a failed backend's clients and moves them back | `TestSteering` |
| SIGHUP applies atomically, never flaps health, keeps serving on a rejected config, and removes domains | `TestReload` |
| SIGTERM exits promptly with idle TCP clients connected | `TestGracefulShutdown` |
| Two SIGUSR2 upgrades in a row under load with **0 failed queries**; the admin listener moves too | `TestZeroLossUpgrade` |
| A wildcard bind replies from the address that was queried | `TestWildcardBindReplySource` |
| Sustained load with 0 timeouts, 0 wrong answers and 0 kernel UDP drops | `TestLoadZeroErrors` |
| OTLP export decoded with the official protobufs; ~45 series with 301 domains; final flush on shutdown; every log line is an OTel log record | `TestTelemetry` |
| `/healthz` really queries the DNS data path | `TestLiveness` |
| `gslbd -check` prints the detection, recovery and false-alarm math | `TestCheckMath` |
| gslbd runs from a CUE file whose comprehension generates the domains; a schema violation on reload is rejected with its file position while the old config keeps serving | `TestCUEConfig` |
| Retained generations: a wrong deploy rolled back in 0.3 ms with no file change; unknown generation → 404 | `TestConfigGenerations` |
| The query log streams exactly what its filter selects; a bad filter gets its column; a reader that never reads costs queries nothing and doesn't delay shutdown | `TestQueryLog` |
| RFC 8906 §8 probes plus cookies, EDE, NSID, keepalive, QDCOUNT 0/2, RFC 3597 and ECS scope rules, over UDP and TCP | `TestRFCCompliance` |
| RFC 9715 UDP size and RFC 2182/10001/KINDNS name-server warnings in `-check`; configuration changes refused from non-loopback clients | `TestDeploymentGuidance` |
| RRL: a burst from one network gets exactly rate + 1 answers (21 at 20/s), the rest slipped or dropped; another network, TCP and valid-cookie clients are unaffected | `TestRateLimit` |
| SIGTERM with `shutdown_delay`: readiness fails at once while DNS keeps answering | `TestShutdownDrain` |
| ConfigMap-style `..data` symlink swap applied without a signal; a broken update rejected once | `TestConfigWatchSymlink` |
| XDP program on hand-built packets through BPF_PROG_TEST_RUN (real verifier, JIT and maps): exact per-network budget (11 of 100 at 10/s), shared within a /24 or /56, runts padded by Ethernet and responses dropped, fragments, TCP and other ports passed, exempt networks, live updates | `internal/xdpfilter` (`make chaos`) |
| The same flood with and without the filter, in generic mode (loopback) and native mode (veth driver; driver attach verified): gslbd CPU 150–600× lower, 0 legitimate failures, packets lost before XDP recorded | `TestXDPFloodFilter` (`make chaos`) |
| A real Kubernetes API server (kind): restricted PSS enforced, DNS through the Service, probes, PDB disruption, ConfigMap update served after 23 s with 0 restarts | `make k8s-e2e` |
| A recovered backend ramps up (3% share early, 54% after) and warmup gives the standby its share (20%) | `TestRampupAndWarmup` |
| DNSSEC: delv and Unbound validate positive and negative answers; ZSK pre-publish and KSK double-DS rollover | `TestDNSSEC`, `TestDNSSECRollover` |
| The image's FIPS build (`scripts/fips-build.sh`, module id in `scripts/fips-module`) signs with algorithms 13 and 15 under `GODEBUG=fips140=only`, and a cookie exchange still works | `TestFIPS` |
| Deterministic simulation: the real health checker, answer path, RRL and signer under wazero, 256 seeds, byte-identical replay | `make dst` (`TestDST`, `TestDSTDeterminism`, `TestFailureDetectorQoS`) |
| Spoofed random-source flood: without a cookie check the filter cannot tell sources apart; with it, forged packets die in the kernel and a cookie resolver is answered | `TestXDPSpoofedFlood` (`make chaos`) |

`make dst` runs 256 seeds. Each seed enables each fault with probability
1/2 (swarm testing, Groce et al., ISSTA 2012). With 12 faults, that sample
makes a specific combination of 6 very likely and does not reach the
paper's 95% for combinations of 8. `TestDSTDeterminism` runs every fault
at once and requires the two runs to be byte-identical. One run of 256
seeds (2 minutes of virtual time each) checked 1,610,884 answers and
reported no invariant violations. `go test -short` skips that simulation.
It is not a substitute for `make dst`.

`go test -short` of `./cmd/...` and `./internal/...` also passed under
qemu for linux/amd64, s390x, ppc64le, riscv64 and 386. s390x runs the
wire and signer tests on a big-endian userspace. It does not load the XDP
program: that emulator returns ENOSYS for bpf. `make chaos` on a Linux
kernel is the XDP proof. This is not a test of a physical NIC.

### Chaos engineering

The chaos suite injects faults from outside the binary, the way an
operator's worst day would deliver them, in the style of Vinyl's VTC fault
injection. A **critical error** is any of:

- a crash, hang or data race
- an answer with an address that isn't configured
- a failed query the configuration says must be answered
- unbounded growth in goroutines, probes or memory
- not recovering once the fault stops

| Fault | What must hold | Test | Result |
|---|---|---|---|
| Every backend flaps every 20–80 ms for 4 s, under load | Every query answered from configured addresses; ≤5 transition logs per target per minute; no goroutine growth | `TestChaosFlapStorm` | 625K queries, 0 failed |
| Hanging, trickling (slowloris), resetting, redirecting, 500ing and 64 MiB backends; 32 hanging targets saturating `max_in_flight: 4` | Each verdict correct; detection slows no more than Little's law predicts; startup warns that the checker is undersized | `TestChaosPathologicalBackends` | detected in 1.01 s; predicted bound 2.15 s |
| ~80K garbage packets/s over UDP plus TCP junk, then 1 s of unpaced flood from every core | 0 valid queries lost during the garbage. The flood may drop packets (that's overload); recovery must be fast and complete | `TestChaosGarbageAndOverload` | 0 failed under garbage; after a flood causing ~1.7M kernel drops/s, recovered in 4–16 ms, then 0 failed (6/6 runs) |
| 3× `max_tcp_conns` idle TCP connections | UDP unaffected; excess shed, not queued; TCP capacity returns | `TestChaosTCPExhaustion` | 149K UDP queries, 0 failed |
| 40 SIGHUPs (valid, broken, adding and removing domains) and a SIGUSR2 upgrade, while backends flap, under load | 0 failed queries; probes match the final config; no goroutine growth; clean exit | `TestChaosReloadStormAndUpgrade` | 326K queries, 0 failed |
| SIGKILL under load, then restart on the same ports | Restart binds at once and is ready fast; 0 failures after | `TestChaosKillRestart` | ready in 24 ms |
| 1 CPU, `GOMEMLIMIT=64MiB`, 5,000 domains, host CPUs saturated by other work | Every query answered; memory within the limit | `TestChaosStarvation` | 19K queries, 0 failed |
| File descriptor limit of 30, so probes hit EMFILE | No healthy backend marked down (local errors are the prober's fault); DNS keeps answering | `TestChaosFDExhaustion` | 133K queries, 0 failed |
| Reflection attack: queries spoofed as one victim /24 asking for ANY, within capacity | The victim receives about 1/slip of the attack's bytes (no amplification); a legitimate network sees 0 failures | `TestChaosReflectionAttack` | factor 0.500; 0 legitimate failures |
| Random-subdomain flood (water torture) from one network | Limited as one key (the zone); other networks unaffected | `TestChaosRandomSubdomainFlood` | 21 of 400 answered; 0 failures elsewhere |
| SIGSTOP for 2.5 s under load, then SIGCONT | No backend marked down; queries that waited through the freeze shed; fresh queries answered at once | `TestChaosFreezeThaw` | 675 shed; first answer 14 ms after thaw |
| tc netem on every packet: 10% loss, 30±15 ms delay, 5% reordering, 2% duplication | A 4-try resolver succeeds ≥ 99%; 0 wrong answers; backends up after healing; no goroutine leak | `TestChaosNetemLossyNetwork` (`make chaos`) | 0 failed, 0 wrong |
| tc netem: 100% loss (partition) for 3 s, then healing | Backends correctly down, then DNS answers within 1 ms of healing, backends back in 0.6 s, no leak | `TestChaosNetemPartition` (`make chaos`) | as stated |

The overload test first failed 2 runs in 4. The failed queries had been sent
in the first instant after the flood, into socket buffers still full of
flood packets, and timed out at exactly the client's 1 s. That's physics,
not a defect, so the test now measures recovery time explicitly instead of
pretending overload drops nothing.

The chaos suite led to these changes before it went green:

- probe errors are now classified as backend errors or local errors
- health transition logs are rate limited, so a flapping backend can't
  flood the logs during an incident
- probe concurrency is checked against Little's law

`make chaos` runs the whole chaos suite with `NET_ADMIN` and iproute2, so the
netem tests run too. Elsewhere they skip themselves.

Four first-run failures this round, and what each was:

1. **Per-worker RRL tables.** The rate was split N ways, and Poisson
   clustering dropped legitimate queries at 65% of the limit. This was a
   design flaw, fixed with one CAS-updated table.
2. **The reflection test.** The unpaced flood exceeded CPU capacity. That's
   honest: RRL limits amplification, not CPU. The test now stays within
   capacity, and overload has its own test.
3. **Goroutines after a partition.** They decay within a second; it was a
   transient, not a leak. Tests now require counts to settle, and dump the
   stacks if they don't.
4. **The kind script.** A stale port-forward, and a readiness grep that
   matched dig's error text. Both were script bugs, now fixed.

On its first run the suite found two defects, both now fixed:

- **Wildcard reply source.** Replies on a wildcard bind left from the wrong
  source address. Fixed with PKTINFO.
- **Lost queries during restart.** Overlapping processes with
  `SO_REUSEPORT` lost 1 query in 367K. Handing over the sockets still lost 6
  in 173K, because the old process closed sockets whose datagrams it had
  already read. Readers now finish their batch before the sockets close. The
  upgrade test then passed 10 of 10 repeated runs.

## Capacity: 1 billion queries/s with 0 errors?

One node can't do that, but a fleet can. The requirement also needs
restating before anyone builds for it.

**What one node is measured at, on loopback:**

- 895K q/s with zero errors on a 10-vCPU VM shared with its load generator
- 1.18M q/s on one saturated core

Loopback flatters the per-core figure: there's no NIC driver, no IRQs and no
DMA. On real hardware, XDP-accelerated Knot DNS was reported at about
190–220K q/s per core·GHz. The plan below therefore assumes **~650K q/s per
core** with the kernel stack, until a real-NIC measurement replaces it.

| For 1B q/s | Estimate |
|---|---|
| Cores at 100% | ~1,540 |
| Cores at 50% utilisation (survive losing a PoP, absorb bursts) | ~3,100 |
| Servers | ~50 × 64-core; ~80 with N+1 across 20 PoPs |
| Packets | 2 Gpps (1B in, 1B out) |
| Bandwidth (~136 B query and ~166 B reply on the wire) | ~1.1 Tbps in, ~1.3 Tbps out |
| Per server at 80 servers | 12.5M q/s and ~17 Gbps out: 2×25G or 100G NICs with RSS |

The software allows it, because nodes share nothing in the query path: each
holds the full snapshot and its own health, so capacity scales linearly with
nodes. The hard parts are outside gslbd: anycast across PoPs, about 3 Tbps of
transit with headroom, and DDoS filtering.

Three corrections to the requirement:

1. **1B q/s of legitimate traffic doesn't exist for an authoritative GSLB.**
   Resolvers cache answers, so authoritative load is roughly
   (resolver networks × hot names) / TTL. At TTL 30, 1B q/s would mean 30
   billion distinct resolver-name pairs refreshing every 30 seconds. Traffic
   at that rate is an attack, such as random-subdomain floods. The real
   requirement is to keep answering legitimate queries during a 1B q/s flood,
   which takes capacity, response rate limiting (RRL) and upstream filtering,
   not raw speed.
2. **"0 errors" has to be defined at the server.** It means no drops in gslbd
   or the kernel socket buffers and no software SERVFAIL, up to a stated
   share of measured capacity. Internet paths drop UDP packets no matter what;
   resolvers retry. `TestLoadZeroErrors` enforces exactly this definition per
   node.
3. **Nothing above one machine is proven here.** The next measurement needs a
   bare-metal Linux server with a 100G NIC and dnsperf running on separate
   machines, to find q/s per core at zero drops. To go beyond that, in order:
   1. Match NIC RSS queues and IRQ affinity to the per-core sockets.
   2. Pin flows to the CPU of their NIC queue with a reuseport BPF program.
   3. AF_XDP. The I/O path is 85% of CPU, so this is the big multiplier, and
      the one place C or Rust would earn a role.

## Why it is fast

| Choice | Effect |
|---|---|
| Wire-format parse and encode directly in per-goroutine buffers | No `dns.Msg`, no garbage per query. The question is copied byte for byte, so 0x20 case echo comes for free. |
| An immutable `Snapshot` behind one `atomic.Pointer` | Readers take no locks. Reload builds a new snapshot and swaps it in. |
| Health stored as `atomic.Bool` on each backend | The DNS path does one atomic load per backend, with no map, string key or mutex. A health flip rebuilds nothing. |
| `math/rand/v2` top-level functions | A per-thread generator. OpenGSLB serializes every weighted query on one mutex. |
| Linux: one `SO_REUSEPORT` socket per core, one reader each | The kernel spreads packets across cores, with no shared socket and no channel hand-off. |
| Counter shards per goroutine, padded to 128 bytes | No cache-line ping-pong. Shards are summed only when scraped. |
| `runtime/metrics` instead of `ReadMemStats` | Scraping doesn't stop the world. |

GC tuning is mostly unnecessary because the hot path allocates nothing.
GOMEMLIMIT is set to 90% of the cgroup limit as a safety net. Since Go 1.25,
GOMAXPROCS already honours cgroup CPU limits.

## Languages: Go only, for now

The request was Zig, ideally with Rust. These measurements are why the
answer is no for now:

- **Amdahl's law.** The DNS logic is 5.7% of CPU under load. A Zig or Rust
  handler that ran in zero time would save at most 5.7%.
- **Crossing languages costs as much as it saves.** A single call through the
  C ABI (cgo) costs 16 ns on Go 1.27, measured on macOS and Linux. That's the
  same floor for C, Zig (`export fn`) and Rust (`extern "C"`). It's a quarter
  of the whole 67 ns query. The snapshot and the health atomics would also
  have to be duplicated in a C-ABI layout.
- **GC isn't a cost here.** There was one GC cycle in 18 million queries,
  and the heap grew 4 MB over the entire run.
- **Zig isn't stable yet.** gdnsd's own Zig port (3.99-alpha) builds only
  with "a recent clone of the Zig master branch". It may begin targeting
  stable releases "around 0.18 or 0.19". It's mid-way through the `std.Io`
  redesign, and its replace protocol already broke across versions. Building
  a production GSLB on that means paying a migration tax every few months.
- **Three toolchains means three of everything:** builds, cross-compilation,
  memory-safety models, CVE feeds and people to hire.

Revisit when one of these becomes true:

1. **A kernel-bypass or XDP data plane.** That code is eBPF, in C or Rust
   (Aya), with Go as the control plane through `cilium/ebpf`. Rust earns its
   place there.
2. **Zig 1.0 and a stable gdnsd 4.0.** At that point, running gdnsd as the
   data plane, with this Go code as the health/quorum/API control plane, is
   a real option. It matches the direction gdnsd's author describes for 4.x:
   the server should not do its own monitoring, and should ingest state from
   elsewhere.

## Taken from gdnsd

These ideas come from the 4.x Zig port (MIT core) and the 3.x C version.
They were reimplemented, not copied:

- **`up_thresh` → `up_threshold`** (default 0.5, the same as gdnsd's multifo
  and weighted). A region or priority with less than that share of its weight
  up yields to a healthier one, instead of piling all its traffic onto its
  last survivors. Selection degrades in three passes: healthy enough, then
  any healthy, then fail-open.
- **Datacenter lists → `topology.<region>.fallback`.** These are ordered
  fallback regions, so EU clients go to US before APAC, for example. Only
  after the list is exhausted do they go to everything.
- **3.x `udp_recv_width` → batched `recvmmsg`/`sendmmsg`.** The Zig port
  dropped this in favour of portable `std.Io`. Here it measured −9% CPU per
  query and −22% p99, so it stays (Linux only, in one file).
- **One declaration set instead of five plugins.** This is gdnsd 4's own
  plan, and it was already this project's model.
- **Separating monitoring from serving.** This is gdnsd 4's direction. Here,
  the probes never touch the query path, and roadmap item 1 turns health
  into an input that can come from peers.

## Taken from Vinyl Cache

These ideas come from Vinyl Cache (the former Varnish Cache, renamed in
2025). They were reimplemented, not copied.

**Adopted:**

- **Shard director `rampup` → `rampup`.** After recovery, a backend's
  weight grows linearly from 1 to full. Weights are fixed-point (×1024), so
  even weight 1 can ramp.
- **Shard director `warmup` → `warmup`.** A share of answers goes to the
  next priority, so the standby site is never cold when it has to take over.
- **The manager pinging its child → `/healthz`.** The liveness check sends a
  real query through the DNS sockets, so a wedged data path fails liveness
  instead of hiding behind a healthy HTTP server.
- **VTC's scripted clients, servers and fault injection → the E2E and chaos
  suites.** Our backends hang, trickle, reset, redirect and stream huge
  bodies.

**Rejected, with the math:** the probe model where a backend is healthy if
at least `threshold` of the last `window` probes succeeded (defaults 8, 3,
initial 2, interval 5 s). Give both models the same detection delay
d = n−k+1 and a per-probe loss rate p:

- k-of-n falsely marks a healthy backend down with probability ≈ C(n,d)·pᵈ
- our consecutive `fall` counter does so with probability pᵈ

So at equal speed the consecutive counter has fewer false alarms. Vinyl's
defaults also take 30 s to detect a dead backend, which is too slow for a
GSLB.

**VCL, the configuration language: the lessons, not the language.** VCL
is compiled to C and runs inside the cache for every request, which is why
Vinyl needs a manager process to restart a child that a bad VCL crashed.
For a GSLB, every decision is already covered by the declarative selection
model, so running operator code per query would add attack surface and
crash risk for no new capability. What VCL gets right, gslbd now does:

- **Configuration as code, compiled before use.** CUE plays VCL's role.
  It has templates, comprehensions and constraints, but it isn't Turing
  complete, so evaluation always terminates. It runs once at load time,
  and the result is compiled into the immutable snapshot. `gslbd -check`
  is the equivalent of `vinyld -C`.
- **Several loaded configurations, switched atomically, with instant
  rollback** (`vcl.load` / `vcl.use` / `vcl.list`):
  - `GET /api/v1/config/generations` lists the last 5 applied
    configurations, each with its SHA-256.
  - `POST /api/v1/config/use?generation=N` switches to one of them in
    under a millisecond (measured 0.3 ms). Health state is kept for
    targets the two configurations share.

**VSL, the shared-memory log: the design, in Go.**

- **How records are written.** Each DNS worker appends fixed-layout binary
  records to a buffer it owns, and hands the buffer over once per batch
  with a non-blocking channel send. A slow hub or reader loses batches or
  lines, counted in `gslb.querylog.dropped`. The query path never waits.
- **Cost.** One atomic load per query while no one reads, and 45 ns per
  query with 0 allocations while someone does.
- **How to read it.** `GET /api/v1/log?q=<query>&limit=N` streams NDJSON.
  The query language follows vsl-query(7): `==` `!=` `<` `>` for numbers
  and names, `eq` `ne` for strings, `~` `!~` for regular expressions,
  and `not` > `and` > `or` precedence. It adds `in` for CIDR matches and
  uses RE2, which runs in linear time, instead of PCRE2, so a reader can't
  stall the hub with a pathological pattern. For example:
  `rcode == SERVFAIL and client in 192.0.2.0/24`, or
  `qname ~ "^api\." and transport eq tcp`.

**Not applicable:** grace and saint mode, which are content-cache concepts.

## Mathematics

Each formula is listed with where it is used and its cost. Formulas without
a code location are on the roadmap. Sources are listed in [References](#references).

| Problem | Formula / algorithm | Where | Cost |
|---|---|---|---|
| Weighted pick | cumulative scan over the eligible group | `state.pickTier` | O(n), ~2 ns/backend, 0 alloc |
| Sticky pick with minimal disruption | weighted rendezvous: argmax wᵢ / −ln(h(key,i)), P(i) = wᵢ/Σw; only the failed backend's keys move [1,2] | `state.pickTier` | O(n), ~6.5 ns/backend |
| Large pools (>16 with affinity) | HRW-filled or Maglev table, M ≥ 100·n, rebuilt on health change, atomic swap [7] | roadmap | O(1) per query, O(M) per health event |
| Slow start | w_eff = w·min(1, (t − t_up)/rampup), fixed point | `state.weight` | O(1) |
| False alarms and detection | P(false down) = p^fall per probe; MTBF = interval/(p^fall (1−p)); detect ≤ fall·1.1·interval + timeout | `config.Check.Math`, `gslbd -check` | O(1) |
| Probe capacity | Little's law L = λW: concurrent probes = Σ timeout/interval; when L > M, each cycle stretches to T·timeout/M | `config.ProbeConcurrency`, startup warning, chaos test | O(targets) at load |
| Latency distributions | OTLP base-2 exponential histogram: bucket (baseⁱ, baseⁱ⁺¹], base = 2^(2^-scale), powers of two at (e≪s)−1; index from exponent bits plus a 7-entry mantissa table, no log | `telemetry.bucketIndex` | O(2^scale), 3 ns per record, 0 alloc |
| Syscall batching | C(B) = a + b/B; best speedup 1 + b/a | measured above | — |
| Socket buffer sizing | bytes ≥ λ · stall · skb truesize (768 B for small IPv4 packets) [27] | 4 MiB `SO_RCVBUF` covers 1M pps × ~5 ms | — |
| Multi-vantage health | majority of m vantage points: P_wrong = Σ_{j>m/2} C(m,j)qʲ(1−q)^{m−j}. q=1%: 3e-4 (m=3), 1e-5 (m=5). Route 53 instead needs >18% healthy, for partition safety | roadmap 1 | O(m) |
| DDoS / RRL | GCRA: one TAT per key, accept if t ≥ TAT−τ, then TAT = max(TAT,t)+T. Keys: client /24 or /56 plus name; Space-Saving top-k (m = 1/ε counters) to bound memory under spoofing [18–23] | roadmap 2 | O(1) per packet |
| Scaling across cores | USL X(N) = λN/(1+σ(N−1)+κN(N−1)); linear fit N/C(N) − 1 = κ(N−1)² + (σ+κ)(N−1) | method for the real-hardware test | — |
| Response rate limiting | GCRA as above, with RRL's debt: a limited response still adds T, capped at now + window. One table of 4-way set-associative entries; keys hashed with per-process `maphash` (no precomputable collisions) | `rrl.Decide` | O(1); 16 B per key; 12 ns, 48 ns fully contended |
| Why latency explodes near saturation | Kingman (G/G/1): E[W] ≈ (ρ/(1−ρ))·((c_a²+c_s²)/2)·E[S]; Pollaczek–Khinchine (M/G/1): W = λE[S²]/(2(1−ρ)). At ρ = 0.9 the queue holds about 9 services, at 0.99 about 99 | capacity planned at 50%; queue-delay histogram | — |
| Bounding the standing queue | CoDel (Nichols & Jacobson, ACM Queue 2012): act on sojourn time, not queue length. gslbd sheds a query whose kernel-measured sojourn exceeds `shed_after`, because its resolver has already retried | `serveUDP` (SO_TIMESTAMPNS) | O(1) per packet; one clock read per batch |

**Rejected:**

- **Jump hash:** it can't remove an arbitrary backend.
- **Alias tables per query:** a weight change reshuffles every sticky
  client.
- **Phi accrual:** it fits passive heartbeats, not active probes with
  timeouts.

## Throughput per CPU cycle

This was the ask for "novelty". The math says it can't come from the DNS
code. In C(B) = a + b/B:

- b is the per-syscall cost, and batching has already reduced it to noise.
- The DNS logic is 70 ns of the 810 ns per query.
- What's left is a ≈ 800 ns of per-packet kernel work: skb allocation,
  routing, socket lookup, and copies.

Only kernel bypass reduces that. Rewriting the handler in another language
can't, which is the same conclusion as the Zig decision. The levers, in
order of measured return:

1. **Steer each packet to the core that reads it.** One `SO_REUSEPORT`
   socket per core, a `SO_ATTACH_REUSEPORT_CBPF` program that returns the
   current CPU, RSS/IRQ affinity, and NUMA-local NICs. This avoids
   cross-core wakeups. Cloudflare went from 370K to 1.4M pps with this
   family of changes. It can't be measured on loopback, so it isn't built
   (E2E rule).
2. **XDP for filtering (done) and AF_XDP for the data path.** The filter
   shows the order of magnitude: a flood that cost about 4 cores costs
   0.02 CPU-s once it dies in the kernel. For the queries that remain, For DNS servers, published gains are:
   Knot DNS 1.1 → 3.7M q/s, dnsdist 1M → 2.5M q/s with about 25% less CPU,
   and NSD 1.7× even in copy mode. That's a 2.5–3.4× multiplier.
3. **XDP in the kernel for early filtering only** (RRL, cookies, dropping
   floods) before an skb exists, where 24 Mpps per core is possible.
   Answering queries entirely inside XDP has been tried. NLnet Labs' 2024 hot
   cache was limited by per-driver packet tailroom, so this isn't a free win.
4. **Event-driven precomputation.** Answers change only on health or config
   events (about 1/s), while queries arrive at 10⁶–10⁹/s. Precomputing
   selection tables per event makes the per-query work an O(1) lookup. The
   amortised cost per query is (tables × n × event rate) / query rate,
   effectively zero. This is also what makes the data path simple enough
   for AF_XDP or XDP.
5. **Not io_uring.** Docker's default seccomp profile has blocked
   `io_uring_*` syscalls since moby PR #46762 (2023), so it can't be relied
   on in containers.

## Telemetry

The hot path doesn't touch telemetry locks or maps. It bumps per-goroutine
atomic shards, which are read only at collection time (every 10 s for OTLP,
or per scrape).

**Fixed cardinality.** Metrics carry no domain, backend, client or name
attribute. With 10 or 100,000 domains, gslbd exports the same ~45 series:

| Metric | Attributes | Series |
|---|---|---|
| `gslb.dns.queries` | `dns.rcode`, `network.transport` | 14 |
| `gslb.dns.dropped` | `reason` (malformed, response, tcp_capacity) | 3 |
| `gslb.dns.truncated`, `gslb.dns.no_backend` | — | 2 |
| `gslb.health.checks` | `result` (success, failure, local_error) | 3 |
| `gslb.health.check.duration` (exponential histogram) | — | 1 |
| `gslb.health.targets`, `gslb.backends{state}`, `gslb.domains{state}` | state | 6 |
| `gslb.config.generation`, `gslb.config.reloads{result}` | result | 3 |
| `go.memory.*`, `go.goroutine.count`, `go.processor.limit`, `go.config.gogc` | — | 8 |

Per-backend detail lives in `/api/v1/status` and the logs, where it costs
nothing until someone asks for it.

**OTLP/HTTP with the JSON encoding, written in-house.** This is about 200
lines; the OpenTelemetry SDK was not used, because its synchronous
instruments take a lock and look up a map per record. The encoding follows
protobuf JSON rules: 64-bit integers as strings, enums as integers. The
tests decode our JSON strictly with the official `opentelemetry-proto`
types. Sums are cumulative, so a failed export loses nothing, and failures
are logged at most once a minute.

**Logs** are one JSON object per line in the OpenTelemetry log data model:
`Timestamp`, `SeverityText`, `SeverityNumber`, `Body`, `Attributes` and
`Resource`. They're encoded without reflection into pooled buffers, and the
Collector's filelog receiver maps them 1:1. Logging never waits on the
network.

**GC:** recording costs 0 allocations (3 ns per histogram record). Exporting
allocates a few KB every 10 s. The load test still shows no GC cycles driven
by traffic.

## Selection model

There is no `policy:` field. Four backend attributes express every strategy
that k8gb, ngrok and Route 53 offer:

| Want | Configure |
|---|---|
| Round robin (k8gb `roundRobin`) | equal `weight` |
| Weighted (k8gb `weightRoundRobin`) | unequal `weight`; `weight: 0` drains a backend |
| Failover (k8gb `failover`) | `priority`; the lowest priority with a healthy backend serves |
| Geo / nearest region (k8gb `geoip`, ngrok pools, gdnsd geoip maps) | `region` on backends, `topology` networks per region, and an ordered `fallback` list. Clients outside the topology get every backend, as in k8gb. |
| Don't overload a mostly-dead site (gdnsd `up_thresh`) | `up_threshold` (default 0.5) |
| Sticky clients (the consistent-hash idea from glb-director and katran) | `affinity: client`, using weighted rendezvous hashing of the client network |
| Behaviour when everything is down | `on_all_down: fail_open` (default) or `servfail` |

Selection runs in this order:

1. The client's region, then its fallback regions, then all backends.
2. Within those, the lowest priority with enough weight up.
3. A pick by weight or by hash.
4. Ring order to fill `max_answers`.

"Enough weight up" relaxes in three passes: first `up_threshold`, then any
healthy backend, then fail-open.

Rendezvous hashing was chosen over katran's Maglev on purpose. Maglev buys
O(1) lookup for very large backend sets at packet rates, but its table has to
be rebuilt on every health change. Rendezvous hashing evaluates live health per
query in O(n) with n ≤ ~100, needs no table, and moves only the failed
backend's clients. The hash depends only on the addresses, so every gslbd node
maps a client to the same backend.

See [examples/gslb.yaml](examples/gslb.yaml).

## Run

```sh
go build -o gslbd ./cmd/gslbd
./gslbd -check -config examples/gslb.yaml   # validate
./gslbd -config examples/gslb.yaml
dig @127.0.0.1 -p 5353 app.gslb.example.com A
```

- **Reload:** `kill -HUP <pid>`. The new config applies atomically, or it is
  rejected and logged. Unchanged health targets keep their state.
- **Zero-loss upgrade (Linux):** replace the binary on disk, then
  `kill -USR2 <pid>`. Here's what happens:
  1. The running process starts the new binary and passes it the DNS and
     admin sockets (pingora's model, and the same idea as gdnsd's `replace`).
  2. Both processes serve the same sockets until the new one reports ready.
  3. The old process answers what it has already read, then exits.

  Nothing is re-bound, so nothing queued is lost. If the new binary fails to
  start, the old one keeps serving. The PID changes, so supervisors must
  follow the new PID (for example, systemd needs `NotifyAccess` or a PID
  file). In Kubernetes, use rolling pod replacement instead.
- **Admin endpoints** (`127.0.0.1:9353`):
  - read-only: `/metrics`, `/healthz`, `/readyz`, `/api/v1/status`,
    `/api/v1/log`, `/api/v1/config/generations`, `/debug/pprof/`
  - write: `POST /api/v1/config/use`, accepted from loopback clients only
    (KINDNS: restrict management access)
- **Configuration in CUE:** see [examples/gslb.cue](examples/gslb.cue).
  Comprehensions generate a domain per service and a backend per site.
  Operators can validate without gslbd:
  `cue vet -d '#Config' internal/config/schema.cue gslb.yaml`. The schema is
  checked by both gslbd and the official `cue` CLI, and a test keeps the
  examples valid.
- **Wildcard binds** (`:53`) are safe on multi-homed and anycast hosts on
  Linux, because replies leave from the queried address (PKTINFO). Elsewhere
  gslbd logs a warning; list explicit addresses instead.

## Deliberately not built

- **An L4 packet data plane (katran, glb-director).** Those are XDP/eBPF in C
  and DPDK in C. Go can't do line-rate packet work in user space. If you need
  L4, run katran (GPL-2.0), glb-director or Cilium, and let gslbd steer between
  their VIPs. In Go, the right role is the control plane loading eBPF through
  `cilium/ebpf`, and that's a separate product.
- **An L7 proxy (pingora).** Pingora is a Rust framework. Put Envoy, HAProxy
  or pingora behind gslbd's answers.
- **A Kubernetes operator (k8gb).** It needs the dynamic API first (roadmap
  item 3). k8gb takes health from Pod readiness. gslbd probes actively, and a
  controller can feed it readiness later.
- **Zone transfers, and record types beyond A/AAAA/SOA/NS (plus the DNSSEC
  types a signed zone needs):** not built. Static records (for example,
  in-zone NS addresses) are domains without a check. DNSSEC itself is
  built; see [docs/compliance.md](docs/compliance.md#dnssec).

## Roadmap

Ordered by risk removed per unit of effort:

1. **Multi-vantage health with quorum.** Today each node trusts only its own
   probes, so a node-side partition makes it fail healthy backends. Peers
   should exchange verdicts (pull `/api/v1/status`), and a backend should go
   down only on a majority vote. This is the problem k8gb solves with
   cross-cluster state, and the one most GSLBs get wrong.
2. **Anycast announcement.** Use GoBGP to announce the DNS service IPs, and
   withdraw them when gslbd is unhealthy or not ready. DNS TTLs and resolver
   caching put a floor on DNS failover; anycast moves the DNS servers
   themselves.
3. **A write API with persisted overrides** (drain, force down, weights). This
   is the base for the UI and a Kubernetes controller. It's gdnsd's
   `admin_state` idea with an API in front.
4. **AF_XDP data path and CBPF CPU steering**, measured on real NICs with
   dnsperf. Precomputed O(1) selection tables come with it (needed anyway
   for pools above ~16 backends with affinity).
5. **Topology from data:** a MaxMind/IPinfo loader, and RTT measurements per
   resolver network. This is ngrok's "shortest latency from the resolver to
   the PoP", fed into the same `topology` table.
6. **UI** with Arc (uiarc.dev) on top of `/api/v1/status` and the write API,
   embedded with `go:embed`. It comes last because operators use it during
   incidents, and an incident UI over an API that doesn't exist is decoration.
7. **Real-hardware capacity test** (see Capacity), with a USL fit. Native
   XDP is tested on a veth pair (`TestXDPFloodFilter`). A virtio_net or
   physical NIC measurement is not. This machine cannot produce it.
8. Smaller items:
   - a dnstap exporter for the query log
   - DNS cookie secret rollover (accept the previous secret, RFC 9018 §5)
   - more check types, ported from Seesaw's `healthcheck` package
     (Apache-2.0, github.com/google/seesaw)

## Repository layout

| Path | Contents |
|---|---|
| [cmd/gslbd/](cmd/gslbd/) | The daemon: signals, reload, SIGUSR2 upgrade, memory limit |
| [internal/config/](internal/config/) | YAML config, defaults and validation |
| [internal/health/](internal/health/) | Probes and the atomic health verdicts |
| [internal/state/](internal/state/) | The immutable snapshot and the selection algorithm |
| [internal/dnsserver/](internal/dnsserver/) | Wire-format responder, UDP/TCP serving. `unsafe` exists only in `udp_linux.go`. |
| [internal/admin/](internal/admin/) | Admin HTTP: liveness, readiness, Prometheus, status API, pprof |
| [internal/telemetry/](internal/telemetry/) | Exponential histograms, metric model, OTLP/JSON exporter, OTel log handler |
| [internal/querylog/](internal/querylog/) | VSL-style live query log and its query language |
| [internal/rrl/](internal/rrl/) | Response Rate Limiting (GCRA, lock-free shared table) |
| [internal/dnssec/](internal/dnssec/) | Zone signing, BIND key files, NSEC, CDS/CDNSKEY, CSYNC |
| [internal/sim/](internal/sim/) | Deterministic simulation (wasip1 guest, wazero host) |
| [internal/xdpfilter/](internal/xdpfilter/) | XDP pre-filter: C source in `bpf/`, committed bpf2go objects, Go loader (cilium/ebpf) |
| [scripts/fips-build.sh](scripts/fips-build.sh) | The FIPS build the image and `TestFIPS` both run |
| [deploy/](deploy/), [Dockerfile](Dockerfile), [scripts/kind-e2e.sh](scripts/kind-e2e.sh) | Image, Kubernetes manifests, real-cluster test |
| [docs/cloud-native.md](docs/cloud-native.md) | CNCF, twelve-factor, OpenTelemetry and OpenSSF map |
| [e2e/](e2e/) | End-to-end suite against the real binary |
| [docs/compliance.md](docs/compliance.md) | RFC, ICANN KINDNS and OSI-layer compliance matrix, with the test for each item |
| [examples/](examples/) | Annotated configuration |

The Google Seesaw code this project started from is removed; the original
is at github.com/google/seesaw (Apache-2.0). The OpenGSLB reference clone lives outside the
repository, in `../cng-gslb-reference/`, so AGPL code can't be committed by
accident.

## Licensing note

- OpenGSLB is AGPL-3.0 (or commercial), and katran is GPL-2.0. Nothing here
  is copied from either; only ideas and RFC behaviour are reused. Keep it
  that way unless the project accepts those licenses.
- This repository has no license file yet. Until one is chosen, the code is
  all rights reserved. Seesaw's Apache-2.0 license went with its code.
- In gdnsd 4.x, the core (`src/`, `gdmaps/`) is MIT, so code can be borrowed
  with attribution. Its tests and legacy plugins (`legplug/`, including
  multifo, weighted and geoip) are GPL-3.0-or-later: ideas only.

## References

Every source was read at the original.

1. Thaler, Ravishankar. *Using Name-Based Mappings to Increase Hit Rates.* IEEE/ACM ToN, 1998. https://doi.org/10.1109/90.663936
2. Schindelhauer, Schomaker. *Weighted Distributed Hash Tables.* SPAA 2005. https://forum.cone.informatik.uni-freiburg.de/pubs/WDHT.pdf
5. Lamping, Veach. *A Fast, Minimal Memory, Consistent Hash Algorithm.* 2014. https://arxiv.org/abs/1406.2294
7. Eisenbud et al. *Maglev: A Fast and Reliable Software Network Load Balancer.* NSDI 2016. https://www.usenix.org/system/files/conference/nsdi16/nsdi16-paper-eisenbud.pdf
8. Mendelson et al. *AnchorHash: A Scalable Consistent Hash.* 2020. https://arxiv.org/abs/1812.09674
10. Walker. *An Efficient Method for Generating Discrete Random Variables with General Distributions.* ACM TOMS, 1977. https://doi.org/10.1145/355744.355749
14. Hayashibara et al. *The φ Accrual Failure Detector.* SRDS 2004.
15. Das, Gupta, Motivala. *SWIM.* DSN 2002. https://www.cs.cornell.edu/projects/Quicksilver/public_pdfs/SWIM.pdf
16. Dadgar, Phillips, Currey. *Lifeguard.* 2018. https://arxiv.org/abs/1707.00788
17. AWS. *How Route 53 determines whether a health check is healthy.* https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-failover-determining-health-of-endpoints.html
18. ITU-T I.371 (GCRA); summary: https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm
20. Vixie, Schryver. *DNS Response Rate Limiting.* ISC-TN-2012-1. https://ftp.isc.org/isc/pubs/tn/isc-tn-2012-1.txt
22. Cormode, Muthukrishnan. *The Count-Min Sketch.* J. Algorithms, 2005.
23. Metwally, Agrawal, El Abbadi. *Efficient Computation of Frequent and Top-k Elements in Data Streams.* ICDT 2005.
24. Gunther. *A General Theory of Computational Scalability Based on Rational Functions.* 2008. https://arxiv.org/abs/0808.1431
27. Cosma (AWS). *UDP buffers tuning.* DNS-OARC 25, 2016.
29. Rizzo. *netmap.* USENIX ATC 2012. https://www.usenix.org/system/files/conference/atc12/atc12-final186.pdf
31. Majkowski. *How to receive a million packets per second.* Cloudflare, 2015. https://blog.cloudflare.com/how-to-receive-a-million-packets/
38. moby PR #46762 (io_uring blocked by default seccomp). https://github.com/moby/moby/pull/46762
40. Høiland-Jørgensen et al. *The eXpress Data Path.* CoNEXT 2018. https://doi.org/10.1145/3281411.3281443
41. Peltan (CZ.NIC). *DNS response rate speedup using XDP.* DNS-OARC 2020.
42. CENGN/CIRA. *XDP-accelerated Knot DNS.* DNS-OARC 36, 2021.
43. PowerDNS. *Improving DNSdist performance with AF_XDP.* 2024. https://blog.powerdns.com/improving-dnsdist-performance-with-af_xdp
44. NLnet Labs. *Experimental support for AF_XDP sockets in NSD.* 2025. https://blog.apnic.net/2025/08/04/experimental-support-for-af_xdp-sockets-in-nsd/
47. Peters, Toorop, Hendriks. *XDP-based DNS hot cache.* NLnet Labs, 2024. https://nlnetlabs.nl/downloads/publications/report_xdp-based-dns-hot-cache_2024-02-14.pdf
48. OpenTelemetry metrics data model, ExponentialHistogram. https://opentelemetry.io/docs/specs/otel/metrics/data-model/#exponentialhistogram
51. OTLP specification, JSON Protobuf Encoding. https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding
- Vinyl Cache documentation: probes https://vinyl-cache.org/docs/trunk/reference/vcl-probe.html, directors https://vinyl-cache.org/docs/trunk/reference/vmod_directors.html, VTC https://vinyl-cache.org/docs/trunk/reference/vtc.html

