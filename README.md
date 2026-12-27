# gslbd

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18883/badge)](https://www.bestpractices.dev/projects/18883/passing)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/18883/baseline)](https://www.bestpractices.dev/projects/18883/baseline-1)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/BulzN/gslbd/badge)](https://scorecard.dev/viewer/?uri=github.com/BulzN/gslbd)

gslbd is an authoritative DNS server for a name that has more than one
address. It answers with the addresses that are still up, and it can prefer
a site closer to the client. A query does no heap allocation. That figure
is a measurement, and the measurement is in the chapter on numbers.

This is a personal project. Copyright (C) 2026 BulzN. A copy that is passed
on has to keep that notice. The short form is under [License](#license).

## Contents

1. [The problem](#1-the-problem)
2. [What others had already built](#2-what-others-had-already-built)
3. [The design](#3-the-design)
4. [Inventory of what the tree does](#inventory-of-what-the-tree-does)
5. [Numbers](#numbers)
6. [Testing](#testing)
7. [Capacity](#capacity-1-billion-queriess-with-0-errors)
8. [Why it is fast, and why it is written in Go](#why-it-is-fast)
9. [Ideas taken from other systems](#ideas-taken-from-gdnsd)
10. [Mathematics](#mathematics)
11. [Failure detection](#failure-detection)
12. [Throughput per CPU cycle](#throughput-per-cpu-cycle)
13. [Telemetry](#telemetry)
14. [Selection model](#selection-model)
15. [Release and running](#release)
16. [What is not built, and what remains](#deliberately-not-built)
17. [References](#references)
18. [License](#license)

## 1. The problem

A resolver asks for a name. Behind that name sit several backends, in one
site or in several. Some of those backends fail. Some fail only for part
of their traffic. The path from this node to a backend can fail while the
backend itself is well. Clients cache. Resolvers cache. An answer that was
right a few seconds ago can send traffic to a machine that is already gone.

The same server is also a reflector. A spoofed query can make it send a
larger answer to a victim. A flood of queries can fill the socket buffers
and starve the queries that matter.

A useful server therefore has to do four things at once.

1. Speak DNS correctly, including the negative answers, the EDNS options,
   and the cases a hostile client will send.
2. Decide which backends may be answered, from health, geography, weight,
   and the operator's own override, and do that without putting a lock on
   the query path.
3. Keep the query path cheap enough that the kernel, and not the handler,
   is the limit.
4. Survive the day when the network, the backends, or the operator's own
   configuration misbehave.

Health is the hard part of the second duty. A backend that is dead is easy
to see. A backend that loses one probe in four is not. Loss on a real path
comes in bursts, so a detector that assumes each probe fails on its own
will promise a false-alarm rate it cannot keep. One node's view of a
backend can also be wrong, because the node's own network is partitioned.
Withdrawing a name on that single view is how a healthy site disappears.

The rest of this document is how those duties were built, which published
results they rest on, and which measurements support the claims.

## 2. What others had already built

The pieces of this problem were solved, separately, by systems that did
not have to solve all of them at once.

Authoritative servers such as BIND, NSD and Knot already knew how to
answer DNS, and BIND's Response Rate Limiting showed how a server can
refuse to be a reflector without refusing a real client. gdnsd treated
GSLB as a first-class DNS problem: an up-threshold so a dying site is not
left with all of the traffic, geo maps, and an `admin_state` an operator
can set. Its later direction is that the server should not do its own
monitoring, and should take health from elsewhere.

HAProxy and NGINX had already learned which checks an operator needs when
a backend is half dead: drain, slow start, a faster probe while the state
is in doubt, and a body that must contain a given string. Those servers
see the connections. A DNS server does not, so the passive checks and the
least-connection policies do not carry over. Vinyl Cache had already
worked out slow start after recovery, a warm standby share, configuration
generations with instant rollback, and a live query log that costs nothing
when nobody is reading.

Route 53 keeps an endpoint until fewer than about 18 percent of its
checkers are healthy, so that one network partition cannot withdraw the
name. k8gb offers round robin, weighted, failover and geo policies for
Kubernetes, and takes health from Pod readiness. katran and glb-director
solve a different problem: they move packets. OpenGSLB attacked the same
DNS problem as this server, and allocated 64 times per query.

The mathematics used here is older than any of those programs. Weighted
rendezvous hashing is Thaler and Ravishankar, and Schindelhauer and
Schomaker. Page's CUSUM, with Lorden's bound and Moustakides' optimality,
is the detector for a backend that is only partly failed. The Gilbert
channel is the model for loss that comes in bursts. GCRA is the rate
limiter. Little's law sizes the checker. Those results are in
[Mathematics](#mathematics) and [Failure detection](#failure-detection),
with the papers in [References](#references).

What this server takes from that work is the idea and the published
behaviour. The code was written for gslbd. The license chapter says why
that distinction matters.

## 3. The design

The query path reads an immutable snapshot and a set of atomic health
bits. A reload builds a new snapshot and swaps the pointer. A health flip
stores one bit. Selection is weighted random, or weighted rendezvous when
the client should stay with one backend. Rendezvous was chosen over
Maglev because a DNS pool is small, a table would have to be rebuilt on
every health change, and a failure should move only the failed backend's
clients.

Health is probed off the query path. A target shared by several domains
is probed once. Errors that belong to this host, such as an exhausted file
descriptor table, never count against a backend. When peers are
configured, each node publishes its own probe verdicts, and a backend is
withdrawn only when down votes are a strict majority of the configured
vantages. A peer that does not answer abstains. One isolated node cannot
withdraw a backend by itself.

The operator can drain a backend, force it up or down, or change its
weight, without editing the file. Those overrides survive a reload and a
restart. The admin port is a control plane. It binds to loopback by
default. Writes are accepted from loopback only, when the Host header is
an IP address or localhost, and when the request presents the shared
admin token. The override log records the operator name, not only
`127.0.0.1`.

On Linux the service prefixes can be announced through the host's BGP
daemon while gslbd is ready, and withdrawn when the process dies. DNS
TTLs put a floor on DNS failover. Anycast moves the servers themselves.

Floods are limited twice. Response Rate Limiting uses one GCRA table
shared by every core, because splitting the table N ways dropped
legitimate queries. An XDP program can drop a flood in the driver, before
the socket buffer exists. Query load and the filter were measured on a
physical NIC (see [Capacity](#capacity-1-billion-queriess-with-0-errors)).
A flood at line rate was not.

## Inventory of what the tree does

The list below is what the tree does today, and a test covers each item.
What is missing is missing on purpose, or it is still on the roadmap.

- Authoritative DNS over UDP and TCP, with correct negative answers (NXDOMAIN
  vs. NODATA with SOA, empty non-terminals), 0x20 case echo, EDNS(0),
  BADVERS, TC fallback, REFUSED outside its zones, and no answers to responses
- EDNS Client Subnet (RFC 7871), with the response scope set correctly
- One selection model that covers round robin, weighted, failover, geo
  steering with ordered fallback regions, sticky client affinity, an
  up-threshold, and fail-open
- Geo steering from configured prefixes and from a GeoIP database (MaxMind,
  IPinfo, or your own measurements), by country, continent or named region
- Anycast on Linux: the service prefixes are announced through the host's
  BGP daemon only while gslbd is ready and answering, and withdrawn with the
  process on a crash
- Records next to the steered addresses, of any type that is plain data: SRV
  and NAPTR for service discovery (with them the node selection of 3GPP TS
  29.303), HTTPS and SVCB, CAA, TXT, TLSA. One that leads to a steered name is
  left out while that name has no healthy backend, also in a signed zone
- DNS error reporting (RFC 9567) in both roles. Resolvers are told where to
  report that a zone fails to resolve or validate, and gslbd takes those reports,
  counts them and logs the name
- Linux UDP served with batched `recvmmsg`/`sendmmsg`, one thread and one socket
  for each CPU, each packet answered on the CPU that received it, and a thread
  that is behind helped by the others. `IPV6_PKTINFO`/`IP_PKTINFO` let wildcard
  binds reply from the address that was queried
- TCP, UDP, HTTP, HTTPS and DNS health checks with rise/fall thresholds, jitter, a global
  in-flight limit, and dedup of shared targets. Errors from the prober's own
  host (EMFILE, ENOBUFS, ...) never count against a backend, and transition
  logs are rate limited per target
- Slow start after recovery (`rampup`) and a warm standby share (`warmup`),
  both from Vinyl Cache's shard director
- Operator overrides at run time, without a config change: drain a backend,
  force it up or down, or scale its weight, with `PUT /api/v1/pins/<address>`.
  They are kept in a file and survive reloads, restarts and upgrades
  (HAProxy's `set server state` and `set weight`, gdnsd's `admin_state`).
  Every change is logged with the address, the value before and after, and
  the client that made it. With `health.share_overrides` a change on one node
  holds on all of them within about a second, also on one that was away
- Health from outside the process, `PUT /api/v1/reports/<address>`. A
  controller, or a backend about to stop, reports how much of its capacity a
  backend can serve, 0 to 100%. A report is a lease: a reporter that dies
  cannot keep a backend out
- An operator page on the admin port (`http://127.0.0.1:9353/`): every
  domain and backend, what DNS does with it and why, search, a filter for
  what needs attention, and the overrides above. The server writes HTML.
  There is no JavaScript. The board reloads every 5 seconds by default, and
  that period can be changed or paused. A page holds about 200 backends, so
  the work of one reload does not grow with the configuration.
- Health checks that can look at the body (`expect_body`) and that probe
  faster while a backend is changing state (`fast_interval`), both from
  HAProxy
- `gslbd -check` prints what each health check means, worst-case detection
  and recovery time, false-down rate, the same rate for loss that comes in
  bursts, how a backend that loses part of its probes is treated, and a
  Little's-law sizing warning for the probe concurrency
- `gslbd -geoip <address>` prints the region one client address is steered to,
  what matched it, and the regions tried after that one
- A detector for gray failure, `detector: cusum` (Page's CUSUM). A backend
  that answers but loses a quarter of its requests is taken out, which three
  failures in a row never do
- Rendezvous hashing in integers only, so that every node on every
  architecture gives the same answer to the same client, checked on six of them
- Hot reload (SIGHUP) without health resets, and zero-loss upgrades
  (SIGUSR2) that hand the live sockets to the new binary
- OpenTelemetry, OTLP/HTTP metrics push (dependency-free), ~65 fixed series
  whatever the configuration size, exponential histograms, logs in the OTel
  log data model. Prometheus text and OpenMetrics on the admin port from the
  same metrics
- A liveness check that goes through the DNS data path, a JSON status API,
  pprof, and GOMEMLIMIT taken from the cgroup
- Configuration in YAML or **CUE**, validated against one embedded CUE
  schema (`internal/config/schema.cue`). Errors carry file, line and column.
  Operators can run the same schema with `cue vet`
- Configuration generations, every applied configuration is retained and
  can be switched back to instantly over the admin API (Vinyl's
  `vcl.load` / `vcl.use`)
- A live query log in the style of Vinyl's VSL, with a VSL-like query
  language. It records nothing unless someone is reading. The same records
  can go to a dnstap collector
- Response Rate Limiting (BIND's RRL, ICANN SSAC SAC065) using the GCRA
  algorithm, one shared table updated with compare-and-swap, exact per-key
  rates, 12 ns per decision (48 ns with every core on one key). Truncated
  slips send real clients to TCP. Clients with a valid DNS cookie are
  exempt, and client-cookie-only clients get BADCOOKIE so they can earn
  that exemption
- An optional smaller UDP limit for clients without a valid DNS cookie
  (`dns.max_udp_size_without_cookie`), which bounds what one forged query can
  reflect. See [the measurement](#what-one-forged-query-reflects)
- **In-kernel flood filter (XDP)**, a per-source-network query budget
  (GCRA, exact across CPUs through compare-and-swap) enforced in the driver
  on interfaces with native XDP, and after the socket buffer is allocated on
  the others (veth, tunnels), plus a DNS server-cookie check (SipHash-2-4,
  current and previous secret) so a random-source flood is held to a per-CPU
  budget, plus drops for runts and DNS responses aimed at us. Settings and
  exempt networks update live. Requirements, sizing rules and limits are in
  [docs/xdp.md](docs/xdp.md). Numbers are in [Capacity](#numbers) and come
  from `TestXDPFloodFilter`
- DNSSEC, pre-signed static RRsets and an NSEC chain, address signatures made
  with no lock and cached per RRset, BIND key files, KSK/ZSK rollover by key timing. See
  [docs/compliance.md](docs/compliance.md#dnssec)
- Deterministic simulation of the real checker, answer path, RRL and signer
  (`make dst`). What 256 seeds do and do not cover is under
  [Testing](#testing)
- Latency control, UDP queries that waited longer than `dns.shed_after` in
  the kernel buffer (read from kernel receive timestamps) are shed unanswered
  instead of answered late (CoDel's idea), and every query's wait is recorded
  in a queue-delay histogram
- Health probes that ran far past their timeout because gslbd itself was
  frozen (SIGSTOP, VM pause) never count against the backend
- Cloud-native, Red Hat hardened static image (FIPS 140-3 module in the
  binary, non-root, digest-pinned, 50.8 MB measured), Kubernetes manifests
  that pass the enforced "restricted" Pod Security Standard on a real
  cluster, a drain delay after SIGTERM, ConfigMap reloads without a signal,
  and `GSLBD_CONFIG`. See [docs/cloud-native.md](docs/cloud-native.md)
- Standards, DNS cookies (RFC 7873/9018, verified against the RFC's test
  vectors), Extended DNS Errors (RFC 8914), NSID (RFC 5001), edns-tcp-keepalive
  (RFC 7828), RFC 9619/9824 query rules, RFC 9715 fragmentation settings, and
  RFC 9210 per-source TCP limits. The full matrix with tests is in
  [docs/compliance.md](docs/compliance.md)

Verification.

- Every feature has an end-to-end test against the real binary, plus a chaos
  suite (see [Testing](#testing)). A mutation check confirmed the chaos tests
  catch the regressions they target.
- Responses are checked against `miekg/dns` as an independent oracle.
- The parser has been fuzzed for about 16M executions with no crash.
- The race detector is clean on macOS and Linux.
- golangci-lint, including gosec, reports nothing.

## Numbers

These are measured on an Apple M4 with the same scenario for both, 4 weighted
IPv4 backends behind live health state, and an EDNS query. The OpenGSLB
figures **exclude** wire parse/pack, while the gslbd figures **include** them.

| | ns/query, 1 core | ns/query, 8 cores | allocs/query | bytes/query |
|---|---|---|---|---|
| OpenGSLB `ServeDNS` | 1472 | 882 (slower than 4 cores, 653) | 64 | 1800 |
| gslbd `handle` | 90 | 18 | 0 | 0 |
| gslbd with ECS, mean of an affinity and a geo name | 122 | none | 0 | 0 |
| gslbd, signed answer / signed NXDOMAIN | 183 / 171 | none | 0 | 0 |

Under load on Linux (Docker on the M4, loopback), the CPU profile is the
most important number in this file. **85% of gslbd's CPU is in the kernel's
send and receive syscalls, and all of the DNS logic is 5.7%.**

Batch size sweep. gslbd was pinned to 2 saturated CPUs and the load
generator to 8. Each figure is a single run.

| `recvmmsg`/`sendmmsg` batch | 1 | 4 | 16 | 32 | **64** | 128 |
|---|---|---|---|---|---|---|
| CPU per query (ns) | 1204 | 1274 | 1020 | 853 | **809** | 814 |
| queries/s | 851K | 783K | 1.00M | 1.18M | **1.27M** | 1.27M |

$`a`$ is about 800 ns of per-packet kernel work, and $`b`$ is about
400 ns per syscall pair. netmap's paper measured about 390 ns for the
same per-call cost. Batch 64 is on the floor, so batching is finished.
Pinned to a single core, gslbd was saturated at **1.18M queries/s**
(850 ns per query).

```math
C(B) = a + \frac{b}{B}
```
With 2–5 cores, gslbd sat at about 50% CPU, so the load generator was the
limit. Measuring scaling across cores needs separate machines.

In-kernel flood filter (`TestXDPFloodFilter`). One /24 floods identical
queries for 3 s while another network sends normal traffic, once without
the filter and once with it, in both XDP attach modes. Generic mode is on
loopback with 4 flood senders. Native (driver) mode is on a veth pair with
gslbd in its own network namespace, with 1 sender (reason below). Four runs
of each.

| | Flood packets | gslbd CPU | Legitimate network |
|---|---|---|---|
| Generic, without the filter | 8.9–9.2M (~3M/s) | 9.6–12.5 CPU-s (~4 cores) | 5–8 failed of ~30 |
| Generic, with the filter (200/s per /24) | 12.4–12.6M (~4.1M/s) | **0.02–0.03 CPU-s** | **0 failed** of 40 |
| Native, without the filter | 4.7–4.8M (~1.6M/s) | 3.1 CPU-s | 0–5 failed of ~37 |
| Native, with the filter | 5.4–5.5M (~1.8M/s) | **0.01–0.02 CPU-s** | **0 failed** of 40 |

Each run passed exactly 840 packets, 200/s × 3 s + 200 of burst + 40
legitimate queries. Everything else was dropped in the kernel. The test
checks that the kernel reports the program attached in driver mode, so it
can't silently fall back to generic.

**XDP has a capacity, and past it drops are indiscriminate.** With 4
senders, the veth's single receive queue (one core, which copies each packet
because it lacks XDP headroom, ~2.7 Mpps) overflowed its 256-entry ring.
4.2M packets died before the program ran, legitimate queries among them,
and the legitimate network lost 5 of 26. On a real NIC the same thing shows
up as RX ring overflows (`rx_missed`). Filtering capacity is the number of
receive queues × the per-core XDP rate. The XDP paper measured 24 Mpps per
core for a bare drop on a 100G NIC [40]. This program parses headers and
does two map lookups per packet, so expect less. Its own cost was measured at
50 ns per dropped packet (Xeon 8375C, `docs/xdp.md` section 9.1), its drop rate
on a NIC was not. A flood beyond that needs more
queues and cores, or scrubbing upstream (anycast spreading it, the provider).
The test uses one sender in native mode because a sender spends more per
packet than the receiving queue, so it can't overflow the queue on any CPU.
The test records packets lost before XDP and prints them on failure.

Native mode on a veth is a real driver hook, but veth's copy makes it
pessimistic. A physical NIC runs XDP on its DMA pages before any socket
buffer exists. On a physical NIC (`ena`) the filter attached in native mode,
passed exactly its budget of 300 out of 15,000 queries, and cost legitimate
queries about 3% of capacity. The rate at which a physical NIC drops a flood
is still not measured, because AWS forbids floods from its instances. See
[docs/xdp.md](docs/xdp.md), section 9.1. At its default settings that NIC
refuses native XDP, section 3.2 says what to change.

The shipping binary is `GOAMD64=v1`, set in `scripts/fips-build.sh`. That
baseline runs on every amd64, including hosts with no AVX. Go does not
vectorize the query path, so a higher microarchitecture level cannot move
the 800 ns of kernel work. That host had AVX2 and no AVX-512. v3 was not
measured, because the only NIC was the uplink. v4 was not built. There is
no runtime CPU dispatcher.

Selection cost against pool size (state package benchmark, M4, medians of 6
runs). It includes the atomic loads of the probe's and the quorum's verdict.

| backends | 2 | 4 | 16 | 64 | 100 |
|---|---|---|---|---|---|
| weighted random, 1 answer (ns) | 27 | 37 | 93 | 287 | 428 |
| weighted random, 4 answers (ns) | | 74 | 161 | 527 | 923 |
| affinity / weighted HRW (ns) | 35 | 53 | 175 | 648 | 994 |

All are linear. Up to about 16 backends, selection costs at most 22% of the
per-packet kernel cost of loopback. On a physical NIC a query costs 6,400 ns
of a thread, not 800, so even affinity over 100 backends is a small part of it.
A precomputed O(1) table would raise the throughput of such a domain by about
1.2x (1.3x if the server's core is half as fast as this one), and that of the
usual pool of a few backends by nothing that can be measured.

### What one forged query reflects

The size of the UDP answer to an EDNS query of 40 to 45 bytes, with
`max_udp_size` at its default of 1232. The signed zone has two keys, as during a
rollover.

| Query | Unsigned | Signed, ECDSA P-256 | Signed, RSA 2048 |
|---|---|---|---|
| A, one address | 60 B, 1.4x | 274 B, 6.2x | 658 B, 15x |
| AAAA, 16 addresses | 492 B, 11x | 706 B, 16x | 1090 B, 25x |
| A name that does not exist | 118 B, 2.6x | 840 B, 19x | truncated, 1.0x |
| DNSKEY | | 414 B, 10x | 1190 B, 30x |

So address answers are small, and signed ones are not. `rate_limit` bounds
what one victim network receives. `dns.max_udp_size_without_cookie: 128`
bounds every single answer: whatever is larger is sent truncated, at about
the size of the query (42 bytes for the 16 addresses, measured by
`TestUDPSizeWithoutCookie`), and a real client asks again over TCP, or over
UDP with its cookie. It is off by default, because at 128 every signed answer
costs a resolver that sends no cookies a TCP connection.

The E2E load test (`make loadtest`) runs an optimised binary and its Go
client on the same 10-vCPU VM. It held **895K queries/s for 10 s with zero
errors**, no timeouts, no wrong answers, and no kernel UDP buffer drops.

Each benchmark has its own command.

- gslbd hot path, `go test ./internal/dnsserver -run '^$' -bench Handle -cpu 1,4,8`
- OpenGSLB, run its own handler benchmark under the same conditions.

## Testing

A feature is not finished until a test drives the real binary. Unit tests
miss the parts that only show up once a process is listening, a probe is
running, and a signal arrives. `make check` runs lint, the secret scan,
the vulnerability scan, the unit tests with the race detector, the
deterministic simulation, the end to end suite, the chaos suite and the
kind suite.

GitHub Actions runs those same checks on every push to `main` and on pull
requests.

The suite in [e2e/](e2e/) works like this.

- It builds the real `gslbd` with the race detector, which halts on the first
  race.
- It starts gslbd as a process with a config file.
- It drives gslbd with real UDP/TCP DNS clients, real HTTP health endpoints on
  `127.0.0.x`, and real signals.

It runs on Linux only. On macOS, `make e2e` runs it in Docker.

| What is proven | Test |
|---|---|
| DNS semantics over UDP and TCP, truncation and TCP fallback, metric accuracy | `TestDNSProtocol` |
| Garbage, runts and responses dropped. TCP pipelining. Idle and oversized TCP closed | `TestHostileInput` |
| Health checks drive failover and recovery within a detection-time bound. SERVFAIL. Status API errors | `TestHealthFailover` |
| A packet gateway is found the way a 3GPP node does (NAPTR, SRV, address) in a signed zone. A dead site's records disappear, all come back when everything is dead, and delv and Unbound validate every version. HTTPS, CAA and an HTTPS alias at the apex | `TestRecords` |
| The parser mistakes of RFC 9267, 13 messages, each refused | `TestAnomalousMessages` |
| Error reporting: every answer of the zone names the agent, a report over TCP or with a valid cookie is counted and logged, one that may be forged is sent to TCP, and none gets NXDOMAIN | `TestErrorReports` |
| Three nodes in a chain share overrides: one set on the first reaches the last, a node that restarts has it before its first answer, taking it back on another node holds, and a peer without the token changes nothing. A node a second away from its peer still has it in time. 200 random histories on five nodes end alike, and nothing a peer sends makes a file that does not load | `TestSharedOverrides`, `TestShareConverges`, `TestShareFileAlwaysLoads` |
| A query from UDP port 0, which nothing can be sent to, costs its own answer and none of the others in the batch. Up to v0.3.0 it cost all that came after it | `TestRefusedReply`, `TestSendAfterRefusal` |
| Every packet reaches the socket of the CPU it arrived on, and when all of them arrive on one CPU the other threads answer half | `TestSteering` in `internal/dnsserver`, `TestSteeringAndHelp` |
| OpenMetrics for a scraper that asks for it, the older format for others, with the same samples | `TestOpenMetrics` |
| With affinity, the status API shows the answer share against the weight share, equal for many equal networks and far apart when one network dominates | `TestAffinityShare` |
| `gslbd -check` states what clients see, detection plus TTL and recovery plus rampup plus TTL, and warns when rampup is under three TTLs | `TestCheckMath` |
| The chains of the detectors against the decision code, the checker under simulation, and real packet loss, consecutive and cusum serve a 25% loss backend as predicted, and false downs in bursts match the exact count | `TestDetectorsMatchTheirChains`, `TestFailureDetectorBursts`, `TestGrayFailureServing`, `TestChaosGrayFailure`, `internal/qos` tests |
| 386 scapy packets in 26 groups (VLAN, QinQ, IPIP, SIT, GRE, WireGuard, VXLAN, extension headers, fragments, lying lengths, cookies) through the XDP program in Ethernet and tunnel mode, exact verdicts and counters from an independent model | `TestScapyCorpus`, `TestScapyCorpusIsCurrent` (`make corpus`) |
| Scapy packets and a flood through real kernel ipip, sit, ip6tnl, wireguard and vxlan devices with the filter attached, and a cookie resolver kept alive. GRE is refused by this kernel and only covered by the corpus | `TestXDPTunnelPackets`, `TestXDPTunnelFlood` |
| The same rendezvous vectors on six architectures, including big endian and 32 bit | `TestVectors`, `make determinism` |
| Pins drain or force a backend at once, the drained one stays out even when failing open, and pins survive a reload and a restart | `TestBackendPins` |
| Anycast over real eBGP between two BIRDs: announced when ready, withdrawn when the DNS self-check fails (0.7–0.8 s) and back (0.4 s), withdrawn 2–3 ms after SIGKILL with no gslbd code running, no gap across a SIGUSR2 upgrade, withdrawn at SIGTERM while still answering | `TestChaosAnycastBGP`, `TestTUNRoutes` (`make chaos`) |
| A backend that reports capacity 0 is out of the next answer while its probe still passes, and the page, the status and the metrics say why. 25% capacity gets 0.25 / 1.25 of the answers, failing open brings it back, a reload keeps the report, and it ends by itself when the reporter falls silent | `TestCapacityReports` |
| With two answers out of weights 100, 1, 1 and 1, the three equal backends are answered equally often. Every random number is tried for 13 weight lists, and the probabilities compared as whole numbers | `TestAnswerSetsFollowWeights`, `TestSpreadIsExact` |
| A 42 byte query for 16 addresses is answered with 490 bytes, and with 42 when the client has no valid cookie and `max_udp_size_without_cookie` is set. TCP and a cookie get the whole answer | `TestUDPSizeWithoutCookie` |
| A weight override splits answers as computed, a down pin comes back when failing open like a real outage, cross-site and rebound-host requests are refused, and overrides survive a restart | `TestBackendOverrides` |
| The operator page in headless Chromium against the real binary: it shows the status, drains and reweights through its form (and DNS follows), picks up a change made with curl by itself, refuses to overwrite an override that changed while the form was open, shows a write refused for its Host (DNS rebinding) instead of hiding it, runs no script, and meets no Content-Security-Policy violation | `TestUI` |
| The page at 2,000 domains and 10,000 backends: one page of 200 rows (8,254 DOM nodes), first render 0.10 s, 48 ms of main-thread work per reload, a JavaScript heap of 0.7 MB, its counts equal to the status API's, search in 72 ms, the attention filter and next page in 136 ms, an override from page 2 in 107 ms, and 0 of 5,254 DNS queries failed meanwhile (p99 0.7 ms) | `TestUILoad` |
| Quorum with two stand-in peers: one down vote of three keeps a backend, two withdraw it in 0.5 s, a peer that stops answering abstains and is counted and logged once, and a 0.1 peer whose status is over 1 MiB is still read | `TestQuorumPeers` |
| Three peers that hang do not hold up the peer that answers: every peer is read in the same round | `TestQuorumSlowPeers` |
| One IP on two ports is two probes: peers that vote one port down withdraw that name only | `TestQuorumSameAddrTwoPorts` |
| Rendezvous movement, a failure moves only its own clients, an addition takes only for itself, weights only move clients one way, shares match weights, order does not matter, several answers lose only the failed one | `TestMovement*` |
| A 200 whose body lacks `expect_body` is down, and comes back with the body | `TestHealthExpectBody` |
| A dns check (SERVFAIL), a udp send/expect check (no answer) and a tcp banner check (`554` instead of `220`) each take their backend down and bring it back | `TestHealthCheckTypes` |
| `fast_interval` confirms a failure in about one interval, against three without it | `TestHealthFastInterval` |
| Geo steering with ECS scope, fallback regions, `up_threshold`, and affinity that moves only a failed backend's clients and moves them back | `TestSteering` |
| Steering from a GeoIP database written by MaxMind's own writer: by country, by continent, by a region the record names, configured prefixes first, unknown networks to every backend, a database update on SIGHUP, `-check` flagging a country code the database does not use, and `-geoip` naming the region the queries are then steered to | `TestSteeringGeoIP` |
| SIGHUP applies atomically, never flaps health, keeps serving on a rejected config, and removes domains | `TestReload` |
| SIGTERM exits promptly with idle TCP clients connected | `TestGracefulShutdown` |
| Two SIGUSR2 upgrades in a row under load with **0 failed queries**. The admin listener moves too | `TestZeroLossUpgrade` |
| A wildcard bind replies from the address that was queried | `TestWildcardBindReplySource` |
| Sustained load with 0 timeouts, 0 wrong answers and 0 kernel UDP drops | `TestLoadZeroErrors` |
| OTLP export decoded with the official protobufs. 66 series with 301 domains. Final flush on shutdown. Every log line is an OTel log record | `TestTelemetry` |
| `/healthz` really queries the DNS data path | `TestLiveness` |
| `gslbd -check` prints the detection, recovery and false-alarm math | `TestCheckMath` |
| gslbd runs from a CUE file whose comprehension generates the domains. A schema violation on reload is rejected with its file position while the old config keeps serving | `TestCUEConfig` |
| Retained generations, a wrong deploy rolled back in 0.3 ms with no file change. Unknown generation → 404 | `TestConfigGenerations` |
| The query log streams exactly what its filter selects. A bad filter gets its column. A reader that never reads costs queries nothing and doesn't delay shutdown | `TestQueryLog` |
| dnstap through libfstrm's `fstrm_capture` and BIND's `dnstap-read`: both messages decode, with client port and transport, identity and version, and gslbd reconnects to a collector that went away | `TestDnstap` |
| RFC 8906 §8 probes plus cookies, EDE, NSID, keepalive, QDCOUNT 0/2, RFC 3597 and ECS scope rules, over UDP and TCP | `TestRFCCompliance` |
| RFC 9715 UDP size and RFC 2182/10001/KINDNS name-server warnings in `-check`. Configuration changes refused from non-loopback clients | `TestDeploymentGuidance` |
| RRL, a burst from one network gets exactly rate + 1 answers (21 at 20/s), the rest slipped or dropped. Another network, TCP and valid-cookie clients are unaffected | `TestRateLimit` |
| SIGTERM with `shutdown_delay`, readiness fails at once while DNS keeps answering | `TestShutdownDrain` |
| ConfigMap-style `..data` symlink swap applied without a signal. A broken update rejected once | `TestConfigWatchSymlink` |
| XDP program on hand-built packets through BPF_PROG_TEST_RUN (real verifier, JIT and maps), exact per-network budget (11 of 100 at 10/s), shared within a /24 or /56, runts padded by Ethernet and responses dropped, fragments, TCP and other ports passed, exempt networks, live updates | `internal/xdpfilter` (`make chaos`) |
| The same flood with and without the filter, in generic mode (loopback) and native mode (veth driver. Driver attach verified), gslbd CPU 150–600× lower, 0 legitimate failures, packets lost before XDP recorded | `TestXDPFloodFilter` (`make chaos`) |
| IPv6 as transport, which no earlier end-to-end test used, IPv4-only, IPv6-only and dual-stack listeners over UDP and TCP, reply source address on a dual-stack wildcard (IPv4 clients arrive v4-mapped), cookies bound to the address family, IPv6 steering by ECS, health probes of IPv6 backends, family independence, RRL by /56, and live XDP flood and cookie proof over IPv6. Each was confirmed able to fail by breaking the feature it tests | `TestIPFamilies`, `TestFamiliesAreIndependent`, `TestIPv6Steering`, `TestChaosIPv6MultiAddress`, `TestXDPFloodFilterIPv6`, `TestXDPCookieIPv6` |
| XDP, further, all IPv4 and IPv6 prefix lengths, the previous cookie secret (unit, and through the daemon with a control), a name over 255 bytes is no proof, a short first buffer is not dropped, the unproven budget is per CPU, the attach retry. Cost per path, old against new program, measured on a real host | `TestPrefixMasks`, `TestPreviousSecret`, `TestXDPCookieRotation`, `TestUnverifiedBudgetIsPerCPU`, [docs/xdp.md](docs/xdp.md) |
| A real Kubernetes API server (kind), restricted PSS enforced, DNS through the Service, probes, PDB disruption, ConfigMap update served after 23 s with 0 restarts | `make k8s-e2e` |
| A recovered backend ramps up linearly in share of the answers, even at weight 9 against 1, and warmup gives the standby its share (20%) | `TestRampupAndWarmup` |
| DNSSEC, delv and Unbound validate positive and negative answers. ZSK pre-publish and KSK double-DS rollover | `TestDNSSEC`, `TestDNSSECRollover` |
| The image's FIPS build (`scripts/fips-build.sh`, module id in `scripts/fips-module`) signs with algorithms 13 and 15 under `GODEBUG=fips140=only`, and a cookie exchange still works | `TestFIPS` |
| Deterministic simulation, the real health checker, answer path, RRL and signer under wazero, 256 seeds, byte-identical replay | `make dst` (`TestDST`, `TestDSTDeterminism`, `TestFailureDetectorQoS`) |
| Spoofed random-source flood, without a cookie check the filter cannot tell sources apart. With it, forged packets die in the kernel and a cookie resolver is answered | `TestXDPSpoofedFlood` (`make chaos`) |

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
program, that emulator returns ENOSYS for bpf. `make chaos` on a Linux
kernel is the XDP proof. This is not a test of a physical NIC.

### Chaos engineering

The chaos suite injects faults from outside the binary, the way an
operator's worst day would deliver them, in the style of Vinyl's VTC fault
injection. A **critical error** is any of.

- a crash, hang or data race
- an answer with an address that isn't configured
- a failed query the configuration says must be answered
- unbounded growth in goroutines, probes or memory
- not recovering once the fault stops

| Fault | What must hold | Test | Result |
|---|---|---|---|
| Every backend flaps every 20–80 ms for 4 s, under load | Every query answered from configured addresses. ≤5 transition logs per target per minute. No goroutine growth | `TestChaosFlapStorm` | 625K queries, 0 failed |
| Hanging, trickling (slowloris), resetting, redirecting, 500ing and 64 MiB backends. 32 hanging targets saturating `max_in_flight: 4` | Each verdict correct. Detection slows no more than Little's law predicts. Startup warns that the checker is undersized | `TestChaosPathologicalBackends` | detected in 1.01 s. Predicted bound 2.15 s |
| ~80K garbage packets/s over UDP plus TCP junk, then 1 s of unpaced flood from every core | 0 valid queries lost during the garbage. The flood may drop packets (that's overload). Recovery must be fast and complete | `TestChaosGarbageAndOverload` | 0 failed under garbage. After a flood causing ~1.7M kernel drops/s, recovered in 4–16 ms, then 0 failed (6/6 runs) |
| 3× `max_tcp_conns` idle TCP connections | UDP unaffected. Excess shed, not queued. TCP capacity returns | `TestChaosTCPExhaustion` | 149K UDP queries, 0 failed |
| 40 SIGHUPs (valid, broken, adding and removing domains) and a SIGUSR2 upgrade, while backends flap, under load | 0 failed queries. Probes match the final config. No goroutine growth. Clean exit | `TestChaosReloadStormAndUpgrade` | 326K queries, 0 failed |
| SIGKILL under load, then restart on the same ports | Restart binds at once and is ready fast. 0 failures after | `TestChaosKillRestart` | ready in 24 ms |
| 1 CPU, `GOMEMLIMIT=64MiB`, 5,000 domains, host CPUs saturated by other work | Every query answered. Memory within the limit | `TestChaosStarvation` | 19K queries, 0 failed |
| File descriptor limit of 30, so probes hit EMFILE | No healthy backend marked down (local errors are the prober's fault). DNS keeps answering | `TestChaosFDExhaustion` | 133K queries, 0 failed |
| Reflection attack, queries spoofed as one victim /24 asking for ANY, within capacity | The victim receives about 1/slip of the attack's bytes (no amplification). A legitimate network sees 0 failures | `TestChaosReflectionAttack` | factor 0.500. 0 legitimate failures |
| Random-subdomain flood (water torture) from one network | Limited as one key (the zone). Other networks unaffected | `TestChaosRandomSubdomainFlood` | 21 of 400 answered. 0 failures elsewhere |
| SIGSTOP for 2.5 s under load, then SIGCONT | No backend marked down. Queries that waited through the freeze shed. Fresh queries answered at once | `TestChaosFreezeThaw` | 675 shed. First answer 14 ms after thaw |
| tc netem on every packet, 10% loss, 30±15 ms delay, 5% reordering, 2% duplication | A 4-try resolver succeeds ≥ 99%. 0 wrong answers. Backends up after healing. No goroutine leak | `TestChaosNetemLossyNetwork` (`make chaos`) | 0 failed, 0 wrong |
| tc netem, 100% loss (partition) for 3 s, then healing | Backends correctly down, then DNS answers within 1 ms of healing, backends back in 0.6 s, no leak | `TestChaosNetemPartition` (`make chaos`) | as stated |

The overload test first failed 2 runs in 4. The failed queries had been sent
in the first instant after the flood, into socket buffers still full of
flood packets, and timed out at exactly the client's 1 s. That's physics,
not a defect, so the test now measures recovery time explicitly instead of
pretending overload drops nothing.

The chaos suite led to these changes before it went green.

- probe errors are now classified as backend errors or local errors
- health transition logs are rate limited, so a flapping backend can't
  flood the logs during an incident
- probe concurrency is checked against Little's law

`make chaos` runs the whole chaos suite with `NET_ADMIN` and iproute2, so the
netem tests run too. Elsewhere they skip themselves.

The first runs of the suite failed in four places. Each one changed the
code, because the test had found a real fault or a dishonest test.

1. **Per-worker RRL tables.** Splitting the rate N ways looked like a way
   to avoid a shared table. Poisson clustering then dropped legitimate
   queries at 65% of the limit. One table, updated with compare-and-swap,
   keeps the rate the operator configured.
2. **The reflection test.** The unpaced flood exceeded CPU capacity. That's
   honest, RRL limits amplification, not CPU. The test now stays within
   capacity, and overload has its own test.
3. **Goroutines after a partition.** They decay within a second. It was a
   transient, not a leak. Tests now require counts to settle, and dump the
   stacks if they don't.
4. **The kind script.** A stale port-forward, and a readiness grep that
   matched dig's error text. Both were script bugs, now fixed.

On its first run the suite found two defects, both now fixed.

- **Wildcard reply source.** Replies on a wildcard bind left from the wrong
  source address. Fixed with PKTINFO.
- **Lost queries during restart.** Overlapping processes with
  `SO_REUSEPORT` lost 1 query in 367K. Handing over the sockets still lost 6
  in 173K, because the old process closed sockets whose datagrams it had
  already read. Readers now finish their batch before the sockets close. The
  upgrade test then passed 10 of 10 repeated runs.

## Capacity, 1 billion queries/s with 0 errors?

One node can't do that, but a fleet can. The requirement also needs
restating before anyone builds for it.

**What one node is measured at, on loopback.**

- 895K q/s with zero errors on a 10-vCPU VM shared with its load generator
- 1.18M q/s on one saturated core

Loopback flatters the per-core figure, there's no NIC driver, no IRQs and no
DMA.

**Against others, v0.3.0.** On the same NIC, cores and questions, it is 8% to 20%
faster than Knot DNS on 1 and 4 cores. gdnsd is 8% to 14% faster than gslbd. NSD
is level with it on plain A records and 3% to 17% faster on signed answers. On 8
cores gslbd is behind gdnsd and NSD and level with Knot DNS. Everything ran on
kernel sockets
([docs/measurements.md](docs/measurements.md), sections 4 and 5).
v0.4.0 has a new packet path. On loopback it is 12% to 44% faster than v0.3.0
(section 6). It has not been measured on a NIC or against other servers.

**What one node is measured at, on a physical NIC.** The server was an AWS
`c6in.xlarge` (Xeon 8375C, 2 cores, 4 threads, `ena`, kernel 7.0). dnsperf ran
on a second machine in the same placement group, with 2,000 queries in flight
from 256 sockets, for 6 s per run. Response rate limiting was off, because one
client network sent everything. The answers were plain, one A record, no
DNSSEC. No query was lost in any run, and no AWS allowance counter moved.

| Server | Queries/s | Runs |
|---|---|---|
| One core (2 threads), 99% busy | **313K** | 313K, 313K |
| Two cores | 625K | 604–637K, 5 runs |
| Two cores, 2 NIC queues, no filter | 667K | 666K, 666K, 670K |
| The same with the XDP filter, native mode | 645K (−3%) | 641K, 646K, 649K |
| The same with the XDP filter, generic mode | 617K (−8%) | 614K, 615K, 621K |

With two cores the load generator was at 91% CPU, so those rows are lower
bounds. The one-core row is limited by the server. It is about a quarter of
the loopback figure, which came from another CPU, and half of the 650K per
core that this plan assumed before the measurement. The plan below uses
**313K q/s per core** with the kernel stack.

| For 1B q/s | Estimate |
|---|---|
| Cores at 100% | ~3,200 |
| Cores at 50% utilisation (survive losing a PoP, absorb bursts) | ~6,400 |
| Servers | ~100 × 64-core. ~160 with N+1 across 20 PoPs |
| Packets | 2 Gpps (1B in, 1B out) |
| Bandwidth (~136 B query and ~166 B reply on the wire) | ~1.1 Tbps in, ~1.3 Tbps out |
| Per server at 160 servers | 6.3M q/s and ~8 Gbps out, 2×25G NICs with RSS |

The software allows it, because nodes share nothing in the query path, each
holds the full snapshot and its own health, so capacity scales linearly with
nodes. The hard parts are outside gslbd, anycast across PoPs, about 3 Tbps of
transit with headroom, and DDoS filtering.

Three corrections to the requirement.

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
   share of measured capacity. Internet paths drop UDP packets no matter what.
   resolvers retry. `TestLoadZeroErrors` enforces exactly this definition per
   node.
3. **Nothing above eight cores is proven on a NIC.** On a `c6in.4xlarge` with
   four dnsperf machines, v0.3.0 did 1.54M q/s on 5 cores (307K each) and 1.72M
   to 1.85M on 8 (214K to 231K each), where the 8 queues of the NIC were the
   limit ([docs/measurements.md](docs/measurements.md), section 5). The per-core figure of
   the plan holds only with a queue for each core. Since then each packet is
   answered on the CPU that received it, and idle CPUs help (section 6), which has
   not been on a NIC yet. Beyond that there is AF_XDP. The I/O path is 85% of
   CPU, so this is the big multiplier, and the one place C or Rust would earn a
   role.

## Why it is fast

| Choice | Effect |
|---|---|
| Wire-format parse and encode directly in per-goroutine buffers | No `dns.Msg`, no garbage per query. The question is copied byte for byte, so 0x20 case echo comes for free. |
| An immutable `Snapshot` behind one `atomic.Pointer` | Readers take no locks. Reload builds a new snapshot and swaps it in. |
| Health stored as `atomic.Bool` on each backend | The DNS path does one atomic load per backend, with no map, string key or mutex. A health flip rebuilds nothing. |
| `math/rand/v2` top-level functions | A per-thread generator. OpenGSLB serializes every weighted query on one mutex. |
| Linux, one `SO_REUSEPORT` socket and one pinned thread per CPU, and a BPF program that picks the socket of the CPU that received the packet | A packet stays on one CPU from the interrupt to the answer (affinity-accept [65]). No shared socket and no channel hand-off. |
| Threads wait in `ppoll` themselves, outside Go's netpoller, with system calls the scheduler does not see | A batch of 64 takes the kernel tens of microseconds. Go takes such a call for a blocked one and hands its work to another thread, over and over. |
| A thread with nothing to do takes a batch from one that is behind (work stealing [66]) | A network card that puts all packets on two of four CPUs no longer halves the capacity. |
| Queries that need a new signature wait in a line of their own, and each thread makes one between two batches [72][73] | A signature costs over 100 times as much as an answer, and with affinity and several answers clients decide how many are needed. Next to as many as the server can make, the median of all other queries went from 19 ms to 0.1 ms ([docs/measurements.md](docs/measurements.md), section 3). |
| Counter shards per goroutine, padded to 128 bytes | No cache-line ping-pong. Shards are summed only when scraped. |
| `runtime/metrics` instead of `ReadMemStats` | Scraping doesn't stop the world. |

GC tuning is mostly unnecessary because the hot path allocates nothing.
GOMEMLIMIT is set to 90% of the cgroup limit as a safety net. Since Go 1.25,
GOMAXPROCS already honours cgroup CPU limits.

## Why the server is written in Go

Zig and Rust are the usual suggestions for a fast DNS server. The
measurements do not support moving the query path into either language.
The DNS logic is a small part of the CPU, and the rest is the kernel. A
second language would add a boundary whose cost is already close to the
cost of the query itself.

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
- **Three toolchains means three of everything.** builds, cross-compilation,
  memory-safety models, CVE feeds and people to hire.

Revisit when one of these becomes true.

1. **A kernel-bypass or XDP data plane.** That code is eBPF, in C or Rust
   (Aya), with Go as the control plane through `cilium/ebpf`. Rust earns its
   place there.
2. **Zig 1.0 and a stable gdnsd 4.0.** At that point, running gdnsd as the
   data plane, with this Go code as the health/quorum/API control plane, is
   a real option. It matches the direction gdnsd's author describes for 4.x.
   the server should not do its own monitoring, and should ingest state from
   elsewhere.

## Ideas taken from gdnsd

These ideas come from the 4.x Zig port, whose core is MIT, and from the
3.x C version. The code here was written for this server. It was not copied
from gdnsd. The ideas are here because each one solves a failure that shows
up in production.

- **`up_thresh` → `up_threshold`** (default 0.5, the same as gdnsd's multifo
  and weighted). A region or priority with less than that share of its weight
  up yields to a healthier one, instead of piling all its traffic onto its
  last survivors. Selection degrades in three passes, healthy enough, then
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
  the probes never touch the query path, and a peer's probe can vote on
  whether a backend is withdrawn.

## Ideas taken from HAProxy and NGINX

The same rule applies. The behaviour was reimplemented. The source was not
copied. HAProxy and NGINX already learned which checks an operator needs
when a backend is half dead, and a DNS server has the same problem without
seeing the connections.

**Adopted.**

- **`set server state` (HAProxy), `backend.set_health` (Vinyl).** Pins, see
  Admin below. One address has one pin, in every domain that lists it.
  `drain` never answers the backend, not even when a domain fails open, and
  it does not count in `up_threshold`, as with weight 0. `up` answers it
  whatever the probe says, for a probe that is wrong. `auto` goes back to
  the probe. The effect is on the next query, with no probe in between.
- **`fastinter` → `fast_interval`.** While a backend is changing state, the
  probes come at the fast interval. A steady backend is still probed at
  `interval`, so the load does not grow. With interval 1 s, fall 3 and
  fast_interval 50 ms, a dead backend was marked down in 975 ms, against
  2.7 s without it (`TestHealthFastInterval`).
- **`http-check expect string`, NGINX `match` body → `expect_body`.** A health
  endpoint that answers 200 with a body that says it is degraded counts as
  down. It is a plain substring in the first 4 KiB, because that bounds the
  read.
- **`slowstart` (HAProxy), `slow_start` (NGINX).** Already there as
  `rampup`.
- **`backup` servers, `weight 0` drain.** Already there as `priority` and
  `weight: 0`.

**Rejected.**

- **`least_conn`, `random two choices`, `leastconn`, stick tables.** They need
  to see connections. A DNS server never does. Rendezvous hashing gives
  stickiness with no state at all.
- **Passive health checks (`max_fails`, `observe layer7`).** The same reason.
  There is no traffic to observe.
- **`agent-check`.** gslbd does not connect to an agent on every backend
  host. What such an agent would say, drain or a percent of the weight, can be
  pushed to the reports API, see the next section.
- **Backends named by host name, re-resolved (`server-template`, `resolve`).**
  Useful, but it adds a resolver client with its own failure modes. Backends
  are configured as addresses.
- **Maglev and GUE.** See the reasoning under selection above.

## Ideas taken from Google's SRE book

Chapters 19 and 20 of *Site Reliability Engineering* [63, 64] describe how
Google balances load between and inside datacenters. Most of chapter 20
belongs to a client that sees each request and each response. gslbd sees
neither. It answers a name, and the answer is then cached. The test for each
idea is which signal it needs.

**Adopted.**

- **The lame duck state → `PUT /api/v1/reports/<address>?capacity=0`.** A
  server that is about to stop still answers, and asks for no new clients.
  Waiting for its probe to fail loses the detection time. A report takes it
  out of the next answer. Resolvers keep the old answer for up to the TTL, and
  some for longer, so the backend has to keep serving for at least that long.
  In the book the news takes one or two round trips. Here it takes a TTL.
- **The capability score of weighted round robin → `capacity=1..99`.** The
  book's clients weigh each backend by what it says it can do, because
  counting requests left the most loaded task with twice the load of the
  least. Here a reporter says it, for example ready pods over wanted pods. A
  site at 30% gets 30% of its weight, and counts as 30% up for `up_threshold`.
  gslbd does not work the number out from CPU load itself. An answer keeps
  acting for a TTL after it was given, and a loop with that much delay
  oscillates unless it is tuned to the service.
- **Records are picked at random, "and each will attract a roughly equal
  amount of traffic" → systematic sampling.** Checking gslbd against that
  sentence found a bug. With several answers and no affinity, the first was
  drawn by weight and the others were its neighbours in the list. BIND and
  Unbound rotate the records by default, so the neighbours get as much traffic
  as the first. With weights 100, 1, 1 and 1 and two answers, 3,000 queries
  answered the three equal backends 2,933, 62 and 67 times. Now each address
  is answered in proportion to its weight. The method is under
  [Mathematics](#mathematics).

**Already there.** Lame duck for gslbd itself (`shutdown_delay`, `/readyz`,
the anycast withdrawal), slow start for a task that has just restarted
(`rampup`), a low TTL, small answers, client location through
EDNS Client Subnet, and consistent hashing.

**Rejected.**

- **Flow control and least-loaded round robin.** They count the active
  requests on each connection. There are none to count.
- **Deterministic subsetting.** It hands each client a slice of the backends,
  so that not every client holds a connection to every backend. It
  needs clients numbered from 0 without gaps. Resolvers have no number. With
  `affinity: client`, rendezvous hashing gives each client network its own
  `max_answers` backends without one, and pays with the binomial spread that
  the book shows for random subsets.
- **Counting errors as load, against sinkholing.** A task that fails fast
  attracts traffic only when the balancer prefers fast tasks. gslbd never
  looks at latency. A fast error is a failed probe (`expect`, `expect_body`).
- **Estimating the users behind each resolver.** It needs the traffic of the
  service, joined with the DNS queries. That is a data pipeline. Its result
  can come in as weights, or as an MMDB file.

## Ideas taken from Vinyl Cache

These ideas come from Vinyl Cache, the former Varnish Cache, renamed in
2025. They were reimplemented here. The source was not copied. Vinyl had
already worked out how a director should treat a backend that has just
come back, and how an operator watches live traffic without writing a log
for every request.

**Adopted.**

- **Shard director `rampup` → `rampup`.** After recovery, a backend's share
  of the answers grows linearly from 0 to its full share, and the backends
  that are not ramping split the rest by weight. Scaling only the weight is
  not linear in share. A weight 9 backend next to a weight 1 peer, a tenth
  of the way through rampup, holds the share below, which is 47 percent,
  not 9 percent.

```math
\frac{0.1 \cdot 9}{0.1 \cdot 9 + 1} = 0.47
```
- **Shard director `warmup` → `warmup`.** A share of answers goes to the
  next priority, so the standby site is never cold when it has to take over.
- **The manager pinging its child → `/healthz`.** The liveness check sends a
  real query through the DNS sockets, so a wedged data path fails liveness
  instead of hiding behind a healthy HTTP server.
- **VTC's scripted clients, servers and fault injection → the E2E and chaos
  suites.** Our backends hang, trickle, reset, redirect and stream huge
  bodies.

**Rejected, with the math.** the probe model where a backend is healthy if
at least `threshold` of the last `window` probes succeeded (defaults 8, 3,
initial 2, interval 5 s). Give both models the same detection delay and the
same per-probe loss rate $`p`$.

```math
d = n - k + 1
```

A k-of-n window marks a healthy backend down with about this probability.
The consecutive `fall` counter, which is what gslbd uses, marks it down
with the smaller one.

```math
\binom{n}{d} p^{d}
```

```math
p^{d}
```

So at equal speed the consecutive counter has fewer false alarms. Vinyl's
defaults also take 30 s to detect a dead backend, which is too slow for a
GSLB.

**VCL, the configuration language, the lessons, not the language.** VCL
is compiled to C and runs inside the cache for every request, which is why
Vinyl needs a manager process to restart a child that a bad VCL crashed.
For a GSLB, every decision is already covered by the declarative selection
model, so running operator code per query would add attack surface and
crash risk for no new capability. What VCL gets right, gslbd now does.

- **Configuration as code, compiled before use.** CUE plays VCL's role.
  It has templates, comprehensions and constraints, but it isn't Turing
  complete, so evaluation always terminates. It runs once at load time,
  and the result is compiled into the immutable snapshot. `gslbd -check`
  is the equivalent of `vinyld -C`.
- **Several loaded configurations, switched atomically, with instant
  rollback** (`vcl.load` / `vcl.use` / `vcl.list`).
  - `GET /api/v1/config/generations` lists the last 5 applied
    configurations, each with its SHA-256.
  - `POST /api/v1/config/use?generation=N` switches to one of them in
    under a millisecond (measured 0.3 ms). Health state is kept for
    targets the two configurations share.

**VSL, the shared-memory log, the design, in Go.**

- **How records are written.** Each DNS worker appends fixed-layout binary
  records to a buffer it owns, and hands the buffer over once per batch
  with a non-blocking channel send. A slow hub or reader loses batches or
  lines, counted in `gslb.querylog.dropped`. The query path never waits.
- **Cost.** One atomic load per query while no one reads, and 45 ns per
  query with 0 allocations while someone does.
- **How to read it.** `GET /api/v1/log?q=<query>&limit=N` streams NDJSON.
  The query language follows vsl-query(7), `==` `!=` `<` `>` for numbers
  and names, `eq` `ne` for strings, `~` `!~` for regular expressions,
  and `not` > `and` > `or` precedence. It adds `in` for CIDR matches and
  uses RE2, which runs in linear time, instead of PCRE2, so a reader can't
  stall the hub with a pathological pattern. For example.
  `rcode == SERVFAIL and client in 192.0.2.0/24`, or
  `qname ~ "^api\." and transport eq tcp`.

**dnstap.** `dnstap: {address: /run/dnstap.sock}` (or `host:port` for TCP)
sends every answered query to a dnstap collector as an `AUTH_QUERY` and an
`AUTH_RESPONSE` message, with both DNS messages as they were on the wire,
the client address and port, and the transport, over bidirectional Frame
Streams. It rides on the same batches as the query log, so the query path
still never waits: a collector that is absent or slow loses messages,
counted in `gslb_dnstap_frames_total{result="dropped"}`, and gslbd
reconnects by itself (backoff 1 s to 30 s). `identity` is not sent unless
set. The response address is left out, because the workers do not know
which local address a query came in on. Changes need a restart.

**Not applicable.** grace and saint mode, which are content-cache concepts.

## Mathematics

The table names where each result is used. The equations are underneath
it, because that is the form GitHub actually draws. A formula with no code
location is not in the server yet. Sources are in [References](#references).

| Problem | Where | Cost |
|---|---|---|
| Weighted pick, one answer | `state.pickTier` | $`O(n)`$, about 4 ns per backend, 0 alloc |
| Weighted pick, $`k`$ answers | `state.pickSpread` | $`O(n)`$, $`O(n \min(n,k))`$ at worst, about 9 ns per backend, 0 alloc |
| Sticky pick | `state.pickRank`, `state.negLn` | $`O(n)`$, about 10 ns per backend |
| Large pools, above 16 with affinity | roadmap | $`O(1)`$ per query, $`O(M)`$ per health event |
| Slow start | `state.group`, `state.rampWeight` | $`O(1)`$ |
| Records that follow health | `state.Records.Live` | $`O(\mathrm{records})`$ while backends are up. One signature for each change of health |
| Shared overrides, last writer wins [68][69], with clocks that never run back [70][71] | `state.Pins.Merge` | $`O(\mathrm{overrides})`$ per peer and second, off the query path |
| False alarms on a Gilbert channel | `qos.Gilbert`, `config.Check.Math`, `gslbd -check` | $`O(\mathrm{fall})`$ |
| Gray failure, CUSUM | `qos.Cusum`, `health.detector` | $`O(1)`$ per probe. Chain solve of $`2H`$ states, at check time only |
| Probe capacity | `config.ProbeConcurrency`, startup warning, chaos test | $`O(\mathrm{targets})`$ at load |
| Latency histogram | `telemetry.bucketIndex` | $`O(2^{\mathrm{scale}})`$, 3 ns per record, 0 alloc |
| Syscall batching | measured above | none |
| Socket buffer sizing | 4 MiB `SO_RCVBUF` covers 1M pps for about 5 ms | none |
| Chance a majority of vantages is wrong | `health.ServingUp` is the vote. The sum is the error probability | $`O(m)`$ |
| DDoS and RRL | `rrl.Decide`, XDP filter | $`O(1)`$ per packet |
| Scaling across cores | method for the real-hardware test | none |
| Response rate limiting debt | `rrl.Decide` | $`O(1)`$. 16 B per key. 12 ns, 48 ns fully contended |
| Queueing delay near saturation | capacity planned at 50%. Queue-delay histogram | none |
| Standing queue bound | `serveUDP` (`SO_TIMESTAMPNS`) | $`O(1)`$ per packet. One clock read per batch |

Weighted pick has no closed form. It is a cumulative scan of the eligible group.

With $`k`$ answers there are two ways a client may use them, and both should
follow the weights. A client that takes the first address needs the first line
below. When the order is shuffled on the way, a backend gets $`1/k`$ of the
traffic of every set it is in, so it needs the second.

```math
P(\mathrm{first} = i) = \frac{w_i}{W}, \qquad P(i \in S) = \frac{k\,w_i}{W}, \qquad W = \sum_j w_j
```

Systematic sampling [62] gives both from one random number $`r`$ in
$`[0, W)`$. The backends are laid end to end, each as long as its weight, and
the set is what lies at these points.

```math
\left(r + \frac{jW}{k}\right) \bmod W, \qquad j = 0, \ldots, k-1
```

A backend with $`k\,w_i \ge W`$ cannot get its share, because an answer holds
it once. It is in every set, and the rule is applied to the other backends
with the points that are left, until no backend is that heavy. Drawing without
replacement, as the sticky pick does, is simpler but only comes close to the
second line: with weights 3, 1, 1 and 1 and two answers, the heavy backend
gets 40% of the shuffled traffic instead of 50%. It can also answer any of the
$`\binom{n}{k}`$ sets, and a signed zone has to sign each one. Systematic
sampling answers at most $`n`$.

Sticky pick is weighted rendezvous. Only the failed backend's keys move [1, 2].
$`-\ln u`$ comes from a table of 4096 entries with interpolation, and the
comparison is done in 128-bit integers so two architectures cannot disagree
on a rounding.

```math
i^{\star} = \arg\max_i \frac{w_i}{-\ln h(k,i)}, \qquad P(i) = \frac{w_i}{\sum_j w_j}
```

```math
w \cdot l' > w' \cdot l
```

A precomputed table pays for itself once the pool is large. It is not built.

```math
M \ge 100\,n
```

After recovery, a ramping backend receives share $`\sigma`$, and the settled
backends split what remains.

```math
\sigma = \frac{r\,w}{W}, \qquad r = \min\left(1, \frac{t - t_{\mathrm{up}}}{\mathrm{rampup}}\right), \qquad 1 - \sum \sigma
```

Mean probes until `fall` failures in a row, when loss is a two-state Gilbert
channel with loss $`p`$ and mean burst length $`B`$ [59]. The second line is
the same quantity when each probe fails on its own. Detection is bounded by
the third line.

```math
\frac{1 + A\alpha}{A\,(1-B')^{\mathrm{fall}-1}}, \qquad A = \frac{B' p}{1-p}, \qquad B' = \frac{1}{B}, \qquad \alpha = \sum_i (1-B')^{i}
```

```math
\frac{p^{-\mathrm{fall}} - 1}{1-p}
```

```math
\mathrm{fall} \cdot 1.1 \cdot \mathrm{interval} + \mathrm{timeout}
```

Page's CUSUM [52] adds the first increment on a failed probe and subtracts
the second on a success, with a floor at 0. It declares the backend down at
threshold $`h`$. Lorden's bound [53] says the mean time to a false alarm is
at least $`e^{h}`$ probes, and Moustakides [54] showed this test is the
fastest one with that false-alarm rate. The increments are integers so the
Markov chain has finitely many states and its mean times can be solved.

```math
\ln\frac{q_1}{q_0}, \qquad \ln\frac{1-q_0}{1-q_1}, \qquad h = \ln(\text{probes between false alarms}), \qquad e^{h}
```

Little's law sizes the checker. When $`L`$ exceeds the in-flight limit
$`M`$, every cycle stretches by the second expression.

```math
L = \lambda W = \sum \frac{\mathrm{timeout}}{\mathrm{interval}}, \qquad T \cdot \frac{\mathrm{timeout}}{M}
```

The latency histogram is the OpenTelemetry base-2 exponential histogram.
The bucket index comes from the exponent bits and a 7-entry mantissa table,
so the path does not call a logarithm. Powers of two sit at $`(e \ll s) - 1`$.

```math
(b^{i},\, b^{i+1}], \qquad b = 2^{\,(2^{-\mathrm{scale}})}
```

Batching cannot beat the per-packet kernel cost. The best speedup over one
packet per syscall is the second expression.

```math
C(B) = a + \frac{b}{B}, \qquad 1 + \frac{b}{a}
```

The receive buffer has to hold the packets that arrive during a stall.
A small IPv4 datagram occupies about 768 bytes of skb.

```math
\mathrm{bytes} \ge \lambda \cdot \mathrm{stall} \cdot 768
```

If $`m`$ vantages fail independently with probability $`q`$, the chance
that a strict majority of them is wrong is the binomial tail. At
$`q = 0.01`$ that tail is about $`3 \times 10^{-4}`$ for three vantages
and about $`10^{-5}`$ for five. Route 53 does not use this sum. It keeps
an endpoint until fewer than about 18 percent of its checkers are healthy,
so that one network partition cannot withdraw the name. gslbd's vote is
the strict majority in `health.ServingUp`, and this sum is only the
probability that the majority is the wrong call.

```math
P_{\mathrm{wrong}} = \sum_{j > m/2} \binom{m}{j} q^{j} (1-q)^{m-j}
```

GCRA keeps one theoretical arrival time per key. A response is within
budget when the first comparison holds, and the key is then moved by one
interval $`T`$. The key is the client network, a /24 or a /56, plus the
name. Space-Saving top-k is not implemented. A spoofed flood is bounded
by the XDP cookie check, not by another table. RRL still charges a limited
response, and caps the debt at now plus the window.

```math
t \ge \mathrm{TAT} - \tau, \qquad \mathrm{TAT} = \max(\mathrm{TAT}, t) + T
```

The universal scalability law is how a later bare-metal run should be
fitted. It has not been fitted, because that run has not been done.

```math
X(N) = \frac{\lambda N}{1 + \sigma(N-1) + \kappa N(N-1)}
```

```math
\frac{N}{C(N)} - 1 = \kappa(N-1)^{2} + (\sigma+\kappa)(N-1)
```

Near saturation the wait is the queue, not the service. Kingman's
approximation for G/G/1 is the first line. Pollaczek–Khinchine for M/G/1
is the second. At $`\rho = 0.9`$ the queue holds about nine services, and
at $`\rho = 0.99`$ about ninety-nine. Capacity is planned at half load
for that reason.

```math
E[W] \approx \frac{\rho}{1-\rho} \cdot \frac{c_a^{2} + c_s^{2}}{2} \cdot E[S]
```

```math
W = \frac{\lambda E[S^{2}]}{2(1-\rho)}
```

CoDel acts on sojourn time rather than on queue length. gslbd sheds a
query whose kernel timestamp says it already waited longer than
`shed_after`, because the resolver has retried by then.

**Rejected.**

- **Jump hash.** it can't remove an arbitrary backend.
- **Alias tables per query.** a weight change reshuffles every sticky
  client.
- **Phi accrual.** it fits passive heartbeats, not active probes with
  timeouts.

## Failure detection

A health check has to decide when a backend is down. Counting failures in a row
is the usual answer, and it is right for a backend that is dead. It has two
weak points, and both were measured here before anything was changed.

**Loss comes in bursts.** `gslbd -check` used to assume that each probe of a
healthy backend fails on its own, with probability $`p`$. Real loss is not like
that. A garbage collection pause, a route that flaps or a full queue lasts
longer than one probe interval, and Yajnik and others measured exactly this
dependence in packet loss [58]. The standard model is the Gilbert channel [56,57],
two states, good and bad, with fixed odds of moving between them. With a
check of interval 2 s, fall 3 and rise 2, and 1% loss, the old line says a
healthy backend is marked down once in 561 hours. In bursts of three probes it
is once in 22 minutes. The old number was wrong by a factor of 1500. `-check`
now prints both, and the tests run the real checker against the exact answer
of the model (`TestFailureDetectorBursts`). Over the internet, three nodes in
three regions made 1,249 false downs where the model says 1,306, and 12,000
failovers matched the predicted timing within 1%
([docs/measurements.md](docs/measurements.md)).

The number is not a bug of the detector. A burst of three failed probes is, to
a client, an outage of six seconds, and marking the backend down for it is
defensible. What was wrong was the promise that it would not happen.

**Partial failure.** A backend that answers, but loses a quarter of its
requests, is the gray failure of Huang and others [60]. Failing three probes
in a row is rare at 25% loss ($`0.25^{3} = 1.6\%`$ per start), so the consecutive
counter leaves it up and serves it **96% of the time**. The definition of
"down" for partial loss is a statistical one, a backend is down when its
probes are lost at the rate `failed_loss` (default 25%) and not at the rate
`healthy_loss` (default 1%). The best test for that is Page's CUSUM [52].
Moustakides proved it is the fastest for a given rate of false alarms [54], and
Lorden proved that with threshold $`h`$ the time between false alarms is at least
$`e^{h}`$ probes [53]. Wald's sequential test [55] is its ancestor. It is not the
φ accrual detector, which judges heartbeat arrival times and not lost probes.

```yaml
checks:
  web:
    type: http
    detector: cusum          # default: consecutive
    healthy_loss: 0.01       # probes lost by a healthy backend
    failed_loss: 0.25        # loss at which it must go out
    false_down_every: 24h    # wanted time between wrong downs
```

`fall` does not apply to it. `rise` does, and its default is nine, because a
backend that loses a quarter of its probes passes nine in a row with probability

```math
(1 - 0.25)^{9} = 0.075
```

which is 7.5 percent of the time. Coming back on two lucky probes would put it up again at once. The
numbers, from the exact chain and then from the checker under simulation and
under real packet loss.

| 25% loss, independent | consecutive, fall 3, rise 2 | cusum, rise 9 |
|---|---|---|
| Chain, share of time it is served | 96.4% | 27.6% (34% with rise 8) |
| Simulation, 20 h of probes (`TestGrayFailureServing`) | 96.7% | 27.6% |
| Real loss, tc netem (`TestChaosGrayFailure`) | 94% | 29% |
| Dead backend taken out after | 3 probes | 4 probes |
| 50% loss, found after | 35 s | 20 s (interval 2 s, timeout 1 s) |

A healthy backend with 1% loss is marked down by the cusum no more often than
`false_down_every`, with independent loss, by construction. With bursts it
follows the same rule as the consecutive counter, a burst that looks like
an outage is taken as one. `-check` prints that too.

The increments are integers, so that the chain has finitely many states and
its mean times can be solved exactly, in `internal/qos`. The failure increment
is rounded down and the threshold up, which keeps Lorden's bound valid. The
price is that the real time between false alarms is longer than the
configured target, about 15 times in the default case, and detection a
little slower than the ideal. The rounding is what keeps the bound true.

## Throughput per CPU cycle

A faster answer path is the wrong place to look for a large gain. The
profile already says so. In $`C(B) = a + b/B`$.

- b is the cost of one syscall pair. Batching has already reduced it to
  noise.
- The DNS logic is about 90 ns of the 810 ns per query on loopback.
- What remains is a, about 800 ns of kernel work for each packet, skb
  allocation, routing, socket lookup, and copies.

Only leaving that kernel path reduces a. Rewriting the handler, in Go or
in another language, cannot. The changes that are left, in the order of
the measured return, are these.

1. **Answer each packet on the core that received it.** Done. One `SO_REUSEPORT`
   socket and one pinned thread per CPU, and a `SO_ATTACH_REUSEPORT_CBPF`
   program that returns the socket of the current CPU. This avoids cross-core
   wake-ups. It is on when gslbd may use as many CPUs as it has threads, and the
   log line `dns listening` says so (`cpu_steering`). A strict version would
   leave CPUs idle when the network card has fewer queues than there are CPUs.
   So a thread with an empty socket looks for one that is behind before it
   sleeps, and a thread that gets two full batches in a row wakes a sleeping
   one. A wake-up costs about as much as a small batch, so waiting for the second
   batch costs at most twice the best possible choice, whatever comes next
   (the ski rental argument, [67]). Loopback shows what it is worth when packets
   arrive on fewer CPUs than answer ([docs/measurements.md](docs/measurements.md),
   section 6). On a NIC with 8 queues and 8 cores, 16% of the CPU was idle while
   the queues were full, so there it can gain at most about 1.2x.
2. **XDP for filtering (done) and AF_XDP for the data path.** The filter
   shows the order of magnitude, a flood that cost about 4 cores costs
   0.02 CPU-s once it dies in the kernel. For the queries that remain,
   published numbers from other DNS servers are Knot DNS 1.1 to 3.7M q/s,
   dnsdist 1M to 2.5M q/s with about 25% less CPU,
   and NSD 1.7× even in copy mode. That's a 2.5–3.4× multiplier.
3. **XDP in the kernel for early filtering only** (RRL, cookies, dropping
   floods) before an skb exists, where 24 Mpps per core is possible.
   Answering queries entirely inside XDP has been tried. NLnet Labs' 2024 hot
   cache was limited by per-driver packet tailroom, so this isn't a free win.
4. **Event-driven precomputation.** Answers change only on health or config
   events (about 1/s), while queries arrive at $`10^{6}`$ to $`10^{9}`$ per
   second. Precomputing selection tables per event makes the per-query work
   an $`O(1)`$ lookup. The amortised cost per query is the ratio below.
   At those rates it is effectively zero, which is also what makes the
   data path simple enough for AF_XDP or XDP.

```math
\frac{\mathrm{tables} \cdot n \cdot \mathrm{rate_{event}}}{\mathrm{rate_{query}}}
```
5. **Not io_uring.** Docker's default seccomp profile has blocked
   `io_uring_*` syscalls since moby PR #46762 (2023), so it can't be relied
   on in containers.

## Telemetry

The hot path doesn't touch telemetry locks or maps. It bumps per-goroutine
atomic shards, which are read only at collection time (every 10 s for OTLP,
or per scrape).

**Fixed cardinality.** Metrics carry no domain, backend, client or name
attribute. With 10 or 100,000 domains, gslbd exports the same ~65 series.

| Metric | Attributes | Series |
|---|---|---|
| `gslb.dns.queries` | `dns.rcode`, `network.transport` | 14 |
| `gslb.dns.dropped` | `reason` (malformed, response, tcp_capacity, stale, send_buffer, send_error, signing) | 7 |
| `gslb.dns.truncated`, `gslb.dns.no_backend` | none | 2 |
| `gslb.dns.helped`, queries answered by another CPU than the one that received them. A high share means that the network card spreads packets unevenly | none | 1 |
| `gslb.dns.error_reports`, what resolvers reported (RFC 9567). Any `dnssec` deserves an alert | `error` (dnssec, network, other) | 3 |
| `gslb.config.info`, always 1. Nodes that should answer alike have the same digest, so alert on `count(count by (digest) (gslb_config_info)) > 1` | `digest` | 1 |
| `gslb.override.peer_reads` | `result` | 2 |
| `gslb.health.checks` | `result` (success, failure, local_error) | 3 |
| `gslb.health.check.duration` (exponential histogram) | none | 1 |
| `gslb.health.targets`, `gslb.backends{state}`, `gslb.domains{state}` | state | 6 |
| `gslb.config.generation`, `gslb.config.reloads{result}` | result | 3 |
| `go.memory.*`, `go.goroutine.count`, `go.processor.limit`, `go.config.gogc` | none | 8 |

Per-backend detail lives in `/api/v1/status` and the logs, where it costs
nothing until someone asks for it.

**OTLP/HTTP with the JSON encoding, written in-house.** This is about 200
lines. The OpenTelemetry SDK was not used, because its synchronous
instruments take a lock and look up a map per record. The encoding follows
protobuf JSON rules, 64-bit integers as strings, enums as integers. The
tests decode our JSON strictly with the official `opentelemetry-proto`
types. Sums are cumulative, so a failed export loses nothing, and failures
are logged at most once a minute.

**Logs** are one JSON object per line in the OpenTelemetry log data model.
`Timestamp`, `SeverityText`, `SeverityNumber`, `Body`, `Attributes` and
`Resource`. They're encoded without reflection into pooled buffers, and the
Collector's filelog receiver maps them one to one. Logging never waits on the
network.

**GC.** recording costs 0 allocations (3 ns per histogram record). Exporting
allocates a few KB every 10 s. The load test still shows no GC cycles driven
by traffic.

## Selection model

There is no `policy:` field. Four backend attributes express every strategy
that k8gb, ngrok and Route 53 offer.

| Want | Configure |
|---|---|
| Round robin (k8gb `roundRobin`) | equal `weight` |
| Weighted (k8gb `weightRoundRobin`) | unequal `weight`. `weight: 0` drains a backend |
| Failover (k8gb `failover`) | `priority`. The lowest priority with a healthy backend serves |
| Geo / nearest region (k8gb `geoip`, ngrok pools, gdnsd geoip maps) | `region` on backends, `topology` networks, `countries` or `continents` per region (with `geoip.database`), and an ordered `fallback` list. Clients outside the topology get every backend, as in k8gb. |
| Don't overload a mostly-dead site (gdnsd `up_thresh`) | `up_threshold` (default 0.5) |
| Sticky clients (the consistent-hash idea from glb-director and katran) | `affinity: client`, using weighted rendezvous hashing of the client network |
| Behaviour when everything is down | `on_all_down: fail_open` (default) or `servfail` |

Selection runs in this order.

1. The client's region, then its fallback regions, then all backends.
2. Within those, the lowest priority with enough weight up.
3. Without affinity, `max_answers` backends drawn at random by weight. The
   first one follows the weights, and so does how often a backend is in the
   answer at all, see [Mathematics](#mathematics). An address is answered at
   most once, so a backend with more than 1/`max_answers` of the weight is in
   every answer and still gets less than its share from clients that shuffle.
   Use `max_answers: 1`, the default, when uneven weights must hold exactly.
4. With affinity, the best `max_answers` backends by weighted rendezvous
   hash of the client network. A failure takes one address out of a client's
   set and puts one in. No surviving address leaves the set, and the clients
   of the failed backend spread over all the others by weight.

"Enough weight up" relaxes in three passes, first `up_threshold`, then any
healthy backend, then fail-open.

Rendezvous hashing was chosen over katran's Maglev on purpose. Maglev buys
O(1) lookup for very large backend sets at packet rates, but its table has to
be rebuilt on every health change. Rendezvous hashing evaluates live health per
query in $`O(n)`$ for $`n \le 100`$, needs no table, and moves only the failed
backend's clients. The hash depends only on the addresses, so every gslbd node
maps a client to the same backend, whatever order the backends are listed in.

For glb-director the same reasoning holds. Its forwarding table and its
primary and secondary server per row exist so that a connection in flight
survives a change, and the director has to carry every packet of it, wrapped in
GUE. A DNS server answers once and never sees the traffic, so there is no
connection to keep alive. What carries over is that a change moves as few
clients as possible, and that is now proven by property tests
(`internal/state/movement_test.go`).

- Taking a backend down moves only its own clients, exactly, and they land on
  the others in proportion to weight.
- Adding a backend takes clients only for itself, in proportion to its weight.
- Raising a weight only gains clients, lowering it only loses them. This is
  why `rampup` is a smooth ramp and not a reshuffle.
- The share of each backend matches its weight, and the answers do not depend
  on the order of the list.
- With several answers, a failure costs a client only the failed address.

Affinity has one limit that no hash can remove. The split of the answers
follows the weights only when the client networks are many and of similar
size. With networks that send $`t_1, t_2, \ldots`$, the share of a backend has an
error of about $`\sqrt{p(1-p)/N}`$, where $`N=(\sum t)^{2}/\sum t^{2}`$ is the effective number of
networks. One public resolver without ECS that sends a quarter of the queries
pins a quarter of the traffic to one backend. So with affinity the status API
also shows, per backend, an estimate of its answers (`answers`), the share
that is (`answer_share`) and the share its weight asks for (`weight_share`).
Compare them when the domain has one priority and no regions. They are
counted on one query in 16, so that the cores do not fight over one counter,
and start again at each configuration load. `TestAffinityShare` shows 54% and
46% for two equal backends with 500 equal networks, and 92% and 8% when one
network sends 80% of the queries.

The score is computed with integers only. Floating point is exact for the four
basic operations but not for the logarithm, and the compiler is allowed to fuse
a multiply and an add into one rounding, which arm64, ppc64le, s390x and riscv64
do and amd64 does not. Measured, the same 4 million scores have different bits
on arm64 and amd64, and two nodes differ on a client only when its two best
scores are within a few ulps, which did not happen in 5 million clients. That
is luck, not a guarantee. $`-\ln u`$ comes from a table of 4096 intervals with
linear interpolation (within $`8\times 10^{-9}`$ of the true value) and from a series near
$`u = 1`$, and scores are compared as $`w\cdot l' > w'\cdot l`$ in 128 bits, with ties broken by
the hash of the address. `make determinism` runs the same vectors on amd64,
arm64, s390x (big endian), ppc64le, riscv64 and 386 (32 bit), and all six agree.
The integer version is also as fast or faster, 30% faster at two backends.

The statistical bounds are $`5\sigma`$ of the binomial, so a correct
implementation fails them about once in two million runs, and a broken one
fails every time. Writing the last test found a real flaw. Extra answers used
to be the winner's neighbours in the list, so one failure replaced both of a
client's addresses and sent all of its clients to one neighbour. They are now
the next backends by score.

An annotated configuration is in [examples/gslb.yaml](examples/gslb.yaml).

## Release

The first public release is `v0.1.0`. The current release is `v0.4.0`.
Semantic versioning uses `0.1.0` for the first release of software that
runs. `0.0.1` means the program is not ready to run. While the major
version stays 0, the configuration and the metrics can still change.

What each release changes is in [CHANGELOG.md](CHANGELOG.md).

A tag `vX.Y.Z` on `main` is what publishes the release. The workflow builds
one image and the binaries are copied out of that image, so the tarball and
the container are the same program.

The binary is static. `CGO_ENABLED` is 0, so there is no glibc or musl to
match. On amd64 the build is `GOAMD64=v1`, the baseline x86-64 ABI, which
starts on every production host. A v3 build would refuse to start on a
host without AVX2, and the query path does not use those instructions.
arm64 is the v8.0 baseline. s390x is the same build. The image platforms
are `linux/amd64`, `linux/arm64` and `linux/s390x`, because those are the
platforms in the Red Hat base. ppc64le and riscv64 are not in that base,
so they are not published.

From v0.4.0 on, the image and the files are signed, with provenance that says
which commit and workflow built them.
[Verify a release](docs/cloud-native.md#verify-a-release) has the commands.

The image is `ghcr.io/bulzn/gslbd` tagged `0.4.0` and `0.4`. Pin the digest.
There is no `latest` tag, because a moving tag is not a version.

## Run

```sh
go build -o gslbd ./cmd/gslbd
./gslbd -check -config examples/gslb.yaml   # validate
./gslbd -config examples/gslb.yaml
dig @127.0.0.1 -p 5353 app.gslb.example.com A
```

For the XDP filter, run `make bpf` first, which needs Docker. Without it, a
configuration with `xdp` in it does not start.

A host install uses [deploy/gslbd.service](deploy/gslbd.service). A single
container uses [deploy/compose.yaml](deploy/compose.yaml). Kubernetes is
[deploy/kubernetes/gslbd.yaml](deploy/kubernetes/gslbd.yaml).

- **Reload.** `kill -HUP <pid>`. The new config applies atomically, or it is
  rejected and logged. Unchanged health targets keep their state.
- **Zero-loss upgrade (Linux).** replace the binary on disk, then
  `kill -USR2 <pid>`. The handover is this.
  1. The running process starts the new binary and passes it the DNS and
     admin sockets (pingora's model, and the same idea as gdnsd's `replace`).
  2. Both processes serve the same sockets until the new one reports ready.
  3. The old process answers what it has already read, then exits.

  Nothing is re-bound, so nothing queued is lost. If the new binary fails to
  start, the old one keeps serving. The PID changes, so supervisors must
  follow the new PID (for example, systemd needs `NotifyAccess` or a PID
  file). In Kubernetes, use rolling pod replacement instead.
- **Admin endpoints** (`127.0.0.1:9353`).
  - read-only, `/` (the operator page), `/metrics`, `/healthz`, `/readyz`,
    `/api/v1/status`, `/api/v1/votes`, `/api/v1/log`,
    `/api/v1/config/generations`, `/debug/pprof/`
  - `/api/v1/status` is compact JSON (pipe it to `jq`), gzipped for clients
    that accept it. It is linear in the backends: at 10,000 it is 2.5 MB
    (about 75 KB gzipped) and takes about 6 ms and 7 MB of garbage to
    build. The operator page reloads every 5 seconds by default.
  - `/api/v1/votes` is what peers read for the quorum: probe address:port
    -> up, for checked backends whose probe has answered. One IP on two
    ports is two keys. A 0.1 peer still answers with the address alone.
  - write, accepted from loopback clients only (KINDNS, restrict management
    access), `POST /api/v1/config/use`, and
    `PUT /api/v1/pins/<address>?state=auto|up|drain|down&weight=<percent>`.
    A parameter left out keeps its value. `GET /api/v1/pins` lists every
    override as `{"<address>": {"state": "drain", "weight": 100}}`.
    - `drain` never answers the address and takes it out of `up_threshold`.
    - `down` answers as if its probe failed. It counts against
      `up_threshold` and comes back when the domain fails open, so it
      rehearses a failover the way a real outage runs it.
    - `weight` is a percent (0 to 1000) of the configured weight of every
      backend with that address, so it means the same in domains that weigh
      it differently. 0 drains. `gslb_backends_reweighted` counts the
      addresses that are not at 100%, so a forgotten override can alert.

    Set `lifecycle.pins_file` to keep overrides across restarts, otherwise a
    restart clears them. An entry at weight 100 is written as a bare state
    string, the 0.1 format, so a rollback to 0.1 can read the file.
    Overrides are per process, unless `health.share_overrides` is on, see below.
    Each accepted change is logged (`override set`, with `who`, `addr`,
    `from`, `to` and `remote`), which is the record of who steered traffic
    by hand. Set `lifecycle.admin_token`, or `GSLBD_ADMIN_TOKEN`, before
    any write is accepted. `lifecycle.admin_name` is the `who` value.
    A write must name the server by IP address or `localhost` in `Host`,
    and requests a browser marks cross-site are refused, so a web page
    cannot use an operator's browser (or a host name rebound to
    127.0.0.1) to change anything. `PUT /api/v1/pins` also takes
    `was_state` and `was_weight`, and returns 409 if that override has
    changed since the client last read it.
  - write, `PUT /api/v1/reports/<address>?capacity=<0..100>&ttl=<1s..1h>`,
    under the same rules. It says how much of its weight a backend can serve
    now, and `GET /api/v1/reports` lists what is in force.
    - 0 is a veto. The backend is down although its probe passes. A report
      cannot bring back a backend whose probe fails.
    - It is not a vote in the quorum. One down vote of two is no majority,
      so a pod that is not ready would stay in the answers.
    - It holds for `ttl` unless it is renewed. Renew it at a third of that.
      When it ends, gslbd logs it, and the probe decides again.
    - `state=up` overrules it, and `drain` and `down` hold beside it. The
      operator and the reporter never overwrite each other.
    - If every backend is reported down, a domain with `fail_open` answers
      them all, as when every probe fails.
    - Reports live in memory, per process. After a restart or an upgrade,
      reported backends are back until the reporter renews.
    - Writes come from loopback only, so the reporter runs on the gslbd host,
      or as a second container in its pod. It uses the admin token, so it can
      do everything else that token allows.
- **Several nodes.** `health.peers` lists the admin URLs of the others.
  - A backend goes down when a majority of the nodes says so.
  - `health.share_overrides: true` makes an override that is set on one node
    hold on all. Every node reads its peers once a second, and once before its
    first answer, for which it waits up to 3 seconds. The newest change wins, there is no primary, and a node that
    is reached only through another gets it too. Every node needs the same
    admin token, of at least 32 characters (`openssl rand -hex 16`). It is never
    sent: a peer proves that it has it. With a pins file, 0.3 and older cannot
    read what this writes, so delete the file before going back to them.
  - Reports (`/api/v1/reports`) are not shared. The reporter tells every node.
- **Records.** SRV, NAPTR, HTTPS and other data, as in a zone file, with every
  name in full.

  ```yaml
  records:
    - {name: app.gslb.example.com, type: HTTPS, ttl: 300, data: ['1 . alpn="h2,h3"']}
    - name: _sip._tcp.gslb.example.com
      type: SRV
      data:
        - "10 50 5060 eu.gslb.example.com."
        - "20 50 5060 us.gslb.example.com."
  ```

  When `eu.gslb.example.com` is a domain here and none of its backends is up, the
  first SRV record is not answered. When that holds for all of them, all are
  answered. The default TTL is 30 seconds, as for a domain, because these records
  follow health too.
- **Error reports.** `error_reports: er.ops.example.net` in a zone asks resolvers to
  report there what goes wrong with it. When that name lies in another, unsigned
  zone of the same configuration, gslbd takes the reports itself.
- **Configuration in CUE.** see [examples/gslb.cue](examples/gslb.cue).
  Comprehensions generate a domain per service and a backend per site.
  Operators can validate without gslbd.
  `cue vet -d '#Config' internal/config/schema.cue gslb.yaml`. The schema is
  checked by both gslbd and the official `cue` CLI, and a test keeps the
  examples valid.
- **Wildcard binds** (`:53`) are safe on multi-homed and anycast hosts on
  Linux, because replies leave from the queried address (PKTINFO). Elsewhere
  gslbd logs a warning. List explicit addresses instead.
- **Anycast (Linux).** `anycast: {prefixes: [192.0.2.53/32], table: 100}`
  keeps a route to each prefix in kernel table 100 while gslbd is ready and
  its DNS self-check answers (checked every `interval`, default 1 s). The
  host's BGP daemon exports that table. gslbd does not speak BGP.
  - Withdrawn after 3 failed self-checks, at once when not ready, and first
    thing on SIGTERM, so resolvers move away during `shutdown_delay` while
    gslbd still answers. Announced again after 2 good checks.
  - The routes go through a TUN device (`gslb0`, `gslb1`, ...) that only
    exists while the process holds it open. SIGKILL, a crash or the OOM
    killer withdraw the routes with no gslbd code running.
  - A SIGUSR2 upgrade announces from the new process before the old one
    withdraws, so the prefix never leaves the table.
  - A hung process keeps its routes, as an embedded BGP speaker would until
    its hold timer. The liveness probe on `/healthz` (Kubernetes) or an
    external watchdog has to kill it.
  - Put the service addresses on `lo` yourself (they must stay local even
    while withdrawn), and give gslbd `CAP_NET_ADMIN` and `/dev/net/tun`.

  BIRD 2, the configuration `TestChaosAnycastBGP` runs.

  ```
  protocol kernel gslb {
      kernel table 100;
      learn;           # routes gslbd adds
      scan time 1;
      ipv4 { import all; export none; };
  }
  protocol bgp upstream {
      local 10.0.0.1 as 65001;
      neighbor 10.0.0.2 as 65000;
      ipv4 { import none; export where proto = "gslb"; };
  }
  ```

  FRR does the same with `ip import-table 100` in zebra and
  `redistribute table 100` under `address-family ipv4 unicast` in bgpd.

## Deliberately not built

- **An L4 packet data plane (katran, glb-director).** Those are XDP/eBPF in C
  and DPDK in C. Go can't do line-rate packet work in user space. If you need
  L4, run katran (GPL-2.0), glb-director or Cilium, and let gslbd steer between
  their VIPs. In Go, the right role is the control plane loading eBPF through
  `cilium/ebpf`, and that's a separate product.
- **An L7 proxy (pingora).** Pingora is a Rust framework. Put Envoy, HAProxy
  or pingora behind gslbd's answers.
- **A Kubernetes operator (k8gb).** It needs the dynamic API first (roadmap
  item 3). k8gb takes health from Pod readiness. gslbd probes actively, and
  a controller can feed it readiness through the reports API. That controller
  is not written.
- **Zone transfers, delegations, CNAME and wildcards.** Not built. Static
  addresses (for example those of name servers in the zone) are domains without
  a check, and other data goes into `records`. DNSSEC is built. See
  [docs/compliance.md](docs/compliance.md#dnssec).
- **VRRP, CARP and BFD.** They belong to keepalived, BIRD or FRR on the host. gslbd
  gives them `/readyz` and routes to export.

## Roadmap

The order is the risk a change removes, divided by the work it takes.
Items that only decorate the server wait until the API they would sit on
exists.

1. **Multi-vantage health with quorum.** Done. `health.peers` lists other
   admin URLs. Each publishes its own probe's verdicts at `/api/v1/votes`,
   keyed by probe address and port (0.1 peers: `local_up` in the status,
   keyed by address, still read), and DNS withdraws a backend only when
   down votes are a strict majority of the configured vantages. A peer
   that does not answer abstains, so one node cut off from the others
   cannot withdraw backends by itself. Peers are read in one round, all at
   once, so a hung peer costs one timeout, not one timeout per peer.
   `gslb_quorum_peer_reads_total{result}` counts the reads, and a peer that
   starts failing is logged once. Before 0.2, peers read each other's full
   status through a 1 MiB limit: past about 2,300 backends every read failed,
   every peer abstained, and with peers set no backend could be withdrawn.
   `TestQuorumPeers` fails on that code.
2. **Anycast announcement.** Done, without GoBGP. gslbd keeps routes in a
   kernel table through a TUN device that dies with the process, and the
   host's BIRD or FRR exports them (see Run). Embedding GoBGP was measured
   first: a do-nothing GoBGP server is a 23 MB binary over 144 modules,
   with viper, hcl, logrus, afero and gRPC among them, each one more
   component to track under CRA Art. 13(5), and a BGP parser inside the DNS
   process. What it would buy over this design is withdrawal on a hang
   (by hold timer), which the `/healthz` liveness probe already covers.
3. **A write API with persisted overrides.** Done. Drain, force up, force
   down and weight, per address, in `PUT /api/v1/pins/<address>`, kept in
   `lifecycle.pins_file`. It's gdnsd's `admin_state` with an API in front.
4. **AF_XDP data path**, measured on real NICs with dnsperf. Precomputed O(1)
   selection tables come with it (needed anyway for pools above ~16 backends
   with affinity). Steering packets to the CPU that answers them is done, and
   needs a measurement on a NIC.
5. **Topology from data.** The loader is done. `geoip.database` is an MMDB
   file, and a region lists `countries` and `continents` next to its
   `networks`. Configured prefixes are matched first, then the database.
   MaxMind (GeoIP2, GeoLite2) and IPinfo record shapes are read, and so is
   a `region` field naming a topology region, which is how measured data
   comes in. The file is read into a merged range table at start and on
   SIGHUP (45 ns per lookup over 64 Ki ranges, 0 allocations), and
   `gslbd -check` prints how many networks land in each region.
   RTT measurement itself is not built into gslbd. A prober that pings
   resolvers from every PoP is its own distributed system. Most resolvers
   drop ICMP, anycast resolvers answer from a different site than the one
   that queried, and the useful data (RUM beacons, RIPE Atlas) comes from
   outside the DNS path anyway. Write what you measure into an MMDB with
   `region` records (`mmdbwriter`) and point `geoip.database` at it.
6. **UI.** Done. The server writes HTML from templates in
   `internal/admin/page`, embedded with `go:embed`. There is no JavaScript,
   no Node build, and no third-party front-end code. A form changes an
   override. A link pages. The board reloads itself inside a frame, so the
   search box keeps what the operator is typing. The Content-Security-Policy
   is `default-src 'none'` plus the page's own stylesheet and frame, so no
   script runs. Writes still have to come from loopback, with a Host that
   is an IP address or localhost, and after the operator signs in with the
   shared admin token. Chrome DevTools may request
   `/.well-known/appspecific/com.chrome.devtools.json` on localhost; the
   page has no workspace, and the Content-Security-Policy blocks that
   probe. It is deliberately small: no configuration editor (the file is
   the source of truth, reviewed like code), no query log view yet. A page
   holds about 200 backends.
7. **Real-hardware capacity test.** Done for one and two cores, with and
   without the XDP filter (see Capacity). Still missing are a many-core
   server, for a USL fit, and a flood at line rate, which needs hardware
   whose owner allows it. AWS does not.
8. Smaller items.
   - a dnstap exporter for the query log. Done, see dnstap under the query
     log.
   - more check types from Seesaw's `healthcheck` package. Done: `udp`
     (send a datagram, want one back), `dns` (a question whose answer must
     hold a record of that name and type) and `send`/`expect_body` on `tcp`
     for banner and request/response protocols. Seesaw's ICMP and RADIUS
     checks are left out: a ping says the host is up, not the service, and
     RADIUS is one protocol where a udp check covers the common case.

## Repository layout

| Path | Contents |
|---|---|
| [cmd/gslbd/](cmd/gslbd/) | The daemon, signals, reload, SIGUSR2 upgrade, memory limit |
| [internal/config/](internal/config/) | YAML config, defaults and validation |
| [internal/health/](internal/health/) | Probes and the atomic health verdicts |
| [internal/state/](internal/state/) | The immutable snapshot and the selection algorithm |
| [internal/dnsserver/](internal/dnsserver/) | Wire-format responder, UDP/TCP serving. `unsafe` exists only in the Linux packet path, `udp_linux.go`. |
| [internal/admin/](internal/admin/) | Admin HTTP, liveness, readiness, Prometheus, status and override API, the operator page (`page/`), pprof |
| [internal/telemetry/](internal/telemetry/) | Exponential histograms, metric model, OTLP/JSON exporter, OTel log handler |
| [internal/querylog/](internal/querylog/) | VSL-style live query log and its query language |
| [internal/dnstap/](internal/dnstap/) | dnstap over Frame Streams, fed by the query log |
| [internal/geoip/](internal/geoip/) | MMDB (MaxMind, IPinfo, your own) to a range table of regions |
| [internal/anycast/](internal/anycast/) | anycast routes through a TUN device that dies with the process |
| [internal/rrl/](internal/rrl/) | Response Rate Limiting (GCRA, lock-free shared table) |
| [internal/dnssec/](internal/dnssec/) | Zone signing, BIND key files, NSEC, CDS/CDNSKEY, CSYNC |
| [internal/sim/](internal/sim/) | Deterministic simulation (wasip1 guest, wazero host) |
| [internal/xdpfilter/](internal/xdpfilter/), [docs/xdp.md](docs/xdp.md) | XDP pre-filter, C source in `bpf/` (`make bpf` compiles it), Go loader (cilium/ebpf), and its reference |
| [scripts/fips-build.sh](scripts/fips-build.sh) | The FIPS build the image and `TestFIPS` both run |
| [deploy/](deploy/), [Dockerfile](Dockerfile), [scripts/kind-e2e.sh](scripts/kind-e2e.sh) | Image, Kubernetes manifests, real-cluster test |
| [docs/cloud-native.md](docs/cloud-native.md) | CNCF, twelve-factor, OpenTelemetry and OpenSSF map |
| [e2e/](e2e/) | End-to-end suite against the real binary |
| [docs/measurements.md](docs/measurements.md) | Failover, false alarms, throughput and scaling over a real network, against other DNS servers |
| [scripts/failover/](scripts/failover/), [scripts/dnsload/](scripts/dnsload/), [scripts/compare/](scripts/compare/) | The tools that measured it |
| [docs/compliance.md](docs/compliance.md) | RFC, ICANN KINDNS and OSI-layer compliance matrix, with the test for each item |
| [docs/threat-model.md](docs/threat-model.md) | Who acts on the server, its interfaces, what can go wrong and what stands against it |
| [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [MAINTAINERS.md](MAINTAINERS.md) | What changed, how to report a vulnerability, what a change needs, who has access |
| [examples/](examples/) | Annotated configuration |

The tree began from Google Seesaw. That code has been removed. The
original is at github.com/google/seesaw, under Apache-2.0, and its license
left with the code. An OpenGSLB tree is kept outside this repository, in
`../cng-gslb-reference/`, so that AGPL code from another project is not
committed here by accident.

## Where the ideas came from

OpenGSLB is AGPL-3.0, or a commercial license, and katran is GPL-2.0.
Ideas and RFC behaviour were reused. Their code was not copied. Copying it
would put this repository under a license the author of those lines did
not choose for gslbd.

gdnsd 4.x is split. The core (`src/`, `gdmaps/`) is MIT, so code from there
can be borrowed if the copyright notice comes with it. The tests and the
legacy plugins (`legplug/`, including multifo, weighted and geoip) are
GPL-3.0-or-later. From those, ideas only.

## References

Sources 1 to 51, 63 and 64 were read at the original. Sources 52 to 62 and 65 to 71 were checked against Crossref for title, venue, pages and year. The results used from them (Page's CUSUM, Moustakides' optimality, Lorden's bound, the Gilbert channel, systematic sampling) are textbook ones, and each is checked here by a test against an exact computation or a simulation.

1. Thaler, Ravishankar. *Using Name-Based Mappings to Increase Hit Rates.* IEEE/ACM ToN, 1998. https://doi.org/10.1109/90.663936
2. Schindelhauer, Schomaker. *Weighted Distributed Hash Tables.* SPAA 2005. https://forum.cone.informatik.uni-freiburg.de/pubs/WDHT.pdf
5. Lamping, Veach. *A Fast, Minimal Memory, Consistent Hash Algorithm.* 2014. https://arxiv.org/abs/1406.2294
7. Eisenbud et al. *Maglev, A Fast and Reliable Software Network Load Balancer.* NSDI 2016. https://www.usenix.org/system/files/conference/nsdi16/nsdi16-paper-eisenbud.pdf
8. Mendelson et al. *AnchorHash, A Scalable Consistent Hash.* 2020. https://arxiv.org/abs/1812.09674
10. Walker. *An Efficient Method for Generating Discrete Random Variables with General Distributions.* ACM TOMS, 1977. https://doi.org/10.1145/355744.355749
14. Hayashibara et al. *The φ Accrual Failure Detector.* SRDS 2004.
15. Das, Gupta, Motivala. *SWIM.* DSN 2002. https://www.cs.cornell.edu/projects/Quicksilver/public_pdfs/SWIM.pdf
16. Dadgar, Phillips, Currey. *Lifeguard.* 2018. https://arxiv.org/abs/1707.00788
17. AWS. *How Route 53 determines whether a health check is healthy.* https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-failover-determining-health-of-endpoints.html
18. ITU-T I.371 (GCRA). Summary, https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm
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
52. Page. *Continuous Inspection Schemes.* Biometrika 41(1/2):100-115, 1954. https://doi.org/10.1093/biomet/41.1-2.100
53. Lorden. *Procedures for Reacting to a Change in Distribution.* Annals of Mathematical Statistics 42(6):1897-1908, 1971. https://doi.org/10.1214/aoms/1177693055
54. Moustakides. *Optimal Stopping Times for Detecting Changes in Distributions.* Annals of Statistics 14(4):1379-1387, 1986. https://doi.org/10.1214/aos/1176350164
55. Wald. *Sequential Tests of Statistical Hypotheses.* Annals of Mathematical Statistics 16(2):117-186, 1945. https://doi.org/10.1214/aoms/1177731118
56. Gilbert. *Capacity of a Burst-Noise Channel.* Bell System Technical Journal 39(5):1253-1265, 1960. https://doi.org/10.1002/j.1538-7305.1960.tb03959.x
57. Elliott. *Estimates of Error Rates for Codes on Burst-Noise Channels.* Bell System Technical Journal 42(5):1977-1997, 1963. https://doi.org/10.1002/j.1538-7305.1963.tb00955.x
58. Yajnik, Moon, Kurose, Towsley. *Measurement and Modelling of the Temporal Dependence in Packet Loss.* IEEE INFOCOM 1999. https://doi.org/10.1109/INFCOM.1999.749301
59. Chen, Toueg, Aguilera. *On the Quality of Service of Failure Detectors.* IEEE Transactions on Computers 51(5):561-580, 2002. https://doi.org/10.1109/TC.2002.1004595
60. Huang et al. *Gray Failure, The Achilles' Heel of Cloud-Scale Systems.* HotOS 2017. https://doi.org/10.1145/3102980.3103005
61. The Go Programming Language Specification, floating-point operators, an implementation may fuse a multiply and an add into one operation. https://go.dev/ref/spec#Floating_point_operators
62. Madow. *On the Theory of Systematic Sampling, II.* Annals of Mathematical Statistics 20(3):333-354, 1949. https://doi.org/10.1214/aoms/1177729988
63. Lewandowski. *Load Balancing at the Frontend.* Site Reliability Engineering, chapter 19, Google. https://sre.google/sre-book/load-balancing-frontend/
64. Forero Cuervo. *Load Balancing in the Datacenter.* Site Reliability Engineering, chapter 20, Google. https://sre.google/sre-book/load-balancing-datacenter/
65. Pesterev, Strauss, Zeldovich, Morris. *Improving Network Connection Locality on Multicore Systems.* EuroSys 2012. https://doi.org/10.1145/2168836.2168870
66. Prekas, Kogias, Bugnion. *ZygOS: Achieving Low Tail Latency for Microsecond-scale Networked Tasks.* SOSP 2017. https://doi.org/10.1145/3132747.3132780
67. Karlin, Manasse, Rudolph, Sleator. *Competitive Snoopy Caching.* Algorithmica 3:79-119, 1988. https://doi.org/10.1007/BF01762111
68. Shapiro, Preguiça, Baquero, Zawirski. *Conflict-Free Replicated Data Types.* SSS 2011. https://doi.org/10.1007/978-3-642-24550-3_29
69. Demers et al. *Epidemic Algorithms for Replicated Database Maintenance.* PODC 1987. https://doi.org/10.1145/41840.41841
70. Lamport. *Time, Clocks, and the Ordering of Events in a Distributed System.* Communications of the ACM 21(7):558-565, 1978. https://doi.org/10.1145/359545.359563
71. Kulkarni, Demirbas, Madappa, Avva, Leone. *Logical Physical Clocks.* OPODIS 2014. https://doi.org/10.1007/978-3-319-14472-6_2
72. Demoulin, Fried, Pedisich, Kogias, Loo, Phan, Zhang. *When Idling is Ideal: Optimizing Tail-Latency for Heavy-Tailed Datacenter Workloads with Perséphone.* SOSP 2021. https://doi.org/10.1145/3477132.3483571
73. Kaffes, Chong, Humphries, Belay, Mazières, Kozyrakis. *Shinjuku: Preemptive Scheduling for µsecond-scale Tail Latency.* NSDI 2019. https://www.usenix.org/conference/nsdi19/presentation/kaffes
- Vinyl Cache documentation, probes https://vinyl-cache.org/docs/trunk/reference/vcl-probe.html, directors https://vinyl-cache.org/docs/trunk/reference/vmod_directors.html, VTC https://vinyl-cache.org/docs/trunk/reference/vtc.html

## License

Copyright (C) 2026 BulzN. The notice is in [COPYRIGHT](COPYRIGHT). The terms
are the GNU Affero General Public License, version 3, in [LICENSE](LICENSE).

A company may run the unmodified program in private. That use does not
require them to publish the source, and it does not put the author's name
on a status page. The AGPL does not work that way, and a private clause
demanding a marketing credit would not be a free software license. Counsel
would then have a reason to forbid the dependency, and the work would be
used by nobody.

What a company cannot do is give a copy to someone else with the copyright
notice removed, or run a modified gslbd for other people and keep the
changes private. Every copy keeps [COPYRIGHT](COPYRIGHT). A modified
version that other people reach over the network must offer them the
source. That duty is section 13 of the AGPL. It is the mechanism that
keeps the work attached to its author when a company builds on it.

The licenses of the linked modules, the build tools, the XDP program's
kernel license string and the container images are in
[docs/licenses.md](docs/licenses.md). Read that before you redistribute.
