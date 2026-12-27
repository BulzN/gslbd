# Tests

What each test proves, and how the suites work. [Chapter 11](../README.md#11-verification) of the
README has the summary, and [compliance.md](compliance.md) the test for each standard.

## The suites

A feature is not finished until a test drives the real binary. Unit tests
miss the parts that only show up once a process is listening, a probe is
running, and a signal arrives. `make check` runs lint, the secret scan,
the vulnerability scan, the unit tests with the race detector, the
deterministic simulation, the end to end suite, the chaos suite and the
kind suite.

GitHub Actions runs those same checks on every push to `main` and on pull
requests.

The suite in [e2e/](../e2e/) works like this.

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
| With `xdp.bypass`, on one queue and on four: the same answers as over TCP for IPv4 and IPv6, signed and unsigned, none of them through the kernel's network stack by the kernel's own count. Queries that each need new signatures are all answered, and the signatures verify. A query with IP options takes the stack and is answered. Upgrades under load, as in the next row | `TestXDPBypass` (`make chaos`) |
| Upgrades with XDP on, with the filter alone and with the bypass, after a reload whose limits have to stay: two new versions that fail to start leave the old one answering, and a good one takes over with **0 failed queries**. The program is never off the interface | `TestXDPUpgrade`, `TestXDPBypass`, `TestAttachmentPassesOn` (`make chaos`) |
| Which packets the program gives to the bypass: only plain ones, for the MAC address of the interface and an address of ours | `TestBypassTakes` (`make chaos`) |
| Setups in which the bypass would lose queries without a word: fewer send queues than receive queues, generic mode, a VLAN on top, a bond. It works, or gslbd does not start and says why | `TestXDPBypassSetups` (`make chaos`) |
| The bypass becomes impossible while gslbd runs, and an upgrade fails. The filter stays, and the sockets answer | `TestXDPBypassGone` (`make chaos`) |
| Another process holds a queue of the bypass for 2 s when gslbd starts. gslbd waits for it and then serves | `TestXDPBypassQueueTaken` (`make chaos`) |
| The frames of the bypass: 400,000 queries through its rings with a network card that is sometimes behind. No frame gets lost or is used twice, and every answer is the one of the socket path. 20,000 random headers against checksums made the slow way | `TestBypassFrames`, `TestReplyHeaders`, `TestFrameSource` |
| Two SIGUSR2 upgrades in a row under load with **0 failed queries**. The admin listener moves too | `TestZeroLossUpgrade` |
| A wildcard bind replies from the address that was queried | `TestWildcardBindReplySource` |
| Sustained load with 0 timeouts, 0 wrong answers and 0 kernel UDP drops | `TestLoadZeroErrors` |
| OTLP export decoded with the official protobufs. 69 series with 301 domains. Final flush on shutdown. Every log line is an OTel log record | `TestTelemetry` |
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
| XDP, further, all IPv4 and IPv6 prefix lengths, the previous cookie secret (unit, and through the daemon with a control), a name over 255 bytes is no proof, a short first buffer is not dropped, the unproven budget is per CPU, the attach retry. Cost per path, old against new program, measured on a real host | `TestPrefixMasks`, `TestPreviousSecret`, `TestXDPCookieRotation`, `TestUnverifiedBudgetIsPerCPU`, [docs/xdp.md](xdp.md) |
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

## Chaos engineering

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

