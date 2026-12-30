# Threat model

What gslbd is made of, who acts on it, what an attacker could want, and what
stands in the way. Each defense names its test, or says that there is none. The last section
lists what is known and accepted, which is the part to read before running it.

Reviewed for v0.5.0. It is reviewed again when an interface is added or a
vulnerability is found.

## 1. Actors and actions

```mermaid
flowchart LR
  C[Resolvers and clients] -->|DNS, UDP and TCP 53| X[XDP filter, optional]
  X --> D[DNS readers]
  D -->|reads| S[Snapshot: domains, health, overrides]
  D --> K[Signer and signature cache]
  H[Health checker] -->|probes| B[Backends]
  H -->|verdicts| S
  O[Operator] -->|files, signals| F[Config loader] -->|swaps| S
  O -->|admin HTTP, loopback, token| A[Admin API and page]
  R[Health reporter] -->|admin HTTP, loopback, token| A
  A --> S
  P[Peer nodes] <-->|admin HTTP: votes, overrides| A
  D -->|batches| L[Query log, dnstap, metrics]
  L --> M[Collectors]
  F -->|routes| G[BGP daemon of the host]
```

| Actor | Trust | What it does |
|---|---|---|
| Resolver, client | None. The address may be forged and every byte chosen to hurt | Sends DNS messages, receives answers |
| Backend | Little. It decides only about itself | Answers probes, by which it is up or down |
| Operator | Full | Writes the configuration and the key files, sends signals, sets overrides, reads everything |
| Health reporter | That of an operator, because it holds the admin token | Reports the capacity of a backend |
| Peer node | One vote about health. With `share_overrides`, that of an operator | Reads votes and overrides from this node, and is read by it |
| Collector of metrics, logs, dnstap | Sees client addresses and names | Scrapes or receives. Cannot change anything |
| BGP daemon of the host | That of the host | Announces the routes that gslbd puts into a kernel table |
| Maintainer, GitHub Actions | Full, over every later release | Merge changes, build and sign releases |

## 2. Interfaces

| Interface | Reached from | Checked by |
|---|---|---|
| DNS over UDP and TCP (`listen.dns`) | The internet | A parser that refuses what it does not know, see [compliance](compliance.md#application-layer-dns) |
| Admin HTTP (`listen.admin`): `/metrics`, `/healthz`, `/readyz`, `/api/v1/…`, `/debug/pprof/`, the operator page | 127.0.0.1:9353, unless the operator binds it to something else | Status and metrics need no token. Outside loopback, `/api/v1/log` and `/debug/pprof/` need the token. Changing needs loopback, the token, and a `Host` that is an address or `localhost` |
| `health.peers` (HTTP client) | The peers' admin addresses | Size limits, and a proof (HMAC) over a fresh nonce that the peer holds the token |
| Probes: HTTP, HTTPS, TCP, UDP, DNS (client) | Backends | Timeouts, and a limit on what is read |
| OTLP and dnstap (client) | Collectors | Fixed buffers. A slow collector loses data, never queries |
| Configuration, GeoIP database, key files, pins file | The host's file system | The schema. `-check` before use. A bad file leaves the running configuration in place |
| Signals, inherited sockets (`SIGUSR2`) | The same user on the host | The kernel |
| XDP program and its maps | The kernel, loaded by gslbd | The kernel's verifier |

[Run](../README.md#run) in the README describes how to use each of them.

## 3. What can go wrong, and what stands against it

The order is that of the harm, times how easy it is.

| Threat | Defense | Test | Left over |
|---|---|---|---|
| **A flood of queries** uses up CPU or bandwidth | XDP drops by source network before the kernel spends memory. Queries that waited too long are shed. Anycast spreads the load | `TestXDPFloodFilter`, `TestChaosRandomSubdomainFlood` | A flood larger than the link |
| **Expensive queries**: with DNSSEC, `affinity: client` and several answers, each new client subnet costs a signature | They wait in a line of their own, bounded, behind all others. No lock. Their cache is separate | `TestSigningWaits`, `TestAddrSigsAreNotSerialised`, `TestClientSigsAreApart` | They can still use every CPU cycle that is left, and crowd out others who need a new signature (section 5). The XDP filter limits them by source |
| **Crafted packets** crash the server or corrupt memory | Go checks bounds. `unsafe` is in two files. The parser is fuzzed and follows no compression pointers | `FuzzHandle`, `TestAnomalousMessages`, `TestHostileInput`, `TestBypassFrames` | A bug in the Go runtime or the kernel |
| **One client harms the answers of others** in the same batch | A refused reply is skipped, not the rest. Port 0 is dropped | `TestRefusedReply`, `TestSendAfterRefusal` | None known. This happened up to v0.3.0 |
| **Reflection**: forged queries aim the answers at a victim | Response rate limiting, truncation to TCP, small answers, DNS cookies, an optional size limit without a cookie | `TestChaosReflectionAttack`, `TestRateLimit`, `TestUDPSizeWithoutCookie` | A single answer per query stays possible, and with DNSSEC it is larger than the query |
| **TCP connections** are held open, or kept busy | Limits in total and for each source, and an idle timeout that only complete messages reset. New signatures for TCP are made one at a time | `TestChaosTCPExhaustion`, `TestChaosFDExhaustion` | Many sources at the total limit. A busy connection slows UDP down (section 5) |
| **Forged answers** reach a resolver | DNSSEC, cookies, exact echo of the name's case | `TestDNSSEC`, `TestRFC9018Vectors` | Zones without DNSSEC, and resolvers that do not validate |
| **Private keys leak** | They are read from files and never logged or served | none | Whoever can read the process or its files has them. There is no HSM support |
| **Traffic is steered by a stranger** through the admin interface | Loopback only, token, no cross-site requests, no foreign `Host`. Each change is logged with who made it | `TestOverrideForm`, `TestPageHeaders`, `TestSharedOverrides` | Whoever is on the host and holds the token |
| **A peer lies** | One vote is not a majority. Overrides need the token, and a time far in the future is refused | `TestQuorumPeers`, `TestSharedOverrides` | A peer that was taken over with its token steers traffic on all nodes |
| **Someone between the nodes** changes what they read | Votes and overrides carry a proof (HMAC) over a fresh random number | `TestQuorumPeers`, `TestSharedOverrides` | The 0.1 `/api/v1/status` fallback, or a configuration with no 32-character admin token. Use a private network or a tunnel |
| **A backend or a network fault** takes everything out | Quorum, `up_threshold`, `fail_open`, several failures in a row before a change | `make dst`, `make chaos` | A service that answers its probe and is broken otherwise |
| **False error reports** (RFC 9567) alarm the operator | They count only over TCP or with a valid cookie, and are rate limited | `TestReportsAreRateLimited` | An attacker with a real address can still send some |
| **Privacy**: names and client addresses in logs | The query log is off until somebody reads it, and dnstap until it is configured. Outside loopback, `/api/v1/log` and `/debug/pprof/` need the admin token. gslbd writes neither to disk | `TestPrivateEndpointsAndVoteProof` | Whoever is on loopback, or holds the admin token on the management network |
| **A dependency is malicious or vulnerable** | Few modules, hashes in `go.sum`, `make vuln` on every change, notices and a bill of materials in each release | CI | A new attack that nobody has reported yet |
| **A release is replaced or built from other code** | Signatures and provenance tied to the workflow and the tag. The job that signs runs no code of the repository. Releases only from a tree that passes every check | The workflow verifies its own output | Whoever takes over the maintainer's account can release anything, properly signed |

## 4. Critical code

These places decide whether the above holds. A change to them deserves the closest reading.

| Code | Because |
|---|---|
| `internal/dnsserver/wire.go` | Parses bytes from anyone |
| `internal/dnsserver/udp_linux.go`, `readers_linux.go`, `waiting_linux.go` | `unsafe`, and the fairness between clients |
| `internal/dnsserver/xsk_linux.go`, `bypass_linux.go` | `unsafe`, memory shared with the kernel, and frames from anyone |
| `internal/dnssec/zone.go` | Signs, and caches what clients ask for |
| `internal/dnsserver/cookie.go`, `internal/rrl` | Decide who is believed and who is limited |
| `internal/admin/admin.go`, `auth.go`, `shared.go` | Decide who may steer traffic |
| `internal/xdpfilter/bpf/filter.c` | Runs in the kernel and can drop everything |
| `.github/workflows/build.yml` | Signs releases |

## 5. Known and accepted

1. **Reading status and metrics on the admin interface needs no token**, whereas `/api/v1/log` and
   `/debug/pprof/` need the admin token outside loopback. With `health.peers` the admin listener cannot stay on loopback. Bind it to a
   management network and let only the peers and the monitoring in.
2. **The admin interface is HTTP.** The token is accepted over loopback only, and never sent to a peer.
3. **A new signature costs a client one packet and the server 20 to 60 µs.** Signing in advance
   is impossible where there are millions of possible answers. `max_answers: 1` avoids it.
4. **The line for new signatures is shared.** Next to one client that asks for 100,000/s on 2
   CPUs, half of the others who also needed a new signature got no answer and had to ask
   again. A share for each source would not help, since the source of a UDP packet can be forged.
   Answers that are signed already are not affected.
5. **TCP is not limited by rate.** One source with its 25 connections, asking as fast as it can
   (600,000/s on loopback), used up 2 CPUs and raised the median of UDP answers from 1 to
   14 ms. None was lost. `dns.max_tcp_conns_per_source` lowers it.
6. **XDP needs capabilities** that a restricted pod does not have. With `xdp.bypass` the firewall of the host
   does not see the queries that take the bypass ([xdp.md](xdp.md#10-the-bypass)). It is off by default.
7. **Nobody outside the project has reviewed the code,** and one person maintains it
   ([MAINTAINERS.md](../MAINTAINERS.md)).
