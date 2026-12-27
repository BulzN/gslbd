# Standards compliance

An authoritative server is easy to describe and easy to get slightly
wrong. The table below is the record of what this one does, set against
the RFC that asks for it. A row marked Done has a test, because a sentence
in a README is not evidence. A row marked anything else is unfinished, or
it does not apply to a server with no delegations and no zone transfers.

The RFC text came from rfc-editor.org, and the status and update relations
from its index. IANA registries were checked on 2026-11-18. The DNS and
DNSSEC subject indexes were read again on 2026-12-25 for authoritative
server requirements published after that check, and on 2026-12-27 the whole
index was compared with this file. RFCs that bind a resolver, a registrar, or a
parent are marked N/A. 3GPP texts came from 3gpp.org, ICANN's from icann.org.

**Status values.**

- **Done.** implemented and tested. The Test column names the test.
- **Partial.** partly implemented.
- **Gap.** not implemented.
- **N/A.** does not apply to this server. That includes a resolver duty, a
  registrar duty, a parent-side duty, and a feature this product does not
  serve, such as zone transfer.

Test names starting with `Test…` are in [e2e/](../e2e/), which runs the real
binary over real sockets, or in the package's unit tests.

## Application layer, DNS

| RFC / BCP | Requirement for an authoritative server | Status | Test |
|---|---|---|---|
| 1034 §4.3.2, 1123 §6.1 | The algorithm of an authoritative server: the closest zone, then the name, then the type. No CNAME, wildcard or delegation is served, so the steps for those never apply | Done | `TestDNSProtocol`, `TestNegativeAnswers` |
| 1035 §4.1.1 | Copy OPCODE and RD. Z zero. NOTIMP and REFUSED codes | Done | `TestRFCCompliance` 8.6/8.7 |
| 1035 §4.2.1, 2181 §9 | 512 bytes without EDNS, else TC. TC only when a required RRset doesn't fit | Done | `TestTruncation`, `TestDNSProtocol` |
| 1035 §4.2.2, 7766, 9210 (BCP 235) | TCP mandatory. Pipelining. Idle timer reset only on complete messages. Per-source limits (25, per §4.5). Never refuse a query because another transport would work | Done | `TestHostileInput`, `TestChaosTCPExhaustion` |
| 7828 | edns-tcp-keepalive, over TCP only, idle timeout in 100 ms units. Ignored over UDP | Done | `TestRFCCompliance`, `TestNSIDAndKeepalive` |
| 2181 §4.1 | Reply from the address the query was sent to | Done (IP_PKTINFO / IPV6_PKTINFO on wildcard binds). Tested for IPv4, for IPv6 destinations, and for IPv4 clients on a dual-stack socket, where the destination arrives v4-mapped. Disabling the option makes these tests fail | `TestWildcardBindReplySource`, `TestIPFamilies` (dual-stack wildcard), `TestChaosIPv6MultiAddress` |
| 3596, 8200 | AAAA records, and service over IPv6 UDP and TCP, on an IPv4-only, an IPv6-only and a dual-stack listener | Done | `TestIPFamilies` |
| 7873 + 9018, IPv6 | The server cookie covers the 16-byte IPv6 client address, and a cookie earned over IPv4 is not valid from an IPv6 address | Done, in the server and in the XDP filter | `TestIPFamilies` (dual-stack), `TestXDPCookieIPv6`, `TestCookieVectors/A.4_IPv6` |
| 7871, IPv6 | ECS with IPv6 prefixes steers to the region that holds the prefix, and the answer echoes FAMILY 2 with SOURCE and SCOPE | Done | `TestIPv6Steering` |
| IPv6 health probes and family independence | A backend at a bracketed `[addr]:port` is probed. A dead IPv6 backend leaves A answers alone, and the other way round | Done | `TestFamiliesAreIndependent` |
| RRL by IPv6 prefix (BIND semantics, `ipv6_prefix`, default /56) | Addresses inside one prefix share a budget, an address outside it has its own | Done | `TestChaosIPv6MultiAddress` |
| 2181 §5.2, §8 | Same TTL within an RRset. TTL ≤ 2³¹−1 | Done (schema) | `TestValidation` |
| 2182 (BCP 16), 10001 (BCP 91) §4.1 | ≥2 name servers on different networks. ≥2 reachable over IPv4 and ≥2 over IPv6. A and AAAA for every name server | Partial. `-check` warns below 2 NS, about a name server in a served zone that has no address or one family only. It does not look up the others. Networks are a deployment property | `TestDeploymentGuidance`, `TestNameServerAdvice` |
| 10001 §4.1 | Equivalent data over IPv4 and IPv6, and from every name server | Done within a node, one snapshot answers both. Between nodes, `gslb_config_info{digest}` differs when they would answer differently | `TestIPFamilies`, `TestDigest` |
| 10001 §4.1 | Don't receive queries on IPv4-embedded IPv6 addresses | Done (listen addresses rejected) | `TestValidation` |
| 2308, 8020 | SOA in NXDOMAIN/NODATA with TTL = min(TTL, MINIMUM). Empty non-terminals are NODATA | Done | `TestNegativeAnswers`, `TestDNSProtocol` |
| 3597 | Unknown types handled transparently (NODATA at existing names). Unknown types as data, `type: TYPE731` with `\# 3 abcdef` | Done | `TestRFCCompliance`, `TestRecords` |
| 4343, 5452 | Case-insensitive match. Case preserved (0x20) | Done | `TestAddressAnswerEchoesCase` |
| 3225, 6891 | The DO bit is copied. OPT only if the query had one. BADVERS. Ignore unknown options and flags. FORMERR keeps the OPT. Sizes below 512 count as 512 | Done | `TestRFCCompliance` 8.2–8.5, `TestECSScope` |
| 7871 | ECS, FORMERR on bad fields. Echo FAMILY/SOURCE/ADDRESS. SCOPE equal to source when the answer depends on it, 0 on negative answers | Done | `TestECSScope`, `TestRFCCompliance` |
| 7873 + 9018 | Cookies, SipHash-2-4 server cookie. 1 h validity, 5 min skew, renewal after 30 min. FORMERR on bad length. QDCOUNT=0 cookie queries. Configurable secret shared across anycast. Previous secret accepted during rollover (§5) | Done (never enforced by default. No BADCOOKIE outside §5.4). `dns.max_udp_size_without_cookie` truncates larger UDP answers to clients without a valid cookie. The XDP filter holds the current and the previous secret as well, so a rotation does not turn every client into an unproven one in the kernel | `TestRFC9018Vectors` (all appendix vectors), `TestCookies`, `TestRFCCompliance`, `TestPreviousSecret`, `TestXDPCookieRotation`, `TestUDPLimitWithoutCookie`, `TestUDPSizeWithoutCookie` |
| 8482 | Minimal ANY | Done (address records only) | unit tests |
| 8906 (BCP 231) | Answer everything correctly, the §8 probes | Done | `TestRFCCompliance` |
| 8914 | Extended DNS Errors, 20 for REFUSED outside the zones. 21 for transfers, non-IN classes and opcodes. 0 with text for "no healthy backend". Dropped first when space is short | Done | `TestEDE`, `TestRFCCompliance` |
| 5001 | NSID only when asked. Empty by default (no host names leaked) | Done | `TestNSIDAndKeepalive`, `TestRFCCompliance` |
| 9619 | QDCOUNT > 1 → FORMERR. QDCOUNT 0 is not malformed | Done | `TestRFCCompliance` |
| 9824 §3.5 | An explicit NXNAME query → FORMERR plus EDE 30 | Done | `TestEDE` |
| 9715 | No IPv6 fragmentation. DF without trusting PMTU updates (`IP_PMTUDISC_OMIT`). Responses ≤ 1400 | Done (1232 default, 1400 maximum) | `TestSocketOptions`, `TestValidation` |
| 9267 | The parser mistakes found in real DNS implementations: compression pointers, label and name lengths, missing ends, record lengths and counts | Done. Pointers are refused in a question and never followed elsewhere | `TestAnomalousMessages`, `FuzzHandle` |
| 6761 | Special names. An authoritative server SHOULD answer `localhost`, `test`, `invalid` and private reverse zones negatively by default | Deviation. A name outside the zones is REFUSED, special or not. NXDOMAIN would claim authority that this server does not have | `TestDNSProtocol` |
| 9471 | Glue in referrals | N/A (no delegations) | none |
| 9364 (BCP 237) with 4033 to 4035, 4509, 6605, 6840, 8080, 9077, 9904, 9905, 9906 | DNSSEC. SHA-256 for DS and CDS. Every algorithm of the DNSKEY set signs every RRset. The TTL of NSEC is that of negative answers. Sign with algorithm 13 or 15. Never RSASHA1. Never ECC-GOST | Done (NSEC, not NSEC3). Algorithms 13 and 15 are validated under `GODEBUG=fips140=only`. The loader also accepts 8 (RSASHA256) and 14 (ECDSAP384SHA384). RSASHA1 and GOST are rejected | `TestDNSSEC`, `TestDNSSECRollover`, `TestFIPS`, `internal/dnssec` |
| 1995, 1996, 5936 | IXFR, NOTIFY, AXFR | N/A as a transfer service. Transfers are refused (EDE 21). A health-dependent zone must not be copied to a secondary | `TestEDE` |
| 8945 | TSIG | N/A while transfers stay refused | none |
| 9103 | Zone transfer over TLS | N/A while transfers stay refused | none |
| 2136 | Dynamic update | N/A. The configuration file is the source of truth | none |
| 8976, 9432 | ZONEMD and catalog zones | N/A. This server is not a fleet of secondaries | none |
| 4592, 6672 | Wildcards and DNAME | N/A. Configuration names cannot contain `*`, and DNAME is not served. NSEC proofs already deny as if no wildcard exists | `internal/dnssec` |
| 2782 | SRV | Done (`records`). A target without a healthy backend is left out, unless all are. Priority and weight are the client's to use, as the RFC says | `TestRecords`, `TestRecordAnswers` |
| 3403, 3958 | NAPTR, and S-NAPTR service discovery on top of it | Done (`records`). A NAPTR record that leads to SRV records follows the health of what is behind those. One that leads to more NAPTR records (an empty flag) is always answered. A record with both a regexp and a replacement is refused | `TestRecords`, `TestRecordValidation` |
| 9460 | HTTPS and SVCB, in service and in alias mode, the second also at the zone apex, where a CNAME cannot be | Done (`records`). Alias mode must be the only record. `mandatory` and `no-default-alpn` are checked. `ipv4hint` and `ipv6hint` are refused for a steered name, because a client may use them in place of the steered address | `TestRecords`, `TestRecordValidation` |
| 2782, 3403, 9460 §4.1 | SHOULD add the addresses of a target to the additional section | Not done, on purpose. A steered address depends on the client's network, and RFC 7871 §7.3.1 says that nothing in that section may. The resolver asks for the address and gets a steered one | `TestRecordAnswers` |
| 9848 | ECH keys in HTTPS records | Partial. `ech="…"` is served as data. Rotating the keys is the operator's job | none |
| 8659, 6698, 7208, 7553 and other data types | CAA, TLSA, TXT, MX, URI, ... | Done (`records`), any type that needs no special answer. CNAME, DNAME, NS below the apex and DS are refused in the configuration | `TestRecords`, `TestRecordValidation` |
| 5155, 9276 | NSEC3 and its parameter guidance | Optional, not done. This zone is small, signed online, and uses NSEC | none |
| 9824 compact denial | NODATA plus a minimally covering NSEC for a nonexistent name | Optional, not done. The NXNAME query rule in the row above is done. Compact answers are a separate, optional denial method | none |
| 9250, 9539 | DoQ. Opportunistic encrypted transport to authoritative servers | Optional, not done | none |
| 7858, 8484, 9953 | DoT, DoH, DoC | Optional, not done. Same refusal as DoQ. Port 53 over UDP and TCP is the service | none |
| 9859 | Generalized notifications, NOTIFY(CDS), DSYNC | Optional, not done. The parent can poll CDS. No notify sender. DSYNC is a record of the parent, which can publish it as `TYPE66` | none |
| 9975, 10026 (BCP 246) | Parent-side CDS/CDNSKEY and CSYNC consistency, and DS automation | N/A. Those duties belong to the parent, registry, or registrar. This server publishes CDS, CDNSKEY, and CSYNC | `TestDNSSEC` |
| 8198, 8767, 9156, 9609 | Aggressive NSEC cache, serve-stale, QNAME minimisation, resolver priming | N/A. This process is not a resolver | none |
| 9803, 10037 | EPP and RDAP mappings for DNS TTLs | N/A. Registrar protocols | none |
| 10023 | `_for-sale` TXT convention | Can be served, it is a TXT record | none |
| 9886 | DRIP entity tags in DNS | N/A. Not this product | none |
| 9567 | DNS error reporting. The Report-Channel option in every answer of a zone, once, and never an empty one. The agent answers reports with TXT, never with NXDOMAIN, and sends UDP clients without a valid cookie to TCP, within the rate limit of the zone | Done in both roles (`zones.error_reports`). The agent domain must lie outside the zone (§8.1) and in an unsigned one (§8.2) | `TestErrorReports`, `TestParseReport`, `TestReportsAreRateLimited` |
| 9660 | ZONEVERSION, empty option in the query, SOA serial and label count in the answer, only when authoritative. A non-empty query option or a second copy is FORMERR. Not copied into any onward query | Done | `TestZoneVersion` |
| 10029 | Multiple QTYPEs | Optional, not done. QDCOUNT > 1 stays FORMERR (RFC 9619) | `TestRFCCompliance` |

## Transport and network layers

| Source | Requirement | Status | Test |
|---|---|---|---|
| RFC 9715 R2, appendix C | UDP sockets, `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER` = OMIT, falling back to DONT | Done | `TestSocketOptions` |
| RFC 7873 §5.2.3 with RRL | Rate-limited client-cookie-only queries get BADCOOKIE and a fresh cookie | Done | `TestRateLimitInResponder` |
| RFC 10001 §3.2 | TCP MSS ≤ 1388 | Done (`TCP_MAXSEG` on listeners) | `TestSocketOptions` |
| RFC 8085 (BCP 145) | UDP datagrams no larger than the path MTU. Don't rely on ICMP | Done (size limits. ICMP never trusted) | none |
| RFC 9293, 8504, 8200 | TCP MSS option, ISNs, blind-reset protection. IPv6 fragmentation rules | Host OS (Linux) | none |
| RFC 4890 | Don't filter ICMPv6 Packet Too Big | Operator firewall | none |

## 3GPP

A mobile core finds its nodes through DNS: a packet gateway by the access point
name, an AMF or MME by the tracking area. The client side of that procedure is
TS 29.303. For the server it asks for little, and the document says so by what it
leaves out: it has no health check, no TTL and no size rule.

| Source | Requirement for the DNS server | Status | Test |
|---|---|---|---|
| TS 29.303 V20.0.0 §4.1, §4.3.3 | A, AAAA, SRV and NAPTR records. S-NAPTR (RFC 3958) with the flags `a`, `s` and empty | Done (`records`). Selection by health is an addition of gslbd: a dead node's records are left out, so the core does not have to find out by timeout | `TestRecords` finds a gateway the way an MME does, in a signed zone, and takes nodes down |
| TS 23.003 §19 | Names under `epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`, and service strings such as `x-3gpp-pgw:x-s5-gtp` | Can be served. The strings are data, gslbd does not check them | `TestRecords` uses the PLMN reserved for tests |
| TS 23.548 §6.2 | Edge server discovery through EDNS Client Subnet | Done (RFC 7871). Whether to send it is the resolver's choice | `TestSteering`, `TestECSScope` |
| TS 29.303 §4.1.3 | Load sharing with SRV weights | The client's choice among what is answered. `max_answers` and weights apply to the addresses | `TestRecords` |

What these records are not: a service based interface, or an NRF. The 5G core
finds most of its functions through the NRF over HTTP/2, which is no DNS.

## Several nodes

No DNS standard says how the instances of one anycast service agree with each
other. OPNsense and other firewalls solve it for a pair, with CARP for the
address, pfsync for connections and an XML-RPC copy of the configuration. These
are the parts of that problem, and where each one is solved here.

| Part | gslbd |
|---|---|
| Who owns the address | Every node does. Anycast with BGP (`anycast`), no active and standby. On one LAN segment VRRP (RFC 9568) from keepalived or FRR does it, and a check of `/readyz` belongs in its script. BFD (RFC 5880) is the routing daemon's |
| State of connections | There is none to copy. Cookies work on every node that has the same `dns.cookie_secret` (RFC 9018) |
| Is a backend down | A majority of the nodes decides (`health.peers`) |
| What an operator did by hand | An override set on one node is taken over by the others within about a second (`health.share_overrides`). Each is a last-writer-wins register, so nodes converge in any order and after any outage, and there is no primary. Answers of a peer carry an HMAC-SHA-256 (RFC 2104) with the admin token over a fresh nonce. `TestSharedOverrides`, `TestShareConverges` |
| Is the configuration the same | It is deployed as a file, like code. `gslb_config_info{digest}` shows a node that was forgotten |

## ICANN guidance

ICANN does not set protocol standards. Under RFC 2860, IANA records
parameters as RFCs direct. What ICANN publishes for operators is KINDNS, a
voluntary set of practices. These are its practices for "other SLD zones".

| KINDNS practice | gslbd |
|---|---|
| 1. Zones signed with DNSSEC | Done when a zone lists `dnssec.keys`. Unsigned zones stay unsigned |
| 2. Zone transfers restricted | All AXFR/IXFR refused (EDE 21) |
| 3. Zone file integrity controlled | Configuration validated by the schema and Go before it applies. Every generation's SHA-256 is listed. Keep the config in version control |
| 4. Authoritative and recursive service separate | Authoritative only, REFUSED outside the zones, RA=0 |
| 5. ≥2 name servers on different subnets and sites | `gslbd -check` warns. Anycast deployment |
| 6. Monitoring | OTLP metrics, `/healthz` through the data path, live query log |
| Platform hardening, restrict management access | Admin binds to localhost by default. Writes need loopback, a Host of an IP or localhost, and the shared admin token |

For the registry of a top-level domain, ICANN's agreement does set requirements,
and they are a useful bar for others. gslbd does not aim to run a TLD.

| Registry agreement | gslbd |
|---|---|
| Specification 6 §1.1, RFCs 1034, 1035, 1123, 1982, 2181, 2182, 3226, 3596, 3597, 4343, 5966 (now 7766), 6891 | Done, see the rows above. 1982 is serial arithmetic for SOA and signature times. 3226 is EDNS with DO |
| Specification 6 §1.3, DNSSEC with RFCs 4033 to 4035, 4509, 6781 | Done. NSEC3 (5155) is only asked for when it is offered |
| Specification 6 §1.5, name servers reachable over IPv6 | Done. Two of them is a deployment property |
| Specification 10, UDP answer within 500 ms and TCP within 1,500 ms for 95% of queries, at most 432 minutes a month without one name server, never without the service | The server answers in about 0.1 ms ([measurements.md](measurements.md)). The rest is the network and the number of sites |
| SAC137 (December 2026), be ready for post-quantum signatures, whose large answers will need TCP | Partial. An answer that does not fit goes over TCP whole, whatever its size (`TestLargeRecordAnswer`, `TestTruncation`). No post-quantum algorithm is implemented |

SSAC SAC065 recommends response rate limiting for authoritative servers.
It is done, RRL with the GCRA from ITU-T I.371 Annex A, as in BIND. The
parameters are the ones in that annex, emission interval T = 1/rate and
burst tolerance τ (one second of credit in the userspace table. `period_ns`
and `burst_ns` in the XDP program). TCP and clients with a valid DNS
cookie are exempt. Tests, `TestRateLimit`, `TestChaosReflectionAttack`. The
XDP pre-filter enforces the same per-network budget in the driver, and
checks the DNS server cookie (SipHash-2-4, the same construction as
`internal/dnsserver`) so a random-source flood is held to a per-CPU budget.
Tests, `TestXDPFloodFilter`, `TestXDPSpoofedFlood` (`make chaos`).

## DNSSEC

Address answers depend on health, so the zone is not signed once and
forgotten. What does not depend on health (SOA, NS, DNSKEY, CDS, CDNSKEY,
CSYNC, the NSEC chain) is signed when the zone is loaded and again when a
signature must be refreshed or a key changes state. Each distinct address
RRset is signed once and cached, so signing follows health changes, not
the query rate. The exception is a domain with `affinity: client` and
`max_answers` above 1. It has as many RRsets as there are ways to choose the
answers, and a client that varies its EDNS Client Subnet can ask for a new one
with every query. Those are signed at query time, on the worker that got the
query. Workers read the signed data, and sign, with no lock
([measurements.md](measurements.md), section 3).

What is implemented.

- BIND key files (`K<zone>.+<alg>+<tag>.key` and `.private`), written by
  `gslbd -dnssec-keygen` and readable by BIND's tools.
- Key timing (RFC 7583), Publish, Activate, Inactive, Delete, and
  SyncPublish/SyncDelete for CDS/CDNSKEY. The state is a function of the
  file and the clock. A loop re-signs at the next key event or signature
  refresh, and at least once a minute.
- KSK signs DNSKEY, CDS and CDNSKEY. ZSK signs everything else. A key with
  the SEP flag is the KSK.
- NSEC (RFC 4034 §4, RFC 4035). NSEC3 is not implemented. Compact denial
  (RFC 9824) is not implemented. An NXNAME query is still FORMERR (the
  query rule in the table above). That query rule is not compact denial.
- CDS and CDNSKEY (RFC 7344) for the parent, including the RFC 8078 delete
  signal. RFC 9615 signal records can be published in another zone.
- CSYNC (RFC 7477) when configured, signed by the ZSK, so a parent may copy
  the NS set.
- Validators, `TestDNSSEC` and `TestDNSSECRollover` check answers with
  BIND's delv and Unbound, anchored at the DS a parent would hold.
  `TestFIPS` repeats algorithm 13 and 15 with the certified Go module and
  `GODEBUG=fips140=only`.

Not implemented, and not claimed.

- AXFR, IXFR and NOTIFY. Transfers are refused (EDE 21).
- DoQ (RFC 9250), and the other encrypted transports DoT, DoH and DoC.
- NSEC3.
- RFC 9824 compact denial. The NXNAME query rule is done. Compact answers
  are optional and separate.
- Parent-side DS updates. RFC 9975 and RFC 10026, and SAC126 and SAC136,
  bind the parent, registry, or registrar. This server publishes
  CDS/CDNSKEY. It does not write a parent's DS.
