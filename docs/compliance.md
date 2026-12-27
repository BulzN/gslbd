# Standards compliance

An authoritative server is easy to describe and easy to get slightly
wrong. The table below is the record of what this one does, set against
the RFC that asks for it. A row marked Done has a test, because a sentence
in a README is not evidence. A row marked anything else is unfinished, or
it does not apply to a server with no delegations and no zone transfers.

The RFC text came from rfc-editor.org, and the status and update relations
from its index. IANA registries were checked on 2026-11-18. The DNS and
DNSSEC subject indexes were read again on 2026-12-25 for authoritative
server requirements published after that check. RFCs that bind a resolver,
a registrar, or a parent are marked N/A.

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
| 2182 (BCP 16), 10001 (BCP 91) §4.1 | ≥2 name servers on different networks. ≥2 reachable over IPv4 and ≥2 over IPv6 | Partial, `-check` warns below 2 NS. Address families are a deployment property | `TestDeploymentGuidance` |
| 10001 §4.1 | Don't receive queries on IPv4-embedded IPv6 addresses | Done (listen addresses rejected) | `TestValidation` |
| 2308, 8020 | SOA in NXDOMAIN/NODATA with TTL = min(TTL, MINIMUM). Empty non-terminals are NODATA | Done | `TestNegativeAnswers`, `TestDNSProtocol` |
| 3597 | Unknown types handled transparently (NODATA at existing names) | Done | `TestRFCCompliance` |
| 4343, 5452 | Case-insensitive match. Case preserved (0x20) | Done | `TestAddressAnswerEchoesCase` |
| 6891 | OPT only if the query had one. BADVERS. Ignore unknown options and flags. FORMERR keeps the OPT. Sizes below 512 count as 512 | Done | `TestRFCCompliance` 8.2–8.5, `TestECSScope` |
| 7871 | ECS, FORMERR on bad fields. Echo FAMILY/SOURCE/ADDRESS. SCOPE equal to source when the answer depends on it, 0 on negative answers | Done | `TestECSScope`, `TestRFCCompliance` |
| 7873 + 9018 | Cookies, SipHash-2-4 server cookie. 1 h validity, 5 min skew, renewal after 30 min. FORMERR on bad length. QDCOUNT=0 cookie queries. Configurable secret shared across anycast. Previous secret accepted during rollover (§5) | Done (never enforced by default. No BADCOOKIE outside §5.4). `dns.max_udp_size_without_cookie` truncates larger UDP answers to clients without a valid cookie. The XDP filter holds the current and the previous secret as well, so a rotation does not turn every client into an unproven one in the kernel | `TestRFC9018Vectors` (all appendix vectors), `TestCookies`, `TestRFCCompliance`, `TestPreviousSecret`, `TestXDPCookieRotation`, `TestUDPLimitWithoutCookie`, `TestUDPSizeWithoutCookie` |
| 8482 | Minimal ANY | Done (address records only) | unit tests |
| 8906 (BCP 231) | Answer everything correctly, the §8 probes | Done | `TestRFCCompliance` |
| 8914 | Extended DNS Errors, 20 for REFUSED outside the zones. 21 for transfers, non-IN classes and opcodes. 0 with text for "no healthy backend". Dropped first when space is short | Done | `TestEDE`, `TestRFCCompliance` |
| 5001 | NSID only when asked. Empty by default (no host names leaked) | Done | `TestNSIDAndKeepalive`, `TestRFCCompliance` |
| 9619 | QDCOUNT > 1 → FORMERR. QDCOUNT 0 is not malformed | Done | `TestRFCCompliance` |
| 9824 §3.5 | An explicit NXNAME query → FORMERR plus EDE 30 | Done | `TestEDE` |
| 9715 | No IPv6 fragmentation. DF without trusting PMTU updates (`IP_PMTUDISC_OMIT`). Responses ≤ 1400 | Done (1232 default, 1400 maximum) | `TestSocketOptions`, `TestValidation` |
| 9460 | Additional A/AAAA for in-zone SVCB targets | N/A (no SVCB served) | none |
| 9471 | Glue in referrals | N/A (no delegations) | none |
| 9364 (BCP 237), 9904, 9905, 9906 | DNSSEC, sign with algorithm 13 or 15. Never RSASHA1. Never ECC-GOST | Done (NSEC, not NSEC3). Algorithms 13 and 15 are validated under `GODEBUG=fips140=only`. The loader also accepts 8 (RSASHA256) and 14 (ECDSAP384SHA384). RSASHA1 and GOST are rejected | `TestDNSSEC`, `TestDNSSECRollover`, `TestFIPS`, `internal/dnssec` |
| 1995, 1996, 5936 | IXFR, NOTIFY, AXFR | N/A as a transfer service. Transfers are refused (EDE 21). A health-dependent zone must not be copied to a secondary | `TestEDE` |
| 8945 | TSIG | N/A while transfers stay refused | none |
| 9103 | Zone transfer over TLS | N/A while transfers stay refused | none |
| 2136 | Dynamic update | N/A. The configuration file is the source of truth | none |
| 8976, 9432 | ZONEMD and catalog zones | N/A. This server is not a fleet of secondaries | none |
| 4592, 6672 | Wildcards and DNAME | N/A. Configuration names cannot contain `*`, and DNAME is not served. NSEC proofs already deny as if no wildcard exists | `internal/dnssec` |
| 2782, 3403 | SRV and NAPTR as steered types | N/A. The selector picks IP addresses for A and AAAA | none |
| 9460 as a served type, 9848 | SVCB, HTTPS, and ECH in those records | N/A. Those types are not served. Additional A/AAAA for in-zone SVCB targets stays N/A above | none |
| 5155, 9276 | NSEC3 and its parameter guidance | Optional, not done. This zone is small, signed online, and uses NSEC | none |
| 9824 compact denial | NODATA plus a minimally covering NSEC for a nonexistent name | Optional, not done. The NXNAME query rule in the row above is done. Compact answers are a separate, optional denial method | none |
| 9250, 9539 | DoQ. Opportunistic encrypted transport to authoritative servers | Optional, not done | none |
| 7858, 8484, 9953 | DoT, DoH, DoC | Optional, not done. Same refusal as DoQ. Port 53 over UDP and TCP is the service | none |
| 9859 | Generalized notifications, NOTIFY(CDS), DSYNC | Optional, not done. The parent can poll CDS. No new RR type and no notify sender | none |
| 9975, 10026 (BCP 246) | Parent-side CDS/CDNSKEY and CSYNC consistency, and DS automation | N/A. Those duties belong to the parent, registry, or registrar. This server publishes CDS, CDNSKEY, and CSYNC | `TestDNSSEC` |
| 8198, 8767, 9156, 9609 | Aggressive NSEC cache, serve-stale, QNAME minimisation, resolver priming | N/A. This process is not a resolver | none |
| 9803, 10037 | EPP and RDAP mappings for DNS TTLs | N/A. Registrar protocols | none |
| 10023 | `_for-sale` TXT convention | N/A. TXT is not served | none |
| 9886 | DRIP entity tags in DNS | N/A. Not this product | none |
| 9567 | DNS error reporting | Optional, not done | none |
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
the query rate. Workers read the signed data with no lock.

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
- NAPTR and SRV as steered record types.
- NSEC3.
- RFC 9824 compact denial. The NXNAME query rule is done. Compact answers
  are optional and separate.
- Parent-side DS updates. RFC 9975 and RFC 10026, and SAC126 and SAC136,
  bind the parent, registry, or registrar. This server publishes
  CDS/CDNSKEY. It does not write a parent's DS.
