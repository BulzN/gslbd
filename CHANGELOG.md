# Changelog

What each release changes for a person who runs it. Security changes come first
and say who is affected. A release cannot be built without its section here
(`scripts/changes.sh`), and the section becomes the release notes.

## 0.4.0 (2026-12-27)

### Security

- **Anyone could make replies to other clients disappear.** A query with source
  port 0 has a reply that cannot be sent. The server gave up on the other
  replies of the same batch too, up to 63 of them. With such queries mixed in,
  v0.3.0 answered 21 of 200 good ones in the test. Affected: v0.1.0 to v0.3.0
  on Linux, with any configuration. There is no setting that avoids it. A packet
  filter that drops UDP from port 0 does.
  [GHSA-h5rh-3j6f-ffgv](https://github.com/BulzN/gslbd/security/advisories/GHSA-h5rh-3j6f-ffgv)
- **One client could stop a signed zone.** Signing held one lock for each zone.
  With DNSSEC, `affinity: client` and `max_answers` above 1, a client that varies
  its EDNS Client Subnet asks for a new signature with every query. On 4 cores,
  40,000 such queries per second made half of all other queries fail. Affected: v0.1.0
  to v0.3.0 with those three settings together. Without upgrading, set
  `max_answers: 1` or remove `affinity`. Now nothing is locked, and queries that
  need a new signature wait in a line of their own, behind everybody else.
  [GHSA-7535-jw5v-6284](https://github.com/BulzN/gslbd/security/advisories/GHSA-7535-jw5v-6284)
- Releases are signed with Sigstore and carry SLSA provenance, and the image
  and tarballs hold the licenses of everything in the binary.

### Added

- `records`: SRV, NAPTR, HTTPS, SVCB, CAA, TXT, TLSA and any other plain data. A
  record that leads to a domain with no healthy backend is left out.
- `health.share_overrides`: an override set on one node holds on all of them.
- `error_reports`: DNS error reporting (RFC 9567), as the zone that names an
  agent and as the agent.
- OpenMetrics on `/metrics`, `gslb_config_info` to find nodes that differ, and
  more reasons in `gslb_dns_dropped_total` (`send_error`, `signing`).

### Changed

- The Linux packet path keeps a packet on the CPU that received it, and a thread
  with nothing to do helps one that is behind. On loopback that is 12% to 44% more
  queries per second. It has not been measured on a network card.
- A signed zone whose keys have ended keeps using its address signatures while they are
  valid. Before, every answer was then signed anew.
- `SIGHUP` or `SIGTERM` in the moment after the first answer is handled in order. Before,
  either of them ended the process at once.
- `-check` counts the probe timeout in the time to fail over.
- The compiled XDP programs are no longer in the repository. Run `make bpf` before
  `go build` if you use the XDP filter. The image and the tarballs have it.

### Before going back to 0.3.0

With `share_overrides`, delete `lifecycle.pins_file` first. Older versions cannot read it.

## 0.3.0 (2026-12-27)

### Security

- Changes through the admin API and the operator page need a token
  (`lifecycle.admin_token`), on top of coming from loopback. Before, every local
  user of the host could change them. **Without a token no change is accepted**, so set one
  before upgrading if you use overrides.

### Added

- `PUT /api/v1/reports/<address>`: health from outside the process, as a capacity
  from 0 to 100% with a time limit.
- `gslbd -geoip <address>` prints the region an address is steered to, and why.
- `dns.max_udp_size_without_cookie` limits what a forged query can reflect. Off
  by default.
- `was_state` and `was_weight` refuse an override that was changed in between.

### Fixed

- With `max_answers` above 1, uneven weights and no affinity, equal backends got
  very different shares of the answers. Affected: v0.1.0 and v0.2.0.
- The XDP filter says why a network card refuses it, and what to change.

## 0.2.0 (2026-12-22)

### Added

- The operator page, on the admin address, without JavaScript.
- Anycast: routes that the host's BIRD or FRR exports, withdrawn when gslbd stops
  answering.
- GeoIP databases (MMDB) for `topology`.
- dnstap export of the query log.
- `udp` and `dns` health checks, and `send` and `expect_body` for `tcp`.
- Overrides `down` and `weight`.

### Fixed

- With `health.peers` and more than about 2,300 backends, reading a peer always
  failed, and then no backend could be withdrawn. Affected: v0.1.0.
- Two probes of one address on different ports counted as one vote. Affected: v0.1.0.

## 0.1.0 (2026-12-18)

The first public release: weighted, geographic and client-affine answers from
health-checked backends, DNSSEC with online signing, DNS cookies, response rate
limiting, an XDP flood filter, a quorum of health vantage points, OpenTelemetry
metrics, and upgrades without a lost query.
