// Package config loads and validates the gslbd YAML configuration.
//
// Everything that can be checked statically is checked here, so that the
// rest of the program can assume a valid configuration and a reload either
// applies completely or not at all.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BulzN/gslbd/internal/qos"
	"github.com/miekg/dns"

	"gopkg.in/yaml.v3"
)

// Config is the root of the configuration file.
type Config struct {
	Listen  Listen           `yaml:"listen"`
	DNS     DNS              `yaml:"dns"`
	Health  Health           `yaml:"health"`
	Zones   []Zone           `yaml:"zones"`
	Checks  map[string]Check `yaml:"checks"`
	Domains []Domain         `yaml:"domains"`
	Records []Record         `yaml:"records"`

	Telemetry Telemetry `yaml:"telemetry"`
	Dnstap    Dnstap    `yaml:"dnstap"`
	Anycast   Anycast   `yaml:"anycast"`
	RateLimit RateLimit `yaml:"rate_limit"`
	Lifecycle Lifecycle `yaml:"lifecycle"`
	XDP       XDP       `yaml:"xdp"`

	// Topology maps client networks to regions. The client is the EDNS
	// Client Subnet when the resolver sends one, else the resolver address.
	// The longest matching prefix wins, and only a client no prefix matches
	// is looked up in the GeoIP database.
	Topology map[string]Region `yaml:"topology"`
	GeoIP    GeoIP             `yaml:"geoip"`

	Prefixes   map[netip.Prefix]string `yaml:"-"` // parsed from Topology
	Countries  map[string]string       `yaml:"-"` // country code -> region, from Topology
	Continents map[string]string       `yaml:"-"` // continent code -> region, from Topology
}

// GeoIP is an MMDB database that maps client networks to the countries,
// continents and regions of Topology: MaxMind GeoIP2/GeoLite2, IPinfo, or
// one built from your own measurements whose records name a region. It is
// read at start and on every reload (SIGHUP after updating the file).
type GeoIP struct {
	Database string `yaml:"database"`
}

// Listen holds the addresses the daemon binds to. Changes need a restart.
type Listen struct {
	DNS   []string `yaml:"dns"`   // UDP and TCP, e.g. "192.0.2.53:53"
	Admin string   `yaml:"admin"` // metrics, status API, pprof
}

// DNS tunes the DNS server.
type DNS struct {
	MaxUDPSize int `yaml:"max_udp_size"`
	// MaxUDPNoCookie is the largest UDP response for a client without a valid
	// server cookie (RFC 7873), whose address may be forged. A larger one is
	// truncated, and a real client asks again over TCP. It bounds what one
	// spoofed query can reflect. 0: max_udp_size applies to everybody.
	MaxUDPNoCookie       int      `yaml:"max_udp_size_without_cookie"`
	MaxTCPConns          int      `yaml:"max_tcp_conns"`
	MaxTCPConnsPerSource int      `yaml:"max_tcp_conns_per_source"`
	TCPIdleTimeout       Duration `yaml:"tcp_idle_timeout"`
	NSID                 string   `yaml:"nsid"`                   // RFC 5001; empty: never sent
	CookieSecret         string   `yaml:"cookie_secret"`          // RFC 9018, 32 hex digits; empty: random
	CookieSecretPrevious string   `yaml:"cookie_secret_previous"` // accepted during rollover; empty: none
	// ShedAfter drops a UDP query that waited longer than this in the
	// kernel's socket buffer: its resolver has retried already, and
	// answering it would only deepen the backlog (CoDel's insight: control
	// the queue by sojourn time). 0 disables. Linux only.
	ShedAfter Duration `yaml:"shed_after"`
}

// Telemetry configures OTLP export. Logs always go to stderr in the
// OpenTelemetry log data model (collect them with the Collector's filelog
// receiver); metrics are also served in Prometheus text on the admin port.
type Telemetry struct {
	OTLPEndpoint   string   `yaml:"otlp_endpoint"` // e.g. http://localhost:4318; empty disables push
	ExportInterval Duration `yaml:"export_interval"`
}

// Dnstap sends every answered query, both messages as on the wire, to a
// dnstap collector over Frame Streams. Changes need a restart.
type Dnstap struct {
	// Address is the collector: an absolute path for a unix socket, else
	// host:port over TCP. Empty: off.
	Address string `yaml:"address"`
	// Identity is the dnstap identity field. Empty: not sent (RFC 5001 3.1's
	// advice for NSID, not to leak host names, applies here as well).
	Identity string `yaml:"identity"`
}

// Anycast puts a route to each prefix into a kernel routing table while
// gslbd is ready and its DNS self-check answers, for the host's BGP daemon
// to export, and takes them out otherwise. The routes go through a TUN
// device that dies with the process. Linux, CAP_NET_ADMIN and
// /dev/net/tun. Changes need a restart.
type Anycast struct {
	Prefixes []string `yaml:"prefixes"` // the DNS service addresses, e.g. 192.0.2.53/32
	Table    uint32   `yaml:"table"`    // default 100
	Interval Duration `yaml:"interval"` // self-check period, default 1s

	PrefixList []netip.Prefix `yaml:"-"` // parsed from Prefixes
}

// RateLimit is DNS Response Rate Limiting (BIND's RRL, SSAC SAC065):
// identical responses to one client network are limited, so the server
// cannot be used to reflect and amplify traffic at a spoofed victim. TCP
// queries and queries with a valid DNS cookie are never limited.
type RateLimit struct {
	ResponsesPerSecond float64  `yaml:"responses_per_second"` // per key; 0: off
	Window             Duration `yaml:"window"`               // debt cap after a flood
	Slip               *int     `yaml:"slip"`                 // every Nth limited response is TC=1; 0: drop all
	IPv4Prefix         int      `yaml:"ipv4_prefix"`
	IPv6Prefix         int      `yaml:"ipv6_prefix"`
	TableSize          int      `yaml:"table_size"` // keys tracked per DNS worker
	Exempt             []string `yaml:"exempt"`     // CIDRs never limited (monitoring)

	ExemptPrefixes []netip.Prefix `yaml:"-"`
}

// XDP is the in-kernel pre-filter: a per-source-network query budget, so a
// flood from a few networks costs gslbd little, and DNS cookie checks so that
// a flood from spoofed sources can be held to a budget while clients with
// valid cookies pass. It runs in the driver on an interface with native XDP
// and after the socket buffer is allocated on the others (veth, tunnels), so
// the saving is smaller there. Linux only. Needs CAP_BPF and CAP_NET_ADMIN,
// so it belongs on dedicated DNS nodes, not in a restricted Kubernetes pod.
// Requirements, sizing and limits: docs/xdp.md.
type XDP struct {
	Interface        string   `yaml:"interface"` // empty: off
	Mode             string   `yaml:"mode"`      // auto, native, generic
	QueriesPerSecond float64  `yaml:"queries_per_second"`
	Burst            Duration `yaml:"burst"`
	IPv4Prefix       int      `yaml:"ipv4_prefix"`
	IPv6Prefix       int      `yaml:"ipv6_prefix"`
	// TableSize is how many source networks are tracked. At the limit the
	// least recently used one is evicted, and an evicted network starts again
	// with a full burst, so eviction loosens the filter. Size it at twice the
	// networks active within the eviction window.
	TableSize int      `yaml:"table_size"`
	Exempt    []string `yaml:"exempt"`
	// UnverifiedPerCPU caps queries without a valid server cookie, per CPU
	// that receives packets. The total admitted is this rate times the number
	// of CPUs that receive such traffic: even over Q queues, set it to the
	// wanted total divided by Q. Uneven spread admits less than the total.
	// 0: no cap.
	UnverifiedPerCPU float64 `yaml:"unverified_queries_per_second_per_cpu"`
	// Bypass answers the queries that pass without the kernel's network
	// stack, over AF_XDP. The host's firewall and tcpdump do not see them.
	Bypass bool `yaml:"bypass"`

	ExemptPrefixes []netip.Prefix `yaml:"-"`
}

// maxBypassReply is an Ethernet MTU of 1500 without the IPv6 and UDP headers.
const maxBypassReply = 1500 - 40 - 8

// Lifecycle tunes process behaviour for orchestrators.
type Lifecycle struct {
	// ShutdownDelay keeps serving this long after SIGTERM while /readyz
	// already fails, so load balancers and Kubernetes endpoints stop
	// sending traffic before the sockets close.
	ShutdownDelay Duration `yaml:"shutdown_delay"`
	// WatchInterval polls the configuration file and reloads it when its
	// content changes (Kubernetes ConfigMap updates, which send no signal).
	// 0 disables.
	WatchInterval Duration `yaml:"watch_interval"`
	// PinsFile keeps the operator's backend pins (PUT /api/v1/pins) across
	// restarts and upgrades. Empty: pins live in memory and a restart
	// clears them. The directory must be writable by gslbd.
	PinsFile string `yaml:"pins_file"`
	// AdminToken is the shared secret a write to the admin port must
	// present. Empty refuses every write. GSLBD_ADMIN_TOKEN overrides it.
	AdminToken string `yaml:"admin_token"`
	// AdminName is the identity written to the override audit log. Empty:
	// "operator". The token itself is never logged.
	AdminName string `yaml:"admin_name"`
}

// Health tunes the health checker as a whole.
type Health struct {
	MaxInFlight int      `yaml:"max_in_flight"` // concurrent probes, all targets
	StartupWait Duration `yaml:"startup_wait"`  // max wait for the first probe round
	// Peers are other gslbd admin URLs. A checked backend is withdrawn only
	// when a strict majority of vantages (this process plus every peer,
	// silent peers abstaining) report it down. Empty: the local probe is
	// the only vote.
	Peers []string `yaml:"peers"`
	// ShareOverrides makes an override that an operator sets on one node hold
	// on all of them: every node takes over the newer overrides of its peers,
	// once a second. It needs the same admin token on every node, which proves
	// that an answer comes from one of them.
	ShareOverrides bool `yaml:"share_overrides"`
}

// Region is a set of client networks and, in order, the regions its clients
// fall back to when it has nothing healthy (gdnsd's datacenter lists).
type Region struct {
	Networks   []string `yaml:"networks"`
	Countries  []string `yaml:"countries"`  // ISO 3166-1 alpha-2, from geoip.database
	Continents []string `yaml:"continents"` // AF, AN, AS, EU, NA, OC or SA, from geoip.database
	Fallback   []string `yaml:"fallback"`
}

var continents = map[string]bool{"AF": true, "AN": true, "AS": true, "EU": true, "NA": true, "OC": true, "SA": true}

// Zone is a zone this server is authoritative for.
type Zone struct {
	Name       string   `yaml:"name"`
	TTL        uint32   `yaml:"ttl"` // TTL of the SOA and NS records
	NS         []string `yaml:"ns"`
	Hostmaster string   `yaml:"hostmaster"`
	Serial     uint32   `yaml:"serial"`
	Refresh    uint32   `yaml:"refresh"`
	Retry      uint32   `yaml:"retry"`
	Expire     uint32   `yaml:"expire"`
	Minimum    uint32   `yaml:"minimum"` // negative caching TTL cap (RFC 2308)

	DNSSEC *ZoneDNSSEC `yaml:"dnssec"` // nil: unsigned

	// ErrorReports is the agent domain of RFC 9567: resolvers that fail to
	// resolve or validate a name in this zone report it by asking for a name
	// below the agent domain. When that lies in a zone served here, this
	// server receives and counts the reports. Empty: none are asked for.
	ErrorReports string `yaml:"error_reports"`
}

// ZoneDNSSEC signs a zone online (RFC 4033-4035). Keys are BIND-format
// key pairs; their timing metadata drives rollovers (RFC 7583) and the
// CDS/CDNSKEY records parents use for DS automation (RFC 7344, 8078,
// 9615, 9975; BCP 246, RFC 10026).
type ZoneDNSSEC struct {
	Keys []string `yaml:"keys"` // path prefixes, without .key/.private
	// SignatureValidity is the RRSIG lifetime; SignatureRefresh how much of
	// it must remain before re-signing. Refresh must exceed every TTL in
	// the zone, so no cached record outlives its signature.
	SignatureValidity Duration `yaml:"signature_validity"` // default 336h (14 days)
	SignatureRefresh  Duration `yaml:"signature_refresh"`  // default 168h (7 days)
	InceptionOffset   Duration `yaml:"inception_offset"`   // inception set back for clock skew; default 1h
	DNSKEYTTL         uint32   `yaml:"dnskey_ttl"`         // default: the zone TTL
	// RemoveDS publishes the RFC 8078 delete signal (CDS 0 0 0 00): the
	// parent removes the DS RRset and the zone becomes insecure.
	RemoveDS bool `yaml:"remove_ds"`
	// CSYNC publishes a CSYNC record (RFC 7477) so a parent that supports it
	// keeps the delegation's NS set in step with the zone's (RFC 9975 asks
	// parents to check that every name server agrees).
	CSYNC bool `yaml:"csync"`
}

// Check is a named health check template referenced by domains.
type Check struct {
	Type     string   `yaml:"type"` // tcp, udp, http, https, dns
	Port     uint16   `yaml:"port"` // 0: use the backend port (dns: 53)
	Path     string   `yaml:"path"`
	Host     string   `yaml:"host"`   // Host header and TLS server name
	Expect   string   `yaml:"expect"` // status range, e.g. "200-299"
	Interval Duration `yaml:"interval"`
	// FastInterval is the gap between probes while a backend is changing
	// state: after the first probe against the current verdict, until the
	// run of fall (or rise) probes completes or breaks. HAProxy's fastinter.
	// Detection gets faster while a steady backend is probed as lazily as
	// before. 0: always Interval.
	FastInterval Duration `yaml:"fast_interval"`
	Timeout      Duration `yaml:"timeout"`
	// ExpectBody must appear in the first 4 KiB of the response (http and
	// https), for a health endpoint that answers 200 with a body saying it
	// is degraded. Empty: the status alone decides. For tcp and udp it must
	// appear in what the backend sends back, and for dns in the data of an
	// answer record (as dig prints it, "192.0.2.1").
	ExpectBody string `yaml:"expect_body"`
	// Send is written after connecting (tcp) or as the datagram (udp), for
	// a protocol where the client speaks first ("PING\r\n").
	Send string `yaml:"send"`
	// Query and QType are the question of a dns check: a record that must
	// exist, of type QType (default A).
	Query         string `yaml:"query"`
	QType         string `yaml:"qtype"`
	QTypeCode     uint16 `yaml:"-"` // parsed from QType
	Rise          int    `yaml:"rise"`
	Fall          int    `yaml:"fall"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify"`

	// Detector turns failed probes into a down verdict. "consecutive" (the
	// default) goes down after fall failures in a row, which finds a backend
	// that is dead and misses one that only drops part of its requests.
	// "cusum" is Page's CUSUM (internal/qos): it weighs every probe by how
	// much more likely it is under a failing backend than under a healthy
	// one, so it finds a backend that loses FailedLoss of its probes about as
	// fast as a dead one, and never mistakes a healthy one (HealthyLoss) more
	// often than FalseDownEvery. It replaces fall, which then must not be set.
	Detector       string   `yaml:"detector"`
	HealthyLoss    float64  `yaml:"healthy_loss"`     // cusum, loss of a healthy backend's probes, default 0.01
	FailedLoss     float64  `yaml:"failed_loss"`      // cusum, loss at which it must go down, default 0.25
	FalseDownEvery Duration `yaml:"false_down_every"` // cusum, wanted time between wrong downs, default 24h

	ExpectLo, ExpectHi int       `yaml:"-"` // parsed from Expect
	Cusum              qos.Cusum `yaml:"-"` // with the cusum detector, from the three fields above
	fallSet            bool      // fall was written in the file
}

// Domain is a GSLB name and the backends it answers with.
//
// There is no "policy" field. Priority and weight express every policy:
// round robin is equal weights, weighted is unequal weights, failover is
// distinct priorities (lowest healthy priority wins), and they combine.
// Backends with a region add geo steering: a client in a region is answered
// from that region while it has a healthy backend. Affinity "client" makes
// the choice sticky per client network (weighted rendezvous hashing).
type Domain struct {
	Name       string `yaml:"name"`
	TTL        uint32 `yaml:"ttl"`
	MaxAnswers int    `yaml:"max_answers"`
	OnAllDown  string `yaml:"on_all_down"` // fail_open (default) or servfail
	Affinity   string `yaml:"affinity"`    // "" (random) or "client" (sticky)
	// UpThreshold is the share of a group's weight that must be up for the
	// group to be preferred (gdnsd up_thresh). A region or priority below it
	// yields to the next one while that one is healthier, so the survivors
	// of a mostly-dead site are not handed all of its traffic. Default 0.5;
	// 0 disables.
	UpThreshold *float64 `yaml:"up_threshold"`
	// Rampup is slow start: after a backend comes up, its share of the
	// answers grows linearly from 0 to its full share over this long, and
	// the backends that are not ramping split the rest by weight (Vinyl's
	// shard director). Resolvers cache an answer for the TTL, so set it to
	// several TTLs, gslbd -check warns below three. 0 disables.
	Rampup Duration `yaml:"rampup"`
	// Warmup is the share of answers (0..0.5) given to the next priority
	// while the preferred one is healthy, so a standby site is warm when
	// it has to take over (Vinyl's warmup). 0 disables.
	Warmup   float64   `yaml:"warmup"`
	Check    string    `yaml:"check"` // name in checks; empty: no check
	Backends []Backend `yaml:"backends"`
}

// Backend is one address of a domain.
type Backend struct {
	Addr     string  `yaml:"addr"`
	Port     uint16  `yaml:"port"`
	Weight   *uint32 `yaml:"weight"` // default 1; 0 drains the backend
	Priority uint32  `yaml:"priority"`
	Region   string  `yaml:"region"` // a topology region; empty: none

	IP netip.Addr `yaml:"-"` // parsed from Addr
}

// Limits enforced by validation.
const (
	MaxAnswersLimit = 16
	maxWeight       = 1_000_000
)

// Duration is a time.Duration that unmarshals from strings such as "2s".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Load reads, validates and defaults the configuration file at path. A
// .cue file is evaluated as CUE; anything else is YAML. Both are checked
// against the embedded schema (schema.cue) first, then defaults and
// cross-references are applied in Go.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadSource(path, raw)
}

// LoadSource is Load for content already read; path selects the format
// and names positions in errors.
func LoadSource(path string, raw []byte) (*Config, error) {
	var err error
	if strings.HasSuffix(path, ".cue") {
		if raw, err = cueToYAML(path, raw); err != nil {
			return nil, err
		}
		return parse(raw)
	}
	if err := validateYAML(path, raw); err != nil {
		return nil, err
	}
	return parse(raw)
}

// Parse validates, decodes and defaults a YAML configuration document.
func Parse(raw []byte) (*Config, error) {
	if err := validateYAML("config.yaml", raw); err != nil {
		return nil, err
	}
	return parse(raw)
}

func parse(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true) // a typo in a key is an error, not a silent default
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	setDefault(&c.Listen.Admin, "127.0.0.1:9353")
	if len(c.Listen.DNS) == 0 {
		c.Listen.DNS = []string{":53"}
	}
	setDefault(&c.DNS.MaxUDPSize, 1232) // DNS flag day 2020
	setDefault(&c.DNS.MaxTCPConns, 1024)
	setDefault(&c.DNS.MaxTCPConnsPerSource, 25) // RFC 9210 4.5
	setDefault(&c.DNS.TCPIdleTimeout, Duration(10*time.Second))
	setDefault(&c.Health.MaxInFlight, 256)
	setDefault(&c.Health.StartupWait, Duration(5*time.Second))
	setDefault(&c.Telemetry.ExportInterval, Duration(10*time.Second))
	setDefault(&c.Anycast.Table, 100)
	setDefault(&c.Anycast.Interval, Duration(time.Second))
	setDefault(&c.DNS.ShedAfter, Duration(time.Second))
	if x := &c.XDP; x.Interface != "" {
		setDefault(&x.Mode, "auto")
		setDefault(&x.QueriesPerSecond, 1000)
		setDefault(&x.Burst, Duration(time.Second))
		setDefault(&x.IPv4Prefix, 24)
		setDefault(&x.IPv6Prefix, 56)
		setDefault(&x.TableSize, 262144)
	}
	if rl := &c.RateLimit; rl.ResponsesPerSecond > 0 {
		setDefault(&rl.Window, Duration(15*time.Second))
		setDefault(&rl.IPv4Prefix, 24)
		setDefault(&rl.IPv6Prefix, 56)
		setDefault(&rl.TableSize, 16384)
		if rl.Slip == nil {
			two := 2
			rl.Slip = &two
		}
	}

	serial := uint32(time.Now().Unix())
	for i := range c.Zones {
		z := &c.Zones[i]
		z.Name = canonical(z.Name)
		setDefault(&z.TTL, 3600)
		setDefault(&z.Hostmaster, "hostmaster."+z.Name)
		setDefault(&z.Serial, serial)
		setDefault(&z.Refresh, 3600)
		setDefault(&z.Retry, 600)
		setDefault(&z.Expire, 604800)
		setDefault(&z.Minimum, 60)
		z.Hostmaster = canonical(z.Hostmaster)
		z.ErrorReports = canonical(z.ErrorReports)
		for j := range z.NS {
			z.NS[j] = canonical(z.NS[j])
		}
		if d := z.DNSSEC; d != nil {
			setDefault(&d.SignatureValidity, Duration(14*24*time.Hour))
			setDefault(&d.SignatureRefresh, Duration(7*24*time.Hour))
			setDefault(&d.InceptionOffset, Duration(time.Hour))
			setDefault(&d.DNSKEYTTL, z.TTL)
		}
	}
	for name, ch := range c.Checks {
		setDefault(&ch.Expect, "200-399")
		setDefault(&ch.Interval, Duration(5*time.Second))
		setDefault(&ch.Timeout, Duration(2*time.Second))
		ch.fallSet = ch.Fall != 0
		setDefault(&ch.Detector, "consecutive")
		if ch.Detector == "cusum" {
			setDefault(&ch.HealthyLoss, 0.01)
			setDefault(&ch.FailedLoss, 0.25)
			setDefault(&ch.FalseDownEvery, Duration(24*time.Hour))
			// A backend that loses FailedLoss of its probes passes a run of
			// rise successes by luck with probability (1-FailedLoss)^rise. Ten
			// percent is the default risk, so it is not trusted back at once.
			if ch.Rise == 0 && ch.FailedLoss > 0 && ch.FailedLoss < 1 {
				ch.Rise = int(math.Ceil(math.Log(0.1) / math.Log(1-ch.FailedLoss)))
			}
		}
		setDefault(&ch.Rise, 2)
		setDefault(&ch.Fall, 3)
		switch ch.Type {
		case "http", "https":
			setDefault(&ch.Path, "/")
		case "dns":
			setDefault(&ch.Port, 53)
			setDefault(&ch.QType, "A")
		}
		c.Checks[name] = ch
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		d.Name = canonical(d.Name)
		setDefault(&d.TTL, 30)
		setDefault(&d.MaxAnswers, 1)
		setDefault(&d.OnAllDown, "fail_open")
		if d.UpThreshold == nil {
			half := 0.5
			d.UpThreshold = &half
		}
		for j := range d.Backends {
			if d.Backends[j].Weight == nil {
				one := uint32(1)
				d.Backends[j].Weight = &one
			}
		}
	}
	for i := range c.Records {
		r := &c.Records[i]
		r.Name = canonical(r.Name)
		setDefault(&r.TTL, 30)
	}
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	// RFC 9715 R3: UDP responses no larger than 1400 octets.
	if c.DNS.MaxUDPSize < 512 || c.DNS.MaxUDPSize > 1400 {
		fail("dns.max_udp_size %d: must be 512..1400 (RFC 9715)", c.DNS.MaxUDPSize)
	}
	if n := c.DNS.MaxUDPNoCookie; n != 0 && (n < 128 || n > c.DNS.MaxUDPSize) {
		fail("dns.max_udp_size_without_cookie %d: must be 0 (off) or 128 to max_udp_size, %d", n, c.DNS.MaxUDPSize)
	}
	for _, a := range c.Listen.DNS {
		host, _, err := net.SplitHostPort(a)
		if ip, perr := netip.ParseAddr(host); err == nil && perr == nil && ip.Is4In6() {
			fail("listen.dns %q: IPv4-embedded IPv6 addresses must not receive queries (RFC 10001 4.1)", a)
		}
	}
	if len(c.Zones) == 0 {
		fail("zones: at least one zone is required")
	}
	if c.DNS.CookieSecretPrevious != "" && c.DNS.CookieSecret == "" {
		fail("dns.cookie_secret_previous requires dns.cookie_secret (RFC 9018 §5)")
	}
	for _, p := range c.Health.Peers {
		if !strings.HasPrefix(p, "http://") && !strings.HasPrefix(p, "https://") {
			fail("health.peers %q: must be an http(s) URL", p)
		}
	}
	if c.Health.ShareOverrides && len(c.Health.Peers) == 0 {
		fail("health.share_overrides: needs health.peers")
	}
	if e := c.Telemetry.OTLPEndpoint; e != "" && !strings.HasPrefix(e, "http://") && !strings.HasPrefix(e, "https://") {
		fail("telemetry.otlp_endpoint %q: must be an http(s) URL", e)
	}
	for _, s := range c.Anycast.Prefixes {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
			fail("anycast.prefixes %q: %v", s, err)
		case p != p.Masked():
			fail("anycast.prefixes %q: host bits set (did you mean %s?)", s, p.Masked())
		default:
			c.Anycast.PrefixList = append(c.Anycast.PrefixList, p)
		}
	}
	if t := c.Anycast.Table; len(c.Anycast.Prefixes) > 0 && (t == 0 || t >= 253 && t <= 255) {
		fail("anycast.table %d: a routing table of its own, not 0, default (253), main (254) or local (255)", t)
	}
	if a := c.Dnstap.Address; a != "" && !strings.HasPrefix(a, "/") {
		if _, _, err := net.SplitHostPort(a); err != nil {
			fail("dnstap.address %q: an absolute unix socket path or host:port", a)
		}
	}
	if c.Telemetry.ExportInterval.D() < time.Second {
		fail("telemetry.export_interval: must be >= 1s")
	}
	if rl := &c.RateLimit; rl.ResponsesPerSecond > 0 {
		if rl.Window.D() < time.Second {
			fail("rate_limit.window: must be >= 1s")
		}
		for _, e := range rl.Exempt {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				fail("rate_limit.exempt %q: %v", e, err)
				continue
			}
			rl.ExemptPrefixes = append(rl.ExemptPrefixes, p.Masked())
		}
	}
	if x := &c.XDP; x.Interface != "" {
		for _, e := range x.Exempt {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				fail("xdp.exempt %q: %v", e, err)
				continue
			}
			x.ExemptPrefixes = append(x.ExemptPrefixes, p.Masked())
		}
		if _, err := c.DNSPorts(); err != nil {
			fail("xdp: %v", err)
		}
		if x.Bypass && c.DNS.MaxUDPSize > maxBypassReply {
			fail("xdp.bypass: dns.max_udp_size must be at most %d, a reply has to fit one Ethernet frame", maxBypassReply)
		}
	} else if x.Bypass {
		fail("xdp.bypass: needs xdp.interface")
	}
	if w := c.Lifecycle.WatchInterval.D(); w != 0 && w < 100*time.Millisecond {
		fail("lifecycle.watch_interval: 0 (off) or >= 100ms")
	}
	if err := c.parseTopology(); err != nil {
		errs = append(errs, err)
	}

	zones := map[string]bool{}
	for _, z := range c.Zones {
		if err := ValidName(z.Name); err != nil {
			fail("zone %q: %v", z.Name, err)
		}
		if zones[z.Name] {
			fail("zone %q: duplicate", z.Name)
		}
		zones[z.Name] = true
		if len(z.NS) == 0 {
			fail("zone %q: at least one ns is required", z.Name)
		}
		for _, ns := range append([]string{z.Hostmaster}, z.NS...) {
			if err := ValidName(ns); err != nil {
				fail("zone %q: name %q: %v", z.Name, ns, err)
			}
		}
		if d := z.DNSSEC; d != nil {
			if len(d.Keys) == 0 {
				fail("zone %q: dnssec.keys: at least one key", z.Name)
			}
			if d.SignatureRefresh >= d.SignatureValidity {
				fail("zone %q: dnssec.signature_refresh must be shorter than signature_validity", z.Name)
			}
			maxTTL := max(c.MaxTTL(&z), d.DNSKEYTTL)
			if time.Duration(d.SignatureRefresh) < 2*time.Duration(maxTTL)*time.Second {
				fail("zone %q: dnssec.signature_refresh %v must be at least twice the largest TTL in the zone (%d s), or resolvers may cache records past their signatures", z.Name, d.SignatureRefresh.D(), maxTTL)
			}
		}
	}

	for name, ch := range c.Checks {
		if err := c.validateCheck(name, &ch); err != nil {
			fail("check %q: %v", name, err)
		}
		c.Checks[name] = ch
	}

	seen := map[string]bool{}
	for i := range c.Domains {
		d := &c.Domains[i]
		if err := ValidName(d.Name); err != nil {
			fail("domain %q: %v", d.Name, err)
			continue
		}
		if seen[d.Name] {
			fail("domain %q: duplicate", d.Name)
		}
		seen[d.Name] = true
		if c.ZoneOf(d.Name) == "" {
			fail("domain %q: not inside any configured zone", d.Name)
		}
		if err := c.validateDomain(d); err != nil {
			fail("domain %q: %v", d.Name, err)
		}
	}
	c.validateRecords(seen, fail)
	c.validateErrorReports(seen, fail)
	return errors.Join(errs...)
}

// MaxTTL is the largest TTL of any data in the zone, keys not counted.
func (c *Config) MaxTTL(z *Zone) uint32 {
	m := max(z.TTL, z.Minimum)
	for i := range c.Domains {
		if d := &c.Domains[i]; c.ZoneOf(d.Name) == z.Name {
			m = max(m, d.TTL)
		}
	}
	for i := range c.Records {
		if r := &c.Records[i]; c.ZoneOf(r.Name) == z.Name {
			m = max(m, r.TTL)
		}
	}
	return m
}

func (c *Config) validateCheck(_ string, ch *Check) error {
	switch ch.Type {
	case "tcp", "udp", "http", "https", "dns":
	default:
		return fmt.Errorf("type %q: must be tcp, udp, http, https or dns", ch.Type)
	}
	if ch.Send != "" && ch.Type != "tcp" && ch.Type != "udp" {
		return errors.New("send needs a tcp or udp check")
	}
	if len(ch.Send) > 1024 {
		return errors.New("send is longer than 1024 bytes")
	}
	if (ch.Query != "" || ch.QType != "") != (ch.Type == "dns") {
		return errors.New("query and qtype belong to dns checks, and a dns check needs query")
	}
	if ch.Type == "dns" {
		if err := ValidName(canonical(ch.Query)); err != nil {
			return fmt.Errorf("query %q: %w", ch.Query, err)
		}
		ch.Query = dns.Fqdn(canonical(ch.Query))
		t, ok := dns.StringToType[strings.ToUpper(ch.QType)]
		if !ok {
			return fmt.Errorf("qtype %q: not a DNS record type", ch.QType)
		}
		ch.QTypeCode = t
	}
	if ch.Timeout <= 0 || ch.Interval <= 0 || ch.Timeout >= ch.Interval {
		return fmt.Errorf("need 0 < timeout (%v) < interval (%v)", ch.Timeout.D(), ch.Interval.D())
	}
	if ch.Rise < 1 || ch.Fall < 1 {
		return errors.New("rise and fall must be >= 1")
	}
	switch ch.Detector {
	case "consecutive":
		if ch.HealthyLoss != 0 || ch.FailedLoss != 0 || ch.FalseDownEvery != 0 {
			return errors.New("healthy_loss, failed_loss and false_down_every belong to detector: cusum")
		}
	case "cusum":
		if ch.fallSet {
			return errors.New("fall belongs to the consecutive detector, the cusum is set by healthy_loss, failed_loss and false_down_every")
		}
		if !(ch.HealthyLoss > 0 && ch.HealthyLoss < ch.FailedLoss && ch.FailedLoss < 1) {
			return fmt.Errorf("need 0 < healthy_loss (%v) < failed_loss (%v) < 1", ch.HealthyLoss, ch.FailedLoss)
		}
		if ch.FalseDownEvery.D() < 10*ch.Interval.D() {
			return fmt.Errorf("false_down_every (%v) must be at least ten intervals (%v)", ch.FalseDownEvery.D(), 10*ch.Interval.D())
		}
		ch.Cusum = qos.NewCusum(ch.HealthyLoss, ch.FailedLoss, float64(ch.FalseDownEvery)/float64(ch.Interval))
	default:
		return fmt.Errorf("detector %q: must be consecutive or cusum", ch.Detector)
	}
	if ch.FastInterval < 0 || ch.FastInterval > ch.Interval {
		return fmt.Errorf("fast_interval (%v) must be between 0 and interval (%v)", ch.FastInterval.D(), ch.Interval.D())
	}
	if len(ch.ExpectBody) > 1024 {
		return errors.New("expect_body is longer than 1024 bytes")
	}
	lo, hi, err := parseRange(ch.Expect)
	if err != nil {
		return fmt.Errorf("expect: %w", err)
	}
	ch.ExpectLo, ch.ExpectHi = lo, hi
	if ch.Path != "" && !strings.HasPrefix(ch.Path, "/") {
		return fmt.Errorf("path %q: must start with /", ch.Path)
	}
	return nil
}

func (c *Config) validateDomain(d *Domain) error {
	if d.MaxAnswers < 1 || d.MaxAnswers > MaxAnswersLimit {
		return fmt.Errorf("max_answers %d: must be 1..%d", d.MaxAnswers, MaxAnswersLimit)
	}
	if d.OnAllDown != "fail_open" && d.OnAllDown != "servfail" {
		return fmt.Errorf("on_all_down %q: must be fail_open or servfail", d.OnAllDown)
	}
	if t := *d.UpThreshold; t < 0 || t > 1 {
		return fmt.Errorf("up_threshold %v: must be 0..1", t)
	}
	if d.Warmup < 0 || d.Warmup > 0.5 {
		return fmt.Errorf("warmup %v: must be 0..0.5", d.Warmup)
	}
	if d.Rampup != 0 && (d.Rampup.D() < time.Millisecond || d.Rampup.D() > time.Hour) {
		return fmt.Errorf("rampup %v: must be 0 (off) or 1ms..1h", d.Rampup.D())
	}
	if d.Affinity != "" && d.Affinity != "client" {
		return fmt.Errorf("affinity %q: must be empty or client", d.Affinity)
	}
	var ch *Check
	if d.Check != "" {
		v, ok := c.Checks[d.Check]
		if !ok {
			return fmt.Errorf("check %q: not defined", d.Check)
		}
		ch = &v
	}
	if len(d.Backends) == 0 {
		return errors.New("at least one backend is required")
	}
	addrs := map[netip.Addr]bool{}
	for j := range d.Backends {
		b := &d.Backends[j]
		ip, err := netip.ParseAddr(b.Addr)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("backend %q: not an IP address", b.Addr)
		}
		b.IP = ip.Unmap()
		if addrs[b.IP] {
			return fmt.Errorf("backend %s: duplicate", b.IP)
		}
		addrs[b.IP] = true
		if *b.Weight > maxWeight {
			return fmt.Errorf("backend %s: weight %d > %d", b.IP, *b.Weight, maxWeight)
		}
		if _, ok := c.Topology[b.Region]; b.Region != "" && !ok {
			return fmt.Errorf("backend %s: region %q is not in topology", b.IP, b.Region)
		}
		if ch != nil && ch.Port == 0 && b.Port == 0 {
			return fmt.Errorf("backend %s: port is required by check %q", b.IP, d.Check)
		}
	}
	return nil
}

func (c *Config) parseTopology() error {
	c.Prefixes = map[netip.Prefix]string{}
	c.Countries, c.Continents = map[string]string{}, map[string]string{}
	if len(c.Topology) > 65535 {
		return errors.New("topology: more than 65535 regions")
	}
	for region, r := range c.Topology {
		if region == "" {
			return errors.New("topology: empty region name")
		}
		seen := map[string]bool{region: true}
		for _, fb := range r.Fallback {
			if _, ok := c.Topology[fb]; !ok {
				return fmt.Errorf("topology %q: fallback %q is not a region", region, fb)
			}
			if seen[fb] {
				return fmt.Errorf("topology %q: fallback %q listed twice or is the region itself", region, fb)
			}
			seen[fb] = true
		}
		for _, s := range r.Networks {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("topology %q: %w", region, err)
			}
			if p != p.Masked() {
				return fmt.Errorf("topology %q: %s has host bits set (did you mean %s?)", region, s, p.Masked())
			}
			if p.Addr().Is4In6() {
				return fmt.Errorf("topology %q: %s: write IPv4 prefixes in IPv4 form", region, s)
			}
			if other, dup := c.Prefixes[p]; dup {
				return fmt.Errorf("topology: %s is in both %q and %q", s, other, region)
			}
			c.Prefixes[p] = region
		}
		for _, cc := range r.Countries {
			cc = strings.ToUpper(cc)
			if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
				return fmt.Errorf("topology %q: country %q: an ISO 3166-1 alpha-2 code, such as DE", region, cc)
			}
			if other, dup := c.Countries[cc]; dup {
				return fmt.Errorf("topology: country %s is in both %q and %q", cc, other, region)
			}
			c.Countries[cc] = region
		}
		for _, cc := range r.Continents {
			cc = strings.ToUpper(cc)
			if !continents[cc] {
				return fmt.Errorf("topology %q: continent %q: one of AF, AN, AS, EU, NA, OC, SA", region, cc)
			}
			if other, dup := c.Continents[cc]; dup {
				return fmt.Errorf("topology: continent %s is in both %q and %q", cc, other, region)
			}
			c.Continents[cc] = region
		}
	}
	if (len(c.Countries) > 0 || len(c.Continents) > 0) && c.GeoIP.Database == "" {
		return errors.New("topology: countries and continents need geoip.database")
	}
	return nil
}

// CheckMath is the timing and error model of a health check, from its
// parameters and an assumed independent per-probe failure probability p of
// a healthy backend (packet loss, GC pause, ...).
// CheckMath are a check's quality-of-service metrics as a failure detector
// (Chen, Toueg and Aguilera, "On the quality of service of failure
// detectors", IEEE Trans. Computers 51(5):561-580, 2002).
type CheckMath struct {
	DetectWorst   time.Duration // T_D: dead backend -> marked down, worst case
	RecoverWorst  time.Duration // recovered backend -> marked up, worst case
	FalseDownProb float64       // per probe: p^fall
	FalseDownMTBF time.Duration // T_MR: healthy backend, mean time between false downs
	MistakeTime   time.Duration // T_M: mean time a healthy backend stays falsely down
}

// Math computes the model, assuming each probe of a healthy backend fails
// independently with probability p.
//
// The next probe starts an interval (+-10% jitter) after the previous one
// ends, and a probe of a hung backend ends at its timeout, so
// T_D = fall x (1.1 interval + timeout). Recovery waits at most for a
// failing probe in flight, then rise probes that succeed just inside their
// timeout: timeout + rise x (1.1 interval + timeout). Without the time of the
// probes themselves the bound is wrong for a backend that is far away: at
// 220 ms of round trip, recovery took up to 0.7 s longer (scripts/failover).
//
// Mistakes form a renewal process: a false down, then a stay down until rise
// successes in a row, then up again. internal/qos solves the chain of the
// detector and of the loss, so the same code gives the closed form of Chen,
// Toueg and Aguilera for independent loss (internal/sim checks the
// implementation against it, TestFailureDetectorQoS) and the exact answer for
// bursty loss, see Bursts. A k-of-n window (Vinyl's window/threshold) with the
// same detection delay d = n-k+1 is worse against a backend that is dead or
// healthy: about C(n,d) p^d per probe, against p^d for consecutive counts. A
// backend that is neither is what the cusum detector is for, see Gray.
func (ch Check) Math(p float64) CheckMath {
	iv := time.Duration(float64(ch.Interval) * 1.1)
	// Probes of a dead backend that a verdict takes: fall, or the number of
	// failures that fill the cusum from empty.
	fails := ch.Fall
	if ch.Detector == "cusum" {
		fails = (ch.Cusum.H + ch.Cusum.Fail - 1) / ch.Cusum.Fail
	}
	m := CheckMath{
		DetectWorst:   time.Duration(fails) * (iv + ch.Timeout.D()),
		RecoverWorst:  ch.Timeout.D() + time.Duration(ch.Rise)*(iv+ch.Timeout.D()),
		FalseDownProb: math.Pow(p, float64(fails)),
	}
	if ch.FastInterval > 0 {
		// The first probe of a run comes at the normal pace, the rest at
		// the fast one. The mistake times below keep the normal pace, so
		// with fast_interval they are estimates, not exact.
		fiv := time.Duration(float64(ch.FastInterval) * 1.1)
		m.DetectWorst = iv + ch.Timeout.D() + time.Duration(fails-1)*(fiv+ch.Timeout.D())
		m.RecoverWorst = ch.Timeout.D() + iv + time.Duration(ch.Rise-1)*fiv + time.Duration(ch.Rise)*ch.Timeout.D()
	}
	if p > 0 && p < 1 {
		m.FalseDownMTBF, m.MistakeTime = ch.mistakes(qos.Independent(p))
		if ch.Detector == "cusum" {
			m.FalseDownProb = 1 / ch.Cusum.ToAlarm(qos.Independent(p))
		}
	}
	return m
}

// mistakes returns the mean time between false downs and how long each lasts,
// for a healthy backend whose probes are lost as g, at the normal pace. A lost
// probe takes its timeout before the next interval starts, which makes a stay
// down longer. The time of a successful probe is not known here and not
// counted.
func (ch Check) mistakes(g qos.Gilbert) (between, lasts time.Duration) {
	up := g.ToFall(ch.Fall)
	if ch.Detector == "cusum" {
		up = ch.Cusum.ToAlarm(g)
	}
	down := g.ToRise(ch.Rise)
	return ch.pace(up+down, g.Loss()*(up+down)), ch.pace(down, g.LostToRise(ch.Rise))
}

// pace is the mean time that n probes take when lost of them time out.
func (ch Check) pace(n, lost float64) time.Duration {
	return time.Duration(min(float64(ch.Interval)*n+float64(ch.Timeout)*lost, float64(math.MaxInt64)))
}

// BurstRow is the time between false downs when the loss comes in bursts.
type BurstRow struct {
	Burst   float64       // mean run of failed probes
	Between time.Duration // mean time between false downs
	Lasts   time.Duration // mean time a falsely downed backend stays down
}

// Bursts is Math for loss that comes in bursts, which is how the loss of
// probes really behaves (Yajnik et al., INFOCOM 1999): a pause, a route flap
// or a full queue lasts longer than one probe interval. The mean loss is p, as
// in Math, and the rows have the mean burst lengths in probes that the caller
// asks for, after the independent case. For a backend that is healthy a burst
// is a transient outage: the longer one outlasts fall probes (or fills the
// cusum), the more often it is mistaken for a failure.
func (ch Check) Bursts(p float64, bursts ...float64) []BurstRow {
	rows := make([]BurstRow, 0, len(bursts)+1)
	for _, b := range append([]float64{1 / (1 - p)}, bursts...) {
		between, lasts := ch.mistakes(qos.NewGilbert(p, b))
		rows = append(rows, BurstRow{Burst: b, Between: between, Lasts: lasts})
	}
	return rows
}

// GrayRow is what the detector does with a backend that loses part of its
// probes, which is neither dead nor healthy.
type GrayRow struct {
	Loss   float64       // share of probes that fail
	Found  time.Duration // mean time until it is marked down, from a good start
	Served float64       // share of the time it is up and so answered, over many cycles
}

// Gray rates the detector against partial failure, with independent loss at
// each rate in losses. A detector that cannot see such a backend keeps it up,
// and a share of the clients answered with it fail.
func (ch Check) Gray(losses ...float64) []GrayRow {
	rows := make([]GrayRow, 0, len(losses))
	for _, q := range losses {
		g := qos.Independent(q)
		up := g.ToFall(ch.Fall)
		served := qos.DutyConsecutive(g, ch.Rise, ch.Fall)
		if ch.Detector == "cusum" {
			up = ch.Cusum.ToAlarm(g)
			served = ch.Cusum.Duty(g, ch.Rise)
		}
		rows = append(rows, GrayRow{Loss: q, Found: ch.pace(up, q*up), Served: served})
	}
	return rows
}

// ClientVisible is what a client of the domain sees in the worst case, which
// is more than what the health check says. A resolver keeps an answer for the
// TTL, so after a backend dies it can still hand out its address for the
// detection time plus the TTL. After a backend recovers it takes the recovery
// time, then rampup, then the TTL to reach its full share. ok is false for a
// domain with no health check, which never changes its answers by itself.
func (c *Config) ClientVisible(d *Domain, p float64) (gone, back time.Duration, ok bool) {
	ch, found := c.Checks[d.Check]
	if !found {
		return 0, 0, false
	}
	m, ttl := ch.Math(p), time.Duration(d.TTL)*time.Second
	return m.DetectWorst + ttl, m.RecoverWorst + d.Rampup.D() + ttl, true
}

// Advice lists settings that are valid but do not do what they seem to.
func (c *Config) Advice() []string {
	var out []string
	for i := range c.Zones {
		z := &c.Zones[i]
		for _, ns := range z.NS {
			if c.ZoneOf(ns) == "" {
				continue // named elsewhere, cannot be looked at here
			}
			var v4, v6 bool
			for j := range c.Domains {
				if c.Domains[j].Name != ns {
					continue
				}
				for _, b := range c.Domains[j].Backends {
					v4, v6 = v4 || b.IP.Is4(), v6 || !b.IP.Is4()
				}
			}
			switch {
			case !v4 && !v6:
				out = append(out, fmt.Sprintf("zone %s: name server %s lies in a zone served here, but no domain gives its addresses, so a resolver that asks for them learns that it does not exist.", z.Name, ns))
			case !v4 || !v6:
				out = append(out, fmt.Sprintf("zone %s: name server %s has addresses of one family only. RFC 10001 4.1 recommends both, so that resolvers with IPv4 or IPv6 alone can use it.", z.Name, ns))
			}
		}
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		if ttl := time.Duration(d.TTL) * time.Second; d.Rampup > 0 && d.Rampup.D() < 3*ttl {
			out = append(out, fmt.Sprintf("domain %s: rampup %v is under three TTLs (%v). A resolver keeps an answer for the TTL, so clients see the ramp as one step. Use at least %v.",
				d.Name, d.Rampup.D(), ttl, 3*ttl))
		}
	}
	return out
}

// DNSPorts returns the distinct ports of listen.dns (at most 4).
func (c *Config) DNSPorts() ([]uint16, error) {
	seen := map[uint16]bool{}
	var out []uint16
	for _, a := range c.Listen.DNS {
		_, p, err := net.SplitHostPort(a)
		if err != nil {
			return nil, fmt.Errorf("listen.dns %q: %w", a, err)
		}
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("listen.dns %q: the XDP filter needs explicit ports", a)
		}
		if !seen[uint16(n)] {
			seen[uint16(n)] = true
			out = append(out, uint16(n))
		}
	}
	if len(out) > 4 {
		return nil, errors.New("the XDP filter polices at most 4 distinct DNS ports")
	}
	return out, nil
}

// Digest identifies what this configuration answers: zones, domains, records,
// checks and topology, without what may differ between nodes that answer the
// same (listen addresses, peers, limits, serials and key files). Nodes with
// different digests give different answers, which RFC 10001 4.1 and every
// anycast setup rule out.
func (c *Config) Digest() string {
	zones := slices.Clone(c.Zones)
	for i := range zones {
		zones[i].Serial = 0
		if d := zones[i].DNSSEC; d != nil {
			signed := *d
			signed.Keys = nil
			zones[i].DNSSEC = &signed
		}
	}
	raw, err := json.Marshal([]any{zones, c.Domains, c.Records, c.Checks, c.Topology}) // map keys are sorted
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// ProbeConcurrency is the worst-case number of probes in flight, by
// Little's law: every target starts a probe each interval and, when its
// backend hangs, holds a slot for the full timeout, so L = sum over targets
// of timeout/interval. When it exceeds health.max_in_flight, probes queue,
// every target's effective interval stretches to targets*timeout/
// max_in_flight, and detection slows for healthy and broken backends alike.
func (c *Config) ProbeConcurrency() float64 {
	l := 0.0
	for _, d := range c.Domains {
		if d.Check == "" {
			continue
		}
		ch := c.Checks[d.Check]
		l += float64(len(d.Backends)) * float64(ch.Timeout) / float64(ch.Interval)
	}
	return l
}

// ZoneOf returns the longest configured zone containing name, or "".
func (c *Config) ZoneOf(name string) string {
	best := ""
	for _, z := range c.Zones {
		if (name == z.Name || strings.HasSuffix(name, "."+z.Name)) && len(z.Name) > len(best) {
			best = z.Name
		}
	}
	return best
}

// canonical returns name lower-cased without a trailing dot.
func canonical(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// ValidName checks a canonical domain name (lower case, no trailing dot).
func ValidName(name string) error {
	if name == "" || len(name) > 253 {
		return errors.New("length must be 1..253")
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("label %q: length must be 1..63", label)
		}
		for _, r := range label {
			if !nameChar(r) {
				return fmt.Errorf("label %q: invalid character %q", label, r)
			}
		}
	}
	return nil
}

func nameChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_'
}

func parseRange(s string) (lo, hi int, err error) {
	a, b, found := strings.Cut(s, "-")
	if !found {
		b = a
	}
	if lo, err = strconv.Atoi(strings.TrimSpace(a)); err != nil {
		return 0, 0, err
	}
	if hi, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
		return 0, 0, err
	}
	if lo < 100 || hi > 599 || lo > hi {
		return 0, 0, fmt.Errorf("%q: need 100 <= lo <= hi <= 599", s)
	}
	return lo, hi, nil
}

func setDefault[T comparable](p *T, v T) {
	var zero T
	if *p == zero {
		*p = v
	}
}
