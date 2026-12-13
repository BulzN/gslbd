// Package config loads and validates the gslbd YAML configuration.
//
// Everything that can be checked statically is checked here, so that the
// rest of the program can assume a valid configuration and a reload either
// applies completely or not at all.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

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

	Telemetry Telemetry `yaml:"telemetry"`
	RateLimit RateLimit `yaml:"rate_limit"`
	Lifecycle Lifecycle `yaml:"lifecycle"`
	XDP       XDP       `yaml:"xdp"`

	// Topology maps client networks to regions. The client is the EDNS
	// Client Subnet when the resolver sends one, else the resolver address.
	// The longest matching prefix wins.
	Topology map[string]Region `yaml:"topology"`

	Prefixes map[netip.Prefix]string `yaml:"-"` // parsed from Topology
}

// Listen holds the addresses the daemon binds to. Changes need a restart.
type Listen struct {
	DNS   []string `yaml:"dns"`   // UDP and TCP, e.g. "192.0.2.53:53"
	Admin string   `yaml:"admin"` // metrics, status API, pprof
}

// DNS tunes the DNS server.
type DNS struct {
	MaxUDPSize           int      `yaml:"max_udp_size"`
	MaxTCPConns          int      `yaml:"max_tcp_conns"`
	MaxTCPConnsPerSource int      `yaml:"max_tcp_conns_per_source"`
	TCPIdleTimeout       Duration `yaml:"tcp_idle_timeout"`
	NSID                 string   `yaml:"nsid"`          // RFC 5001; empty: never sent
	CookieSecret         string   `yaml:"cookie_secret"` // RFC 9018, 32 hex digits; empty: random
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

// XDP is the in-kernel pre-filter: a per-source-network query budget
// enforced in the network driver, so a flood from a few networks costs
// gslbd nothing, and DNS cookie checks so that a flood from spoofed sources
// can be held to a budget while clients with valid cookies pass. Linux
// only; needs CAP_BPF and CAP_NET_ADMIN, so it belongs on dedicated DNS
// nodes, not in a restricted Kubernetes pod.
type XDP struct {
	Interface        string   `yaml:"interface"` // empty: off
	Mode             string   `yaml:"mode"`      // auto, native, generic
	QueriesPerSecond float64  `yaml:"queries_per_second"`
	Burst            Duration `yaml:"burst"`
	IPv4Prefix       int      `yaml:"ipv4_prefix"`
	IPv6Prefix       int      `yaml:"ipv6_prefix"`
	TableSize        int      `yaml:"table_size"`
	Exempt           []string `yaml:"exempt"`
	// UnverifiedPerCPU caps queries without a valid server cookie, per CPU
	// that receives packets (total: at most this times the number of
	// receive queues); 0: no cap.
	UnverifiedPerCPU float64 `yaml:"unverified_queries_per_second_per_cpu"`

	ExemptPrefixes []netip.Prefix `yaml:"-"`
}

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
}

// Health tunes the health checker as a whole.
type Health struct {
	MaxInFlight int      `yaml:"max_in_flight"` // concurrent probes, all targets
	StartupWait Duration `yaml:"startup_wait"`  // max wait for the first probe round
}

// Region is a set of client networks and, in order, the regions its clients
// fall back to when it has nothing healthy (gdnsd's datacenter lists).
type Region struct {
	Networks []string `yaml:"networks"`
	Fallback []string `yaml:"fallback"`
}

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
	Type          string   `yaml:"type"` // tcp, http, https
	Port          uint16   `yaml:"port"` // 0: use the backend port
	Path          string   `yaml:"path"`
	Host          string   `yaml:"host"`   // Host header and TLS server name
	Expect        string   `yaml:"expect"` // status range, e.g. "200-299"
	Interval      Duration `yaml:"interval"`
	Timeout       Duration `yaml:"timeout"`
	Rise          int      `yaml:"rise"`
	Fall          int      `yaml:"fall"`
	TLSSkipVerify bool     `yaml:"tls_skip_verify"`

	ExpectLo, ExpectHi int `yaml:"-"` // parsed from Expect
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
	// Rampup is slow start: after a backend comes up, its weight grows
	// linearly from 1 to its configured weight over this long (Vinyl's
	// shard director). 0 disables.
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
		setDefault(&ch.Rise, 2)
		setDefault(&ch.Fall, 3)
		if ch.Type == "http" || ch.Type == "https" {
			setDefault(&ch.Path, "/")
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
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	// RFC 9715 R3: UDP responses no larger than 1400 octets.
	if c.DNS.MaxUDPSize < 512 || c.DNS.MaxUDPSize > 1400 {
		fail("dns.max_udp_size %d: must be 512..1400 (RFC 9715)", c.DNS.MaxUDPSize)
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
	if e := c.Telemetry.OTLPEndpoint; e != "" && !strings.HasPrefix(e, "http://") && !strings.HasPrefix(e, "https://") {
		fail("telemetry.otlp_endpoint %q: must be an http(s) URL", e)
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
			maxTTL := max(z.TTL, d.DNSKEYTTL, z.Minimum)
			for _, dm := range c.Domains {
				if c.ZoneOf(canonical(dm.Name)) == z.Name {
					maxTTL = max(maxTTL, dm.TTL)
				}
			}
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
	return errors.Join(errs...)
}

func (c *Config) validateCheck(_ string, ch *Check) error {
	switch ch.Type {
	case "tcp", "http", "https":
	default:
		return fmt.Errorf("type %q: must be tcp, http or https", ch.Type)
	}
	if ch.Timeout <= 0 || ch.Interval <= 0 || ch.Timeout >= ch.Interval {
		return fmt.Errorf("need 0 < timeout (%v) < interval (%v)", ch.Timeout.D(), ch.Interval.D())
	}
	if ch.Rise < 1 || ch.Fall < 1 {
		return errors.New("rise and fall must be >= 1")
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
// failing probe in flight, then rise probes: timeout + rise x 1.1 interval.
//
// Mistakes form a renewal process. The expected number of trials until a
// run of k events of probability q is (q^-k - 1)/(1 - q); up -> down needs
// fall failures (q = p), down -> up rise successes (q = 1 - p), so
// T_MR = interval x [(p^-fall - 1)/(1-p) + ((1-p)^-rise - 1)/p] and
// T_M  = interval x ((1-p)^-rise - 1)/p. internal/sim checks the
// implementation against T_MR (TestFailureDetectorQoS). A k-of-n window
// (Vinyl's window/threshold) with the same detection delay d = n-k+1 is
// worse: about C(n,d) p^d per probe. Consecutive counts win at equal delay.
func (ch Check) Math(p float64) CheckMath {
	iv := time.Duration(float64(ch.Interval) * 1.1)
	f, r := float64(ch.Fall), float64(ch.Rise)
	m := CheckMath{
		DetectWorst:   time.Duration(ch.Fall) * (iv + ch.Timeout.D()),
		RecoverWorst:  ch.Timeout.D() + time.Duration(ch.Rise)*iv,
		FalseDownProb: math.Pow(p, f),
	}
	if p > 0 && p < 1 {
		down := (math.Pow(1-p, -r) - 1) / p
		cycle := (math.Pow(p, -f)-1)/(1-p) + down
		m.FalseDownMTBF = time.Duration(min(float64(ch.Interval)*cycle, float64(math.MaxInt64)))
		m.MistakeTime = time.Duration(float64(ch.Interval) * down)
	}
	return m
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
