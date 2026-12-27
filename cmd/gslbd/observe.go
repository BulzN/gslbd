package main

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnsserver"
	"github.com/BulzN/gslbd/internal/state"
	"github.com/BulzN/gslbd/internal/telemetry"
	"github.com/BulzN/gslbd/internal/xdpfilter"
)

// releaseVersion is set with -X by the release build. Empty for a
// development build, which then reports the module version or a short
// commit.
var releaseVersion string

// resource is the OpenTelemetry resource of this process.
func resource() []telemetry.Attr {
	version := releaseVersion
	if version == "" {
		version = "devel"
		if bi, ok := debug.ReadBuildInfo(); ok {
			if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
				version = bi.Main.Version
			} else {
				for _, s := range bi.Settings {
					if s.Key == "vcs.revision" && len(s.Value) >= 12 {
						version = s.Value[:12]
						break
					}
				}
			}
		}
	}
	host, _ := os.Hostname()
	return []telemetry.Attr{
		{Key: "service.name", Value: "gslbd"},
		{Key: "service.version", Value: version},
		{Key: "service.instance.id", Value: host + ":" + strconv.Itoa(os.Getpid())},
		{Key: "host.name", Value: host},
	}
}

// serviceVersion returns the service.version of a resource.
func serviceVersion(res []telemetry.Attr) string {
	for _, a := range res {
		if a.Key == "service.version" {
			return a.Value
		}
	}
	return "devel"
}

// dnsSelfCheck returns the liveness check: an SOA query for the first zone
// to every bound DNS address, answered within the deadline. It exercises
// the real sockets and readers, so a wedged data path fails /healthz.
func dnsSelfCheck(dns *dnsserver.Server, cfg *config.Config) func(context.Context) error {
	name := state.WireName(cfg.Zones[0].Name)
	return func(ctx context.Context) error {
		for _, a := range dns.Addrs() {
			ap, err := netip.ParseAddrPort(a.String())
			if err != nil {
				return err
			}
			if ap.Addr().IsUnspecified() {
				ap = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ap.Port())
			}
			if err := queryOnce(ctx, ap, name); err != nil {
				return fmt.Errorf("%s: %w", ap, err)
			}
		}
		return nil
	}
}

func queryOnce(ctx context.Context, to netip.AddrPort, name []byte) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", to.String())
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	id := uint16(rand.Uint32()) //nolint:gosec // query ID, not a secret
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	q = append(q, name...)
	q = append(q, 0, 6, 0, 1) // SOA IN
	if _, err := c.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || binary.BigEndian.Uint16(buf) != id || buf[2]&0x80 == 0 || buf[3]&0xf != 0 {
		return errors.New("bad answer")
	}
	return nil
}

// cookieSecrets are the secrets the DNS server runs with. They are fixed at
// start (a rotation takes effect on restart or upgrade), and the kernel
// filter is given these same values, never the reloaded configuration's, so
// the two always agree on which cookies are valid.
type cookieSecrets struct {
	cur, prev [16]byte
	hasPrev   bool
}

// xdpConfig maps the configuration onto the XDP filter's settings, with the
// cookie secrets the DNS server runs with, so the kernel accepts exactly the
// cookies gslbd issues (and, during a rotation, the previous ones too).
func xdpConfig(cfg *config.Config, sec *cookieSecrets) xdpfilter.Config {
	ports, _ := cfg.DNSPorts() // validated at load
	x := cfg.XDP
	var listen []netip.AddrPort
	for _, l := range cfg.Listen.DNS {
		if a, err := net.ResolveUDPAddr("udp", l); err == nil {
			ip, _ := netip.AddrFromSlice(a.IP) // none: every address
			if !ip.IsValid() {
				ip = netip.IPv6Unspecified()
			}
			listen = append(listen, netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))) //nolint:gosec // a port
		}
	}
	return xdpfilter.Config{
		Interface: x.Interface, Mode: x.Mode, QueriesPerSecond: x.QueriesPerSecond, Burst: x.Burst.D(),
		V4Bits: x.IPv4Prefix, V6Bits: x.IPv6Prefix, Entries: x.TableSize, Exempt: x.ExemptPrefixes, Ports: ports,
		Cookies: true, Secret: sec.cur, PrevSecret: sec.prev, HasPrev: sec.hasPrev, UnverifiedPerCPU: x.UnverifiedPerCPU,
		Bypass: x.Bypass, Listen: listen,
	}
}

// attachXDP starts the filter and, if wanted, the way around the kernel's
// network stack for the queries that pass it. When only the second fails, the
// filter stays.
func (d *daemon) attachXDP(c xdpfilter.Config, dns *dnsserver.Server) error {
	f, err := xdpfilter.Attach(c)
	if err != nil {
		return err
	}
	d.xdp.Store(f)
	d.log.Info("xdp pre-filter attached", "interface", c.Interface, "mode", c.Mode,
		"queries_per_second_per_network", c.QueriesPerSecond,
		"unverified_queries_per_second_per_cpu", c.UnverifiedPerCPU, "fragment_aware", f.Frags())
	if c.Bypass {
		zeroCopy := false
		ifindex, queues, err := f.Queues()
		if err == nil {
			zeroCopy, err = dns.StartBypass(ifindex, queues, c.Mode == "generic", f.SetSocket)
		}
		if err != nil {
			f.NoSockets()
			dns.StopBypass()
			return fmt.Errorf("bypass: %w", err)
		}
		d.log.Info("xdp bypass on: the firewall and tcpdump of this host do not see the queries it takes", "interface", c.Interface, "queues", queues, "zero_copy", zeroCopy)
	}
	return nil
}

// detachXDP stops both. The process before this one may have the program too,
// and then it stays attached, so it has to forget the sockets first.
func (d *daemon) detachXDP(dns *dnsserver.Server) {
	if f := d.xdp.Swap(nil); f != nil {
		f.NoSockets()
		dns.StopBypass()
		_ = f.Close()
	}
}

// cookieSecret decodes dns.cookie_secret (32 hex digits) or draws a random
// one.
func cookieSecret(s string, dst *[16]byte) error {
	if s == "" {
		_, err := crand.Read(dst[:])
		return err
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return errors.New("dns.cookie_secret: need 32 hex digits")
	}
	copy(dst[:], b)
	return nil
}

// printSteer says where a client address is steered, by the lookup the query
// path uses. For a resolver that sends EDNS Client Subnet that is the address
// in the option, for the others it is the resolver's own.
func printSteer(w io.Writer, cfg *config.Config, addr string) error {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("-geoip: %w", err)
	}
	region, by, fallback, err := state.Steer(cfg, a)
	if err != nil {
		return err
	}
	if region == "" {
		_, err = fmt.Fprintf(w, "%s: no region, every backend\n", a)
		return err
	}
	_, err = fmt.Fprintf(w, "%s: region %s (matched by %s), then %s\n", a, region, by, strings.Join(append(fallback, "every backend"), ", "))
	return err
}

// printGeoIP loads the GeoIP database as a reload would, and prints how
// many of its networks land in each region. A region with countries or
// continents and no network is a warning: usually a code the database does
// not use (UK for GB).
func printGeoIP(w io.Writer, cfg *config.Config) error {
	per, err := state.GeoIP(cfg)
	if err != nil || per == nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(per)) {
		r := cfg.Topology[name]
		switch n := per[name]; {
		case n > 0:
			fmt.Fprintf(w, "geoip %s: %d networks in region %s\n", cfg.GeoIP.Database, n, name)
		case len(r.Countries) > 0 || len(r.Continents) > 0:
			fmt.Fprintf(w, "warning: geoip %s: no network of region %s matches countries %v continents %v\n", cfg.GeoIP.Database, name, r.Countries, r.Continents)
		}
	}
	return nil
}

// printCheckMath shows, per health check, what its parameters mean in time
// and in false alarms. The first line assumes 1% of the probes of a healthy
// backend are lost, each on its own. The next ones drop that assumption: the
// same loss in bursts, which is how it really comes, and a backend that is
// neither healthy nor dead.
func printCheckMath(w io.Writer, cfg *config.Config) {
	names := make([]string, 0, len(cfg.Checks))
	for n := range cfg.Checks {
		names = append(names, n)
	}
	sort.Strings(names)
	const p = 0.01
	for _, z := range cfg.Zones {
		if len(z.NS) < 2 {
			fmt.Fprintf(w, "WARNING: zone %s has %d name server; RFC 2182 (BCP 16), RFC 10001 4.1 and ICANN KINDNS require at least 2, on different networks and sites, reachable over IPv4 and IPv6\n", z.Name, len(z.NS))
		}
	}
	if l, m := cfg.ProbeConcurrency(), cfg.Health.MaxInFlight; l > float64(m) {
		fmt.Fprintf(w, "WARNING: health checker undersized: up to %.0f probes in flight (sum of timeout/interval) but max_in_flight is %d; detection times below stretch by %.1fx\n", l, m, l/float64(m))
	}
	for _, n := range names {
		ch := cfg.Checks[n]
		m := ch.Math(p)
		fmt.Fprintf(w, "check %s: dead backend down within %v (T_D); recovered backend up within %v; with %.0f%% probe loss a healthy backend is falsely marked down with p=%.2g per probe, on average once every %v (T_MR), for %v (T_M)\n",
			n, m.DetectWorst, m.RecoverWorst, p*100, m.FalseDownProb, m.FalseDownMTBF.Round(1e9), m.MistakeTime.Round(1e6))
		var rows []string
		for _, r := range ch.Bursts(p, 3, 10)[1:] {
			rows = append(rows, fmt.Sprintf("bursts of %.0f probes every %v, down for %v each", r.Burst, r.Between.Round(time.Second), r.Lasts.Round(time.Second)))
		}
		fmt.Fprintf(w, "check %s: the same %.0f%% loss in bursts, a pause or a route flap that outlasts one probe, marks a healthy backend down far more often than the line above says: %s\n",
			n, p*100, strings.Join(rows, ", "))
		rows = rows[:0]
		for _, r := range ch.Gray(0.25, 0.5) {
			rows = append(rows, fmt.Sprintf("losing %.0f%% of its probes it is marked down after %v and is served %.0f%% of the time", r.Loss*100, r.Found.Round(time.Second), r.Served*100))
		}
		fmt.Fprintf(w, "check %s (%s detector): a backend that is neither healthy nor dead: %s\n", n, ch.Detector, strings.Join(rows, "; "))
	}
	for i := range cfg.Domains {
		d := &cfg.Domains[i]
		if gone, back, ok := cfg.ClientVisible(d, p); ok {
			fmt.Fprintf(w, "domain %s: clients can still be sent to a dead backend for up to %v (detection plus ttl %ds), and a recovered one reaches its full share after up to %v (recovery plus rampup plus ttl)\n",
				d.Name, gone.Round(time.Millisecond), d.TTL, back.Round(time.Millisecond))
		}
	}
	for _, a := range cfg.Advice() {
		fmt.Fprintf(w, "WARNING: %s\n", a)
	}
}
