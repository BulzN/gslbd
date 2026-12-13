package main

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sort"
	"strconv"

	"cng-gslb/internal/config"
	"cng-gslb/internal/dnsserver"
	"cng-gslb/internal/state"
	"cng-gslb/internal/telemetry"
	"cng-gslb/internal/xdpfilter"
)

// resource is the OpenTelemetry resource of this process.
func resource() []telemetry.Attr {
	version := "devel"
	if bi, ok := debug.ReadBuildInfo(); ok {
		version = bi.Main.Version
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				version = s.Value[:12]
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

// xdpConfig maps the configuration onto the XDP filter's settings. secret
// is the cookie secret the DNS server runs with, so the kernel accepts
// exactly the cookies gslbd issues.
func xdpConfig(cfg *config.Config, secret *[16]byte) xdpfilter.Config {
	ports, _ := cfg.DNSPorts() // validated at load
	x := cfg.XDP
	return xdpfilter.Config{
		Interface: x.Interface, Mode: x.Mode, QueriesPerSecond: x.QueriesPerSecond, Burst: x.Burst.D(),
		V4Bits: x.IPv4Prefix, V6Bits: x.IPv6Prefix, Entries: x.TableSize, Exempt: x.ExemptPrefixes, Ports: ports,
		Cookies: true, Secret: *secret, UnverifiedPerCPU: x.UnverifiedPerCPU,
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

// printCheckMath shows, per health check, what its parameters mean in
// time and in false alarms, assuming 1% independent probe loss.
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
	}
}
