//go:build linux

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"

	"github.com/BulzN/gslbd/internal/xdpfilter"
)

// The tunnel tests put the filter on the device a tunnel ends in, as an
// operator does when queries arrive over IPIP, SIT, ip6tnl, WireGuard or
// VXLAN, and send real packets through the real kernel tunnel code. The
// kernel takes the tunnel off, so the filter sees the inner packet on a
// device with no link-layer header (L3 mode) or, for VXLAN, an Ethernet one.
// The packet corpus (corpus_linux_test.go) covers the same shapes without a
// kernel in between. These tests show the kernel really delivers them to the
// program that way, and that the encapsulated packet on the underlay device
// is not a DNS query to the program.

const (
	tunNS     = "gslb-tun"
	tunSecret = "000102030405060708090a0b0c0d0e0f"
	tunBase   = "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
)

// tunKind is one way to carry packets to gslbd.
type tunKind struct {
	name   string
	under6 bool                                              // the underlay is IPv6
	inner6 bool                                              // the packets inside are IPv6
	l3     bool                                              // the device has no link-layer header
	create func(t *testing.T, host, srv, hostU, srvU string) // hostU/srvU: underlay addresses
}

func tunKinds() []tunKind {
	ipTun := func(mode string, six bool) func(*testing.T, string, string, string, string) {
		return func(t *testing.T, host, srv, hostU, srvU string) {
			base := []string{"ip"}
			if six {
				base = append(base, "-6")
			}
			sh(t, append(base, "tunnel", "add", host, "mode", mode, "local", hostU, "remote", srvU)...)
			sh(t, append(append(base, "-n", tunNS), "tunnel", "add", srv, "mode", mode, "local", srvU, "remote", hostU)...)
		}
	}
	return []tunKind{
		{name: "ipip", l3: true, create: ipTun("ipip", false)},
		{name: "sit_ip6ip", inner6: true, l3: true, create: func(t *testing.T, host, srv, hostU, srvU string) {
			sh(t, "ip", "link", "add", host, "type", "sit", "mode", "ip6ip", "local", hostU, "remote", srvU)
			sh(t, "ip", "-n", tunNS, "link", "add", srv, "type", "sit", "mode", "ip6ip", "local", srvU, "remote", hostU)
		}},
		{name: "ip6tnl_ipip6", under6: true, l3: true, create: ipTun("ipip6", true)},
		{name: "ip6tnl_ip6ip6", under6: true, inner6: true, l3: true, create: ipTun("ip6ip6", true)},
		{name: "wireguard", l3: true, create: createWireGuard},
		{name: "vxlan", create: func(t *testing.T, host, srv, hostU, srvU string) {
			sh(t, "ip", "link", "add", host, "type", "vxlan", "id", "42", "local", hostU, "remote", srvU, "dstport", "4789")
			sh(t, "ip", "-n", tunNS, "link", "add", srv, "type", "vxlan", "id", "42", "local", srvU, "remote", hostU, "dstport", "4789")
		}},
		{name: "gre", l3: true, create: func(t *testing.T, host, srv, hostU, srvU string) {
			out, err := exec.Command("ip", "tunnel", "add", host, "mode", "gre", "local", hostU, "remote", srvU).CombinedOutput()
			if err != nil {
				t.Skipf("GRE cannot be created in this kernel: ip tunnel add mode gre: %s", strings.TrimSpace(string(out)))
			}
			sh(t, "ip", "-n", tunNS, "tunnel", "add", srv, "mode", "gre", "local", srvU, "remote", hostU)
		}},
	}
}

func createWireGuard(t *testing.T, host, srv, hostU, srvU string) {
	if _, err := exec.LookPath("wg"); err != nil {
		t.Skip("wireguard-tools (wg) is not installed")
	}
	key := func() (priv, pub string) {
		priv = strings.TrimSpace(sh(t, "wg", "genkey"))
		c := exec.Command("wg", "pubkey")
		c.Stdin = strings.NewReader(priv)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("wg pubkey: %v: %s", err, out)
		}
		return priv, strings.TrimSpace(string(out))
	}
	hp, hpub := key()
	sp, spub := key()
	// The keys go in /etc/wireguard, not in a temporary directory. Ubuntu
	// 26.04 confines /usr/bin/wg with an AppArmor profile that reads key
	// files only from there, and the profile attaches to wg in an unconfined
	// container too (make chaos), so a key in /tmp fails with "fopen:
	// Permission denied".
	if err := os.MkdirAll("/etc/wireguard", 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(v string) string {
		f, err := os.CreateTemp("/etc/wireguard", "gslbd-e2e-*.key")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(f.Name()) })
		_, err = f.WriteString(v)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			t.Fatal(err)
		}
		return f.Name()
	}
	hf, sf := write(hp), write(sp)
	sh(t, "ip", "link", "add", host, "type", "wireguard")
	sh(t, "ip", "-n", tunNS, "link", "add", srv, "type", "wireguard")
	// The overlay addresses are fixed by the caller: 10.78.0.2 here, 10.78.0.1 there.
	sh(t, "wg", "set", host, "private-key", hf, "listen-port", "51820",
		"peer", spub, "allowed-ips", "10.78.0.1/32", "endpoint", net.JoinHostPort(srvU, "51820"))
	sh(t, "ip", "netns", "exec", tunNS, "wg", "set", srv, "private-key", sf, "listen-port", "51820",
		"peer", hpub, "allowed-ips", "10.78.0.2/32,10.79.0.2/32", "endpoint", net.JoinHostPort(hostU, "51820"))
}

// inNetns runs f on this goroutine's thread inside the named namespace.
func inNetns(t *testing.T, name string, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	target, err := os.Open("/var/run/netns/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatalf("setns %s: %v", name, err)
	}
	defer func() {
		if err := unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET); err != nil {
			panic(fmt.Sprintf("cannot return to the original namespace: %v", err))
		}
	}()
	f()
}

// tunEnv is a built tunnel: the host end here, the server end in tunNS.
type tunEnv struct {
	kind          tunKind
	host, srv     string // device names
	hostIP, srvIP string // overlay addresses
	legitIP       string // a second address here, in another network than hostIP
	dns, admin    string
}

func (e tunEnv) start(t *testing.T, cfg string) *daemon {
	ipBin, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	return inNS(tunNS, ipBin, e.dns, e.admin)(t, cfg)
}

func buildTunnel(t *testing.T, k tunKind) tunEnv {
	t.Helper()
	cleanup := func() {
		for _, d := range []string{"gu0", "gt0"} {
			_ = exec.Command("ip", "link", "del", d).Run()
		}
		_ = exec.Command("ip", "netns", "del", tunNS).Run()
	}
	cleanup()
	sh(t, "ip", "netns", "add", tunNS)
	t.Cleanup(cleanup)
	sh(t, "ip", "link", "add", "gu0", "type", "veth", "peer", "name", "gu1", "netns", tunNS)
	sh(t, "ip", "link", "set", "gu0", "up")
	sh(t, "ip", "-n", tunNS, "link", "set", "gu1", "up")
	sh(t, "ip", "-n", tunNS, "link", "set", "lo", "up")

	hostU, srvU := "10.77.0.2", "10.77.0.1"
	if k.under6 {
		hostU, srvU = "fd77::2", "fd77::1"
		sh(t, "ip", "-6", "addr", "add", hostU+"/64", "dev", "gu0", "nodad")
		sh(t, "ip", "-n", tunNS, "-6", "addr", "add", srvU+"/64", "dev", "gu1", "nodad")
	} else {
		sh(t, "ip", "addr", "add", hostU+"/24", "dev", "gu0")
		sh(t, "ip", "-n", tunNS, "addr", "add", srvU+"/24", "dev", "gu1")
	}
	e := tunEnv{kind: k, host: "gt0", srv: "gt1", hostIP: "10.78.0.2", srvIP: "10.78.0.1"}
	pfx, extra := "/24", []string{}
	if k.inner6 {
		e.hostIP, e.srvIP, pfx, extra = "fd78::2", "fd78::1", "/64", []string{"-6"}
	}
	e.legitIP = "10.79.0.2"
	if k.inner6 {
		e.legitIP = "fd79::2"
	}
	k.create(t, e.host, e.srv, hostU, srvU)
	add := func(ns, dev, ip string) {
		a := []string{"ip"}
		if ns != "" {
			a = append(a, "-n", ns)
		}
		a = append(a, extra...)
		a = append(a, "addr", "add", ip+pfx, "dev", dev)
		if k.inner6 {
			a = append(a, "nodad")
		}
		sh(t, a...)
	}
	add("", e.host, e.hostIP)
	add(tunNS, e.srv, e.srvIP)
	sh(t, "ip", "link", "set", e.host, "up")
	sh(t, "ip", "-n", tunNS, "link", "set", e.srv, "up")
	// A legitimate resolver in another network (/24, or /56 in IPv6), whose
	// replies the server routes back through the tunnel. The filter's budget
	// is per network, so a flood from hostIP must not touch it.
	if k.inner6 {
		sh(t, "ip", "-6", "addr", "add", e.legitIP+"/128", "dev", e.host, "nodad")
		sh(t, "ip", "-n", tunNS, "-6", "route", "add", "fd79::/64", "dev", e.srv)
	} else {
		sh(t, "ip", "addr", "add", e.legitIP+"/32", "dev", e.host)
		sh(t, "ip", "-n", tunNS, "route", "add", "10.79.0.0/24", "dev", e.srv)
	}
	// Confirm the kernel created the device type the test claims. A wrong
	// type would exercise the other XDP path and still look like a pass.
	if got := devType(t, tunNS, e.srv); (got != "1") != k.l3 {
		t.Fatalf("%s: device type %s, l3 %v", k.name, got, k.l3)
	}
	e.dns = net.JoinHostPort(e.srvIP, "5353")
	e.admin = net.JoinHostPort(e.srvIP, "8080")
	return e
}

func devType(t *testing.T, ns, dev string) string {
	t.Helper()
	out := sh(t, "ip", "netns", "exec", ns, "cat", "/sys/class/net/"+dev+"/type")
	return strings.TrimSpace(out)
}

// underlayProbe attaches the program to the underlay device in the server
// namespace, policing the same DNS port, and returns a function giving its
// counters. Encapsulated packets must not count as DNS queries.
func underlayProbe(t *testing.T) func() [6]uint64 {
	t.Helper()
	var f *xdpfilter.Filter
	var err error
	inNetns(t, tunNS, func() {
		f, err = xdpfilter.Attach(xdpfilter.Config{Interface: "gu1", Mode: "generic", QueriesPerSecond: 1e6, Burst: time.Second,
			V4Bits: 24, V6Bits: 56, Ports: []uint16{5353}})
	})
	if err != nil {
		t.Fatalf("attach to the underlay: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return func() [6]uint64 { return f.Stats() }
}

var xdpActions = []string{"pass", "pass_cookie", "drop_invalid", "drop_rate", "drop_unverified", "exempt"}

func xdpCounts(d *daemon) map[string]float64 {
	m := map[string]float64{}
	for _, a := range xdpActions {
		m[a] = d.metric(`gslb_xdp_packets_total{action="` + a + `"}`)
	}
	return m
}

// TestXDPTunnelPackets sends the scapy packets of tunnel_send.py through each
// kind of real tunnel to a gslbd whose filter sits on the tunnel device, and
// compares the filter's counters with what the script says each packet must
// do. The underlay device carries a second copy of the program, which must
// see none of it as DNS.
func TestXDPTunnelPackets(t *testing.T) {
	requireXDP(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 is not installed")
	}
	script, err := filepath.Abs("../internal/xdpfilter/testdata/tunnel_send.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range tunKinds() {
		t.Run(k.name, func(t *testing.T) {
			e := buildTunnel(t, k)
			probe := underlayProbe(t)
			xdp := "xdp: {interface: gt1, mode: generic, queries_per_second: 1000000, unverified_queries_per_second_per_cpu: 1000000}\n"
			d := e.start(t, zone+tunBase+"dns: {cookie_secret: "+tunSecret+"}\n"+xdp)

			fam := "v4"
			if k.inner6 {
				fam = "v6"
			}
			out, err := exec.Command("python3", "-I", script, "--family", fam, "--src", e.hostIP, "--dst", e.srvIP,
				"--port", "5353", "--secret", tunSecret).Output()
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() == 3 {
				t.Skipf("scapy is not installed: %s", ee.Stderr)
			}
			if err != nil {
				t.Fatalf("tunnel_send.py: %v %s", err, out)
			}
			var sent struct {
				Sent   int
				Expect map[string]float64
				Names  []string
			}
			if err := json.Unmarshal(out, &sent); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			time.Sleep(300 * time.Millisecond)
			got := xdpCounts(d)
			for a, want := range sent.Expect {
				if got[a] != want {
					t.Errorf("%s: counter %s is %v, want %v (packets: %s)", k.name, a, got[a], want, strings.Join(sent.Names, ", "))
				}
			}
			for _, a := range []string{"drop_rate", "drop_unverified", "exempt"} {
				if got[a] != 0 {
					t.Errorf("%s: counter %s is %v, want 0", k.name, a, got[a])
				}
			}
			t.Logf("%s: %d packets, counters %v", k.name, sent.Sent, got)

			// What the underlay saw is the tunnel's own packets, never a DNS query.
			if s := probe(); s != [6]uint64{} {
				t.Errorf("%s: the underlay program counted %v packets as DNS", k.name, s)
			}
			if k.name == "wireguard" {
				if out := sh(t, "wg", "show", e.host, "latest-handshakes"); !strings.Contains(out, "\t") || strings.HasSuffix(strings.TrimSpace(out), "\t0") {
					t.Errorf("no WireGuard handshake passed the underlay filter: %q", out)
				}
			}
		})
	}
}

// TestXDPTunnelFlood runs real DNS queries through each tunnel: a flood
// from one address is dropped by the filter on the tunnel device, a resolver
// that learned a server cookie keeps being answered during the flood, and
// the tunnel itself (the WireGuard handshake, TCP to the admin port) is not
// touched.
func TestXDPTunnelFlood(t *testing.T) {
	requireXDP(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 is not installed")
	}
	for _, k := range tunKinds() {
		t.Run(k.name, func(t *testing.T) {
			e := buildTunnel(t, k)
			xdp := "xdp: {interface: gt1, mode: generic, queries_per_second: 200}\n"
			d := e.start(t, zone+tunBase+"dns: {cookie_secret: "+tunSecret+"}\n"+xdp)

			// The flood: no cookies, about 100000 queries a second. Faster than
			// that, a software tunnel's per-CPU backlog (before XDP runs) overflows
			// and takes legitimate packets with it, as a full receive ring does on
			// a NIC. That is capacity, which this test does not measure.
			var sent atomic.Int64
			floodFor := func(dur time.Duration) {
				c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(e.hostIP)}, mustUDPAddr(e.dns))
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				raw, _ := q("app.gslb.test", dns.TypeA).Pack()
				for end := time.Now().Add(dur); time.Now().Before(end); time.Sleep(time.Millisecond) {
					for range 100 {
						if _, err := c.Write(raw); err == nil {
							sent.Add(1)
						}
					}
				}
			}
			floodFor(2 * time.Second)
			c := xdpCounts(d)
			dropped := c["drop_rate"] + c["drop_unverified"]
			passed := c["pass"] + c["pass_cookie"]
			t.Logf("%s flood: sent %d, passed %v, dropped %v", k.name, sent.Load(), passed, dropped)
			if sent.Load() < 20000 {
				t.Fatalf("the flood sent only %d packets", sent.Load())
			}
			if dropped < 500 || dropped < 5*passed {
				t.Errorf("the filter did not stop the flood: sent %d, passed %v, dropped %v", sent.Load(), passed, dropped)
			}

			// A resolver with cookies, in another network: learns one, then is proven by the kernel, flood or not.
			time.Sleep(1500 * time.Millisecond) // budgets refill
			cc := newCookieClient(e.legitIP)
			for i := range 2 {
				if err := cc.query(e.dns); err != nil {
					t.Fatalf("cookie client, query %d: %v", i, err)
				}
			}
			if len(cc.cookie) != 48 {
				t.Fatalf("no server cookie came back through the tunnel: %q", cc.cookie)
			}
			before := d.metric(`gslb_xdp_packets_total{action="pass_cookie"}`)
			c0 := xdpCounts(d)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { defer wg.Done(); floodFor(2 * time.Second) }()
			failed := 0
			for i := range 15 {
				if err := cc.query(e.dns); err != nil {
					failed++
					t.Logf("cookie query %d failed: %v", i, err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			wg.Wait()
			t.Logf("counters during the cookie phase: before %v, after %v", c0, xdpCounts(d))
			proven := d.metric(`gslb_xdp_packets_total{action="pass_cookie"}`) - before
			t.Logf("%s: during the flood %d of 15 cookie queries failed, %v counted as proven", k.name, failed, proven)
			if failed != 0 || proven < 15 {
				t.Errorf("a valid cookie did not get through the flood: failed %d, proven %v", failed, proven)
			}
			// TCP through the tunnel (the admin port) answered all along: metric() read it.
		})
	}
}
