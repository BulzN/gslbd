package e2e

import (
	"fmt"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// burst sends n copies of one query from src to dst on one socket and counts
// the replies that follow: full answers and truncated slips.
func burst(t *testing.T, src, dst string, n int) (ok, tc int) {
	t.Helper()
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(src)}, mustUDPAddr(dst))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw := pack(t, q("app.gslb.test", dns.TypeA))
	for range n {
		_, _ = c.Write(raw)
	}
	buf := make([]byte, 1500)
	for {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		m, err := c.Read(buf)
		if err != nil {
			return ok, tc
		}
		var r dns.Msg
		if r.Unpack(buf[:m]) == nil {
			if r.Truncated {
				tc++
			} else {
				ok++
			}
		}
	}
}

// TestChaosIPv6MultiAddress needs CAP_NET_ADMIN (make chaos): it gives the
// loopback several IPv6 addresses, which an unprivileged run cannot.
//
//  1. On a wildcard bind every reply must leave from the address that was
//     queried. Nine source and destination pairs are tried, each over a
//     connected socket that would drop a reply from any other address.
//  2. RRL groups IPv6 clients by /56. Two addresses in one /56 share a
//     budget, and an address in another /56 has its own.
func TestChaosIPv6MultiAddress(t *testing.T) {
	requireIPv6(t)
	v6 := []string{"fd00:6::1", "fd00:6::2", "fd00:7::1"}
	for _, a := range v6 {
		if out, err := exec.Command("ip", "-6", "addr", "add", a+"/128", "dev", "lo", "nodad").CombinedOutput(); err != nil {
			t.Skipf("cannot add %s to lo (needs CAP_NET_ADMIN, run: make chaos): %v: %s", a, err, out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "-6", "addr", "del", a+"/128", "dev", "lo").Run() })
	}
	port := freePort(t, "::")
	d := startDaemonAt(t, zone+rrlConfig+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n",
		fmt.Sprintf("[::]:%d", port), fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")))
	_ = d

	for _, dst := range v6 {
		for _, src := range v6 {
			addr := net.JoinHostPort(dst, fmt.Sprint(port))
			// One query each from a distinct /56 pair stays under the limit.
			if r, err := udpFrom(src, addr, q("app.gslb.test", dns.TypeA)); err != nil || len(r.Answer) != 1 {
				t.Fatalf("from %s to %s: %v %v", src, dst, err, r)
			}
		}
	}
	time.Sleep(2500 * time.Millisecond) // let the limiter forget those nine

	dst := net.JoinHostPort("fd00:6::1", fmt.Sprint(port))
	ok, tc := burst(t, "fd00:6::1", dst, 100)
	t.Logf("burst of 100 from fd00:6::1: %d answered, %d truncated", ok, tc)
	if ok > 60 || tc == 0 {
		t.Fatalf("RRL at 20/s did not limit an IPv6 burst: ok=%d tc=%d", ok, tc)
	}
	// The same /56, a different address: the budget is shared, so one probe
	// right after the burst must be limited (truncated, or dropped, which
	// shows as a timeout). One probe with a short timeout, not several: a
	// dropped query costs its whole timeout, and the budget recovers at 20
	// responses per second, so a slow series of probes would see it recover.
	if r, err := probeFrom("fd00:6::2", dst, 250*time.Millisecond); err == nil && !r.Truncated {
		t.Fatalf("fd00:6::2 shares a /56 with the limited fd00:6::1 and got a full answer: %v", r)
	}
	if r, err := udpFrom("fd00:7::1", dst, q("app.gslb.test", dns.TypeA)); err != nil || r.Truncated || len(r.Answer) != 1 {
		t.Fatalf("an address in another /56 was limited: %v %v", err, r)
	}
}

// TestXDPFloodFilterIPv6 is TestXDPFloodFilter over IPv6, in native mode on a
// veth pair, so the program's IPv6 parsing and prefix masks see real packets.
func TestXDPFloodFilterIPv6(t *testing.T) {
	requireXDP(t)
	floodTest(t, vethEnv6(t))
}

// TestXDPCookieIPv6: the server cookie covers the 16-byte client address, and
// the program must prove it from a real IPv6 packet.
func TestXDPCookieIPv6(t *testing.T) {
	requireXDP(t)
	env := vethEnv6(t)
	d := env.start(t, zone+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"+env.xdp)
	cc := newCookieClient(env.cookieSrc)
	for range 3 {
		if err := cc.query(d.DNS); err != nil {
			t.Fatal(err)
		}
	}
	proven := d.metric(`gslb_xdp_packets_total{action="pass_cookie"}`)
	unproven := d.metric(`gslb_xdp_packets_total{action="pass"}`)
	t.Logf("3 queries from %s: %v proven, %v unproven", env.cookieSrc, proven, unproven)
	if len(cc.cookie) != 48 || proven != 2 || unproven != 1 {
		t.Fatalf("want the first query unproven and the next two proven, got %v and %v (cookie %q)", unproven, proven, cc.cookie)
	}
	d.stop(5 * time.Second)
}

// probeFrom is udpFrom with its own read timeout.
func probeFrom(src, dst string, timeout time.Duration) (*dns.Msg, error) {
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(src)}, mustUDPAddr(dst))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw, err := q("app.gslb.test", dns.TypeA).Pack()
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(raw); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	return r, r.Unpack(buf[:n])
}
