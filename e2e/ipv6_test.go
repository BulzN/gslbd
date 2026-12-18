package e2e

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Until these tests existed, every end-to-end test reached the server over
// IPv4. IPv6 appeared only as data (AAAA answers, backend addresses), never
// as transport. The paths below are the ones that differ by address family:
// the receive path and the reply source address on a wildcard bind, cookies
// bound to the client address, the health prober's dial to a bracketed
// address, and the independence of the two families.

// requireIPv6 skips where the host has no IPv6 loopback.
func requireIPv6(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = l.Close()
}

// udpFrom sends one query from src to dst over a connected UDP socket. The
// kernel delivers only datagrams that come from the address the socket is
// connected to, so a reply sent from any other source address (the classic
// wildcard-bind bug) is lost and the call times out. That makes the reply
// source address part of what is tested.
func udpFrom(src, dst string, m *dns.Msg) (*dns.Msg, error) {
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(src)}, mustUDPAddr(dst))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(raw); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("no reply from %s to %s (a reply from another source address is dropped by the kernel): %w", dst, src, err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	return r, nil
}

func loopbackOf(target string) string {
	if strings.Contains(target, ":") {
		return "::1"
	}
	return "127.0.0.1"
}

// withCookie adds a COOKIE option holding cookie (hex, client part first).
func withCookie(m *dns.Msg, cookie string) *dns.Msg {
	m.SetEdns0(1232, false)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cookie})
	return m
}

// TestIPFamilies: a server bound to IPv4 only, IPv6 only, and the IPv6
// wildcard (dual stack, where IPv4 clients arrive as v4-mapped addresses).
// Every reachable address is asked over UDP and TCP, and on the wildcard the
// reply must come from the address that was queried.
func TestIPFamilies(t *testing.T) {
	requireIPv6(t)
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".gslb.test"
	for _, tc := range []struct {
		name, bind string
		targets    []string
	}{
		{"IPv4 only", "127.0.0.1", []string{"127.0.0.1"}},
		{"IPv6 only", "::1", []string{"::1"}},
		// 127.0.0.2 and .3 are extra loopback addresses: on a wildcard bind the
		// kernel must be told which address to reply from.
		{"dual-stack wildcard", "::", []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "::1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t, tc.bind)
			d := startDaemonAt(t, staticConfig(), net.JoinHostPort(tc.bind, fmt.Sprint(port)), fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")))
			_ = d
			for _, target := range tc.targets {
				addr := net.JoinHostPort(target, fmt.Sprint(port))
				src := loopbackOf(target)
				t.Run(target, func(t *testing.T) {
					for _, qt := range []struct {
						qtype uint16
						want  string
					}{{dns.TypeA, ""}, {dns.TypeAAAA, "2001:db8::1"}} {
						r, err := udpFrom(src, addr, q("app.gslb.test", qt.qtype))
						if err != nil {
							t.Fatalf("UDP %s: %v", dns.TypeToString[qt.qtype], err)
						}
						a := addrs(r)
						if r.Rcode != dns.RcodeSuccess || !r.Authoritative || len(a) != 1 || (qt.want != "" && a[0] != qt.want) {
							t.Fatalf("UDP %s: %v", dns.TypeToString[qt.qtype], r)
						}
					}
					tcp := clientFrom(src, "tcp", 2*time.Second)
					if r, _, err := tcp.Exchange(q("app.gslb.test", dns.TypeAAAA), addr); err != nil || len(addrs(r)) != 1 {
						t.Fatalf("TCP: %v %v", err, r)
					}
					// 16 AAAA records and a 190-byte name make a response of about 660
					// bytes. Without EDNS the limit is 512 (RFC 1035): UDP truncates.
					// With EDNS the server honours the client's size up to its own
					// 1232-byte cap, which is the IPv6 minimum MTU less the IP and UDP
					// headers (1280 - 40 - 8): a 4096 client gets the whole answer in
					// one datagram and a 600-byte client is truncated.
					if r, err := udpFrom(src, addr, q(long, dns.TypeAAAA)); err != nil || !r.Truncated || len(r.Answer) != 0 {
						t.Fatalf("UDP without EDNS, 16 AAAA: want a truncated empty answer: %v %v", err, r)
					}
					for _, e := range []struct {
						size uint16
						tc   bool
					}{{4096, false}, {600, true}} {
						m := q(long, dns.TypeAAAA)
						m.SetEdns0(e.size, false)
						r, err := udpFrom(src, addr, m)
						if err != nil || r.Truncated != e.tc || (!e.tc && len(r.Answer) != 16) {
							t.Fatalf("UDP, EDNS size %d, 16 AAAA: want truncated=%v: %v %v", e.size, e.tc, err, r)
						}
					}
					if r, _, err := tcp.Exchange(q(long, dns.TypeAAAA), addr); err != nil || r.Truncated || len(r.Answer) != 16 {
						t.Fatalf("TCP, 16 AAAA: %v %v", err, r)
					}
					// A cookie exchange: the server cookie is bound to the client
					// address, so presenting it again from the same address is valid and
					// is returned unchanged.
					first, err := udpFrom(src, addr, withCookie(q("app.gslb.test", dns.TypeA), "0123456789abcdef"))
					if err != nil || len(cookie(first)) != 48 {
						t.Fatalf("no server cookie: %v %v", err, first)
					}
					again, err := udpFrom(src, addr, withCookie(q("app.gslb.test", dns.TypeA), cookie(first)))
					if err != nil || cookie(again) != cookie(first) {
						t.Fatalf("a valid cookie was not accepted unchanged: %v %q then %q", err, cookie(first), cookie(again))
					}
				})
			}
			if tc.bind != "::" {
				return
			}
			// On the dual-stack socket one server cookie is bound to one client
			// address. The cookie hash covers 4 bytes for IPv4 and 16 for IPv6, so
			// a cookie earned over IPv4 must not be valid from an IPv6 address.
			addr4, addr6 := net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), net.JoinHostPort("::1", fmt.Sprint(port))
			got, err := udpFrom("127.0.0.1", addr4, withCookie(q("app.gslb.test", dns.TypeA), "fedcba9876543210"))
			if err != nil || len(cookie(got)) != 48 {
				t.Fatalf("no server cookie over IPv4: %v %v", err, got)
			}
			c4 := cookie(got)
			cross, err := udpFrom("::1", addr6, withCookie(q("app.gslb.test", dns.TypeA), c4))
			if err != nil {
				t.Fatal(err)
			}
			if cookie(cross) == c4 {
				t.Fatalf("a cookie earned from 127.0.0.1 was accepted from ::1: %q", c4)
			}
		})
	}
}

// TestFamiliesAreIndependent: an IPv6 backend and an IPv4 backend of one
// domain are probed and answered separately. A dead IPv6 backend leaves the
// A answers alone and the AAAA query fails, and the other way round. The
// prober also has to dial a bracketed [::1]:port.
func TestFamiliesAreIndependent(t *testing.T) {
	requireIPv6(t)
	v4, v6 := newBackend(t, "127.0.0.1"), newBackend(t, "::1")
	// servfail, not the default fail_open, which would answer with a dead
	// backend and hide the independence this test looks for.
	d := startDaemon(t, zone+fastCheck+fmt.Sprintf("domains: [{name: dual.gslb.test, check: web, on_all_down: servfail, backends: [%s, %s]}]\n", v4.yaml(""), v6.yaml("")))
	d.waitUp(10*time.Second, true, "127.0.0.1", "::1")

	check := func(what string, qtype uint16, wantRcode int, wantAddr string) {
		t.Helper()
		eventually(t, 5*time.Second, what, func() error {
			r := d.query("udp", q("dual.gslb.test", qtype))
			a := addrs(r)
			if r.Rcode != wantRcode || (wantAddr != "" && (len(a) != 1 || a[0] != wantAddr)) {
				return fmt.Errorf("rcode %s answers %v", dns.RcodeToString[r.Rcode], a)
			}
			return nil
		})
	}
	check("both families up: A", dns.TypeA, dns.RcodeSuccess, "127.0.0.1")
	check("both families up: AAAA", dns.TypeAAAA, dns.RcodeSuccess, "::1")

	v6.kill()
	d.waitUp(10*time.Second, false, "::1")
	check("IPv6 backend dead: A is untouched", dns.TypeA, dns.RcodeSuccess, "127.0.0.1")
	check("IPv6 backend dead: AAAA fails", dns.TypeAAAA, dns.RcodeServerFailure, "")

	v4.kill()
	d.waitUp(10*time.Second, false, "127.0.0.1")
	check("both dead: A fails", dns.TypeA, dns.RcodeServerFailure, "")
}

// TestIPv6Steering: client networks and backend regions written as IPv6
// prefixes. The client address comes from EDNS Client Subnet (RFC 7871), and
// the response must echo the subnet with the scope the answer is valid for.
func TestIPv6Steering(t *testing.T) {
	requireIPv6(t)
	d := startDaemon(t, zone+`topology:
  eu: {networks: ["2001:db8:1::/48"], fallback: [us]}
  us: {networks: ["2001:db8:2::/48"]}
domains:
  - name: geo6.gslb.test
    backends: [{addr: "2001:db8:ffff::1", region: eu}, {addr: "2001:db8:ffff::2", region: us}]
`)
	for _, tc := range []struct{ ecs, want string }{
		{"2001:db8:1::/48", "2001:db8:ffff::1"},
		{"2001:db8:2::/48", "2001:db8:ffff::2"},
		{"2001:db8:1:77::/64", "2001:db8:ffff::1"}, // a longer prefix inside the same region
	} {
		r := d.query("udp", withECS(q("geo6.gslb.test", dns.TypeAAAA), tc.ecs))
		if a := addrs(r); len(a) != 1 || a[0] != tc.want {
			t.Fatalf("ECS %s: answers %v, want %s", tc.ecs, a, tc.want)
		}
		var scope *dns.EDNS0_SUBNET
		for _, o := range r.IsEdns0().Option {
			if s, ok := o.(*dns.EDNS0_SUBNET); ok {
				scope = s
			}
		}
		bits := 0
		fmt.Sscanf(tc.ecs[strings.IndexByte(tc.ecs, '/')+1:], "%d", &bits)
		if scope == nil || scope.Family != 2 || int(scope.SourceNetmask) != bits || int(scope.SourceScope) != bits {
			t.Fatalf("ECS %s: the answer must echo family 2 with source and scope %d, got %+v", tc.ecs, bits, scope)
		}
	}
}
