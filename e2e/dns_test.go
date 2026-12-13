package e2e

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func staticConfig() string {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".gslb.test"
	var b strings.Builder
	b.WriteString(zone)
	b.WriteString(`dns: {tcp_idle_timeout: 300ms}
domains:
  - name: app.gslb.test
    backends: [{addr: 192.0.2.1}, {addr: 192.0.2.2}, {addr: "2001:db8::1"}]
  - name: v6only.gslb.test
    backends: [{addr: "2001:db8::2"}]
  - name: deep.a.b.gslb.test
    backends: [{addr: 192.0.2.9}]
  - name: ` + long + `
    max_answers: 16
    backends:
`)
	for i := range 16 {
		fmt.Fprintf(&b, "      - {addr: \"2001:db8::%x\"}\n", i+1)
	}
	return b.String()
}

// TestDNSProtocol checks the answers a resolver sees, over UDP and TCP.
func TestDNSProtocol(t *testing.T) {
	d := startDaemon(t, staticConfig())
	sent := 0
	ask := func(network string, m *dns.Msg) *dns.Msg { sent++; return d.query(network, m) }

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			r := ask(network, q("ApP.GsLb.TeSt", dns.TypeA))
			if r.Rcode != dns.RcodeSuccess || !r.Authoritative || len(r.Answer) != 1 || r.Answer[0].Header().Name != "ApP.GsLb.TeSt." {
				t.Fatalf("A: %v", r)
			}
			if a := addrs(ask(network, q("app.gslb.test", dns.TypeAAAA))); len(a) != 1 || a[0] != "2001:db8::1" {
				t.Fatalf("AAAA: %v", a)
			}
			for _, tc := range []struct {
				name  string
				qtype uint16
				rcode int
			}{
				{"v6only.gslb.test", dns.TypeA, dns.RcodeSuccess},       // NODATA
				{"a.b.gslb.test", dns.TypeA, dns.RcodeSuccess},          // empty non-terminal
				{"nope.gslb.test", dns.TypeA, dns.RcodeNameError},       // NXDOMAIN
				{"app.gslb.test", dns.TypeMX, dns.RcodeSuccess},         // unsupported type
				{"x.deep.a.b.gslb.test", dns.TypeA, dns.RcodeNameError}, // below a leaf
			} {
				r := ask(network, q(tc.name, tc.qtype))
				if r.Rcode != tc.rcode || !r.Authoritative || len(r.Answer) != 0 || len(r.Ns) != 1 || r.Ns[0].Header().Rrtype != dns.TypeSOA {
					t.Fatalf("%s %s: %v", tc.name, dns.TypeToString[tc.qtype], r)
				}
			}
			if r := ask(network, q("gslb.test", dns.TypeNS)); len(r.Answer) != 2 {
				t.Fatalf("apex NS: %v", r)
			}
			if r := ask(network, q("example.org", dns.TypeA)); r.Rcode != dns.RcodeRefused || r.Authoritative {
				t.Fatalf("outside zone: %v", r)
			}
			m := q("app.gslb.test", dns.TypeA)
			m.SetEdns0(1232, true)
			m.IsEdns0().SetVersion(1)
			if r := ask(network, m); r.Rcode != dns.RcodeBadVers {
				t.Fatalf("EDNS version 1: %v", r)
			}
		})
	}

	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".gslb.test"
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second} // plain 512-byte UDP, no EDNS
	r, _, err := c.Exchange(q(long, dns.TypeAAAA), d.DNS)
	sent++
	if err != nil || !r.Truncated || len(r.Answer) != 0 {
		t.Fatalf("16 AAAA over plain UDP: want TC, got %v %v", err, r)
	}
	if r := ask("tcp", q(long, dns.TypeAAAA)); r.Truncated || len(r.Answer) != 16 {
		t.Fatalf("16 AAAA over TCP: tc=%v answers=%d", r.Truncated, len(r.Answer))
	}

	if got := d.metric("gslb_dns_queries_total"); int(got) != sent {
		t.Fatalf("gslb_dns_queries_total = %v, sent %d", got, sent)
	}
	d.stop(5 * time.Second)
}

// TestHostileInput sends what a broken or malicious client would and checks
// the server keeps answering correctly.
func TestHostileInput(t *testing.T) {
	d := startDaemon(t, staticConfig())

	u, err := net.Dial("udp", d.DNS)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	resp := q("app.gslb.test", dns.TypeA)
	resp.Response = true
	respRaw, _ := resp.Pack()
	for _, junk := range [][]byte{{}, {1, 2, 3}, respRaw, make([]byte, 600), []byte(strings.Repeat("\xff", 100))} {
		_, _ = u.Write(junk)
	}

	// TCP: pipelined queries on one connection are all answered in order.
	conn, err := net.Dial("tcp", d.DNS)
	if err != nil {
		t.Fatal(err)
	}
	var batch []byte
	for i := range 3 {
		m := q("app.gslb.test", dns.TypeA)
		m.Id = uint16(100 + i)
		raw, _ := m.Pack()
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(raw))) //nolint:gosec // small
		batch = append(batch, raw...)
	}
	if _, err := conn.Write(batch); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := range 3 {
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			t.Fatalf("pipelined response %d: %v", i, err)
		}
		raw := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, raw); err != nil {
			t.Fatal(err)
		}
		var r dns.Msg
		if err := r.Unpack(raw); err != nil || r.Id != uint16(100+i) {
			t.Fatalf("pipelined response %d: id %d err %v", i, r.Id, err)
		}
	}
	// An idle connection is closed after tcp_idle_timeout (300ms).
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("idle TCP connection: want EOF from the server, got %v", err)
	}
	_ = conn.Close()

	// An oversized length prefix closes the connection without an answer.
	conn, _ = net.Dial("tcp", d.DNS)
	_, _ = conn.Write([]byte{0xff, 0xff})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("oversized TCP query: want EOF, got %v", err)
	}
	_ = conn.Close()

	if a := addrs(d.query("udp", q("app.gslb.test", dns.TypeA))); len(a) != 1 {
		t.Fatalf("server stopped answering after hostile input: %v", a)
	}
	eventually(t, 2*time.Second, "dropped counter", func() error {
		if v := d.metric("gslb_dns_dropped_total"); v < 3 {
			return fmt.Errorf("gslb_dns_dropped_total = %v, want >= 3 (empty, runt, response)", v)
		}
		return nil
	})
	d.stop(5 * time.Second)
}
