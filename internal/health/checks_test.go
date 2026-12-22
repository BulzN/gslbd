package health

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func runCheck(t *testing.T, f checkFunc) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return f(ctx)
}

var dialer = new(net.Dialer).DialContext

// serveTCP answers every connection with reply(what the client sent first).
func serveTCP(t *testing.T, reply func(in string) string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(time.Second))
				in := make([]byte, 64)
				n := 0
				if reply("") == "" { // a protocol where the client speaks first
					n, _ = c.Read(in)
				}
				_, _ = io.WriteString(c, reply(string(in[:n])))
			}()
		}
	}()
	return l.Addr().String()
}

func TestTCPSendExpect(t *testing.T) {
	banner := serveTCP(t, func(string) string { return "220 smtp ready\r\n" })
	if err := runCheck(t, streamCheck(dialer, "tcp", banner, "", "220 ")); err != nil {
		t.Fatalf("banner: %v", err)
	}
	if err := runCheck(t, streamCheck(dialer, "tcp", banner, "", "554 ")); err == nil || !strings.Contains(err.Error(), "554") {
		t.Fatalf("wrong banner accepted: %v", err)
	}
	ping := serveTCP(t, func(in string) string {
		if in == "PING\r\n" {
			return "+PONG\r\n"
		}
		return ""
	})
	if err := runCheck(t, streamCheck(dialer, "tcp", ping, "PING\r\n", "+PONG")); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := runCheck(t, streamCheck(dialer, "tcp", ping, "QUIT\r\n", "+PONG")); err == nil {
		t.Fatal("no reply accepted")
	}
}

func TestUDPCheck(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) != "silent" {
				_, _ = pc.WriteTo(append([]byte("pong:"), buf[:n]...), from)
			}
		}
	}()
	addr := pc.LocalAddr().String()
	if err := runCheck(t, streamCheck(dialer, "udp", addr, "ping", "pong:ping")); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if err := runCheck(t, streamCheck(dialer, "udp", addr, "", "")); err != nil {
		t.Fatalf("empty datagram, any answer: %v", err)
	}
	if err := runCheck(t, streamCheck(dialer, "udp", addr, "ping", "nope")); err == nil {
		t.Fatal("wrong answer accepted")
	}
	if err := runCheck(t, streamCheck(dialer, "udp", addr, "silent", "")); err == nil {
		t.Fatal("no answer accepted")
	}
	// A closed port: the connected socket hears the ICMP port unreachable.
	closed, _ := net.ListenPacket("udp", "127.0.0.1:0")
	gone := closed.LocalAddr().String()
	_ = closed.Close()
	if err := runCheck(t, streamCheck(dialer, "udp", gone, "ping", "")); err == nil {
		t.Fatal("closed port accepted")
	}
}

func TestDNSCheck(t *testing.T) {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		name := strings.ToLower(q.Question[0].Name)
		a := func(ip string) dns.RR { rr, _ := dns.NewRR(name + " 30 IN A " + ip); return rr }
		switch name {
		case "ok.test.":
			r.Answer = []dns.RR{a("192.0.2.1"), a("192.0.2.2")}
		case "big.test.":
			if w.LocalAddr().Network() == "udp" {
				r.Truncated = true
			} else {
				r.Answer = []dns.RR{a("192.0.2.3")}
			}
		case "cname.test.":
			rr, _ := dns.NewRR(name + " 30 IN CNAME ok.test.")
			r.Answer = []dns.RR{rr}
		case "fail.test.":
			r.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	us, ts := &dns.Server{PacketConn: pc, Handler: handler}, &dns.Server{Listener: l, Handler: handler}
	go func() { _ = us.ActivateAndServe() }()
	go func() { _ = ts.ActivateAndServe() }()
	defer func() { _ = us.Shutdown(); _ = ts.Shutdown() }()
	addr := pc.LocalAddr().String()

	for _, c := range []struct {
		name, expect string
		ok           bool
	}{
		{"ok.test.", "", true},
		{"OK.test.", "192.0.2.2", true}, // names compare case-insensitively
		{"ok.test.", "192.0.2.9", false},
		{"big.test.", "192.0.2.3", true}, // truncated over udp, answered over tcp
		{"cname.test.", "", false},       // a CNAME is not an A record
		{"fail.test.", "", false},
		{"none.test.", "", false}, // NOERROR, no answer
	} {
		err := runCheck(t, dnsCheck(dialer, addr, c.name, dns.TypeA, c.expect))
		if (err == nil) != c.ok {
			t.Errorf("%s expect %q: err %v, want ok=%v", c.name, c.expect, err, c.ok)
		}
	}
}
