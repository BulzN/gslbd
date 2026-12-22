package e2e

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestHealthCheckTypes runs the tcp send/expect, udp and dns checks of the
// real binary against real servers, each going down when its server starts
// answering wrong and coming back when it is right again.
func TestHealthCheckTypes(t *testing.T) {
	// A DNS backend: A health.test. 192.0.2.1 while good, SERVFAIL otherwise.
	var dnsGood atomic.Bool
	dnsGood.Store(true)
	dnsIP := "127.0.0.71"
	pc, err := net.ListenPacket("udp", dnsIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		if !dnsGood.Load() {
			r.Rcode = dns.RcodeServerFailure
		} else if q.Question[0].Name == "health.test." && q.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR("health.test. 30 IN A 192.0.2.1")
			r.Answer = append(r.Answer, rr)
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	dnsPort := pc.LocalAddr().(*net.UDPAddr).Port

	// A UDP backend that answers "pong" to "ping" while good, and nothing
	// otherwise.
	var udpGood atomic.Bool
	udpGood.Store(true)
	udpIP := "127.0.0.72"
	up, err := net.ListenPacket("udp", udpIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			if udpGood.Load() && string(buf[:n]) == "ping" {
				_, _ = up.WriteTo([]byte("pong"), from)
			}
		}
	}()
	udpPort := up.LocalAddr().(*net.UDPAddr).Port

	// A TCP backend with a banner: "220 ready" while good, "554 busy" when
	// not (an SMTP server refusing service still accepts connections, which
	// a connect-only check would call up).
	var tcpGood atomic.Bool
	tcpGood.Store(true)
	tcpIP := "127.0.0.73"
	tl, err := net.Listen("tcp", tcpIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tl.Close() })
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			banner := "554 busy\r\n"
			if tcpGood.Load() {
				banner = "220 ready\r\n"
			}
			_, _ = io.WriteString(c, banner)
			_ = c.Close()
		}
	}()
	tcpPort := tl.Addr().(*net.TCPAddr).Port

	timing := "interval: 100ms, timeout: 80ms, rise: 2, fall: 2"
	cfg := zone + fmt.Sprintf(`checks:
  resolver: {type: dns, port: %d, query: health.test, expect_body: 192.0.2.1, %s}
  echo: {type: udp, send: ping, expect_body: pong, %s}
  smtp: {type: tcp, expect_body: "220 ", %s}
domains:
  - {name: dns.gslb.test, check: resolver, backends: [{addr: %s}]}
  - {name: udp.gslb.test, check: echo, backends: [{addr: %s, port: %d}]}
  - {name: tcp.gslb.test, check: smtp, backends: [{addr: %s, port: %d}]}
`, dnsPort, timing, timing, timing, dnsIP, udpIP, udpPort, tcpIP, tcpPort)
	d := startDaemon(t, cfg)
	d.waitUp(5*time.Second, true, dnsIP, udpIP, tcpIP)

	for _, c := range []struct {
		ip   string
		good *atomic.Bool
		want string // in the probe error the status API shows
	}{
		{dnsIP, &dnsGood, "SERVFAIL"},
		{udpIP, &udpGood, "timeout"},
		{tcpIP, &tcpGood, `"220 "`},
	} {
		c.good.Store(false)
		d.waitUp(5*time.Second, false, c.ip)
		if got := d.healthError(c.ip); !strings.Contains(got, c.want) {
			t.Errorf("%s down with error %q, want it to mention %s", c.ip, got, c.want)
		}
		c.good.Store(true)
		d.waitUp(5*time.Second, true, c.ip)
	}
}

// healthError returns the last probe error the status API shows for addr.
func (d *daemon) healthError(addr string) string {
	d.t.Helper()
	for _, dom := range d.status().Domains {
		for _, b := range dom.Backends {
			if b.Addr == addr && b.Health != nil {
				return b.Health.Error
			}
		}
	}
	return ""
}
