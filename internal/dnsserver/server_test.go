package dnsserver

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/state"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// TestEndToEnd runs the real sockets and the real health checker: when the
// backend stops accepting connections, the answer turns into SERVFAIL.
// The probe timeout is a second, not tens of milliseconds: under qemu a
// localhost accept can miss a 20 ms budget, and the test would then see
// SERVFAIL while the backend is up.
func TestEndToEnd(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := backend.Addr().(*net.TCPAddr).Port

	cfg, err := config.Parse(fmt.Appendf(nil, `
zones: [{name: example.com, ns: [ns1.example.net]}]
checks: {tcp: {type: tcp, interval: 2s, timeout: 1s, rise: 1, fall: 1}}
domains:
  - name: app.example.com
    check: tcp
    on_all_down: servfail
    backends: [{addr: 127.0.0.1, port: %d}]
`, port))
	if err != nil {
		t.Fatal(err)
	}
	checker := health.NewChecker(8, quiet)
	defer checker.Close()
	statuses, ready := checker.Sync(state.Targets(cfg))
	<-ready
	snapshot, err := state.Build(cfg, statuses, 1)
	if err != nil {
		t.Fatal(err)
	}
	var snap atomic.Pointer[state.Snapshot]
	snap.Store(snapshot)

	srv := New(&snap, Options{MaxUDPSize: 1232, MaxTCPConns: 4, TCPIdle: time.Second}, quiet)
	if err := srv.Start([]string{"127.0.0.1:0"}, nil); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := srv.Addrs()[0].String()

	ask := func(network string) *dns.Msg {
		t.Helper()
		c := &dns.Client{Net: network, Timeout: time.Second}
		r, _, err := c.Exchange(newQuery("app.example.com.", dns.TypeA), addr)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		return r
	}
	for _, network := range []string{"udp", "tcp"} {
		if r := ask(network); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
			t.Fatalf("%s: want the backend, got\n%v", network, r)
		}
	}

	_ = backend.Close()
	deadline := time.Now().Add(5 * time.Second)
	for ask("udp").Rcode != dns.RcodeServerFailure {
		if time.Now().After(deadline) {
			t.Fatal("answer never reflected the backend going down")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
