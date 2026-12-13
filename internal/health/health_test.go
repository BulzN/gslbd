package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func fastSpec(typ string) Spec {
	// The interval is short so rise/fall transitions don't wait. The timeout
	// is not: a 15 ms budget loses to qemu scheduling and marks a live
	// httptest server down. One second still fails a server that never answers.
	return Spec{Type: typ, Path: "/", ExpectLo: 200, ExpectHi: 299, Interval: 20 * time.Millisecond, Timeout: time.Second, Rise: 1, Fall: 2}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTCPCheck(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	c := NewChecker(4, quiet)
	defer c.Close()
	target := Target{Addr: netip.MustParseAddrPort(l.Addr().String()), Spec: fastSpec("tcp")}
	statuses, ready := c.Sync([]Target{target})
	st := statuses[target]
	<-ready
	if !st.Up() {
		t.Fatalf("listener is up but status is down: %+v", st.Info())
	}
	_ = l.Close()
	waitFor(t, "down after the listener closed", func() bool { return !st.Up() })
	if st.Info().Error == "" {
		t.Fatal("down without an error recorded")
	}
}

func TestHTTPCheckAndSync(t *testing.T) {
	var code atomic.Int32
	code.Store(200)
	var hosts atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts.Store(r.Host)
		w.WriteHeader(int(code.Load()))
	}))
	defer srv.Close()

	c := NewChecker(4, quiet)
	defer c.Close()
	spec := fastSpec("http")
	spec.Host = "app.example.com"
	target := Target{Addr: netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://")), Spec: spec}
	statuses, ready := c.Sync([]Target{target})
	st := statuses[target]
	<-ready
	if !st.Up() || hosts.Load() != "app.example.com" {
		t.Fatalf("want up with Host header set, got %+v host %v", st.Info(), hosts.Load())
	}

	code.Store(503)
	waitFor(t, "down on 503", func() bool { return !st.Up() })
	if !strings.Contains(st.Info().Error, "503") {
		t.Fatalf("error should name the status: %q", st.Info().Error)
	}
	code.Store(200)
	waitFor(t, "up again on 200", func() bool { return st.Up() })

	// A reload with the same target keeps its state; a removed one stops.
	again, _ := c.Sync([]Target{target})
	if again[target] != st {
		t.Fatal("Sync replaced the status of an unchanged target")
	}
	c.Sync(nil)
	c.mu.Lock()
	n := len(c.probes)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d probes left after removing every target", n)
	}
}

func TestStallClassification(t *testing.T) {
	timeout := 100 * time.Millisecond
	backend := errors.New("connection refused")
	for _, tc := range []struct {
		ran   time.Duration
		local bool
	}{
		{50 * time.Millisecond, false},  // a fast failure is the backend's
		{120 * time.Millisecond, false}, // at the deadline: the backend's
		{2500 * time.Millisecond, true}, // far past it: the process was frozen
	} {
		err := classifyStall(backend, tc.ran, timeout)
		if isLocal(err) != tc.local || !errors.Is(err, backend) {
			t.Errorf("ran %v: local=%v (%v)", tc.ran, isLocal(err), err)
		}
	}
	if classifyStall(nil, time.Hour, timeout) != nil {
		t.Error("a success is never a stall")
	}
}

// TestBlackholeDialsEnd: probes of a backend that never answers a SYN must
// not leave dials behind. net/http keeps dialling after the request is
// cancelled; without a dial deadline of its own each probe leaked a
// goroutine (and, with a real dialer, a socket) for the kernel's connect
// timeout. Found by the deterministic simulation.
func TestBlackholeDialsEnd(t *testing.T) {
	for _, typ := range []string{"http", "tcp"} {
		t.Run(typ, func(t *testing.T) {
			var dialing atomic.Int32
			c := NewChecker(64, quiet)
			c.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
				dialing.Add(1)
				defer dialing.Add(-1)
				<-ctx.Done() // a blackhole: no answer until the deadline
				return nil, ctx.Err()
			}
			spec := fastSpec(typ)
			target := Target{Addr: netip.MustParseAddrPort("192.0.2.1:80"), Spec: spec}
			statuses, ready := c.Sync([]Target{target})
			<-ready
			waitFor(t, "down", func() bool { return !statuses[target].Up() })
			time.Sleep(5 * spec.Interval) // several probes
			c.Close()
			waitFor(t, "every dial ended", func() bool { return dialing.Load() == 0 })
			// While running, at most the probe in flight is dialling.
		})
	}
}
