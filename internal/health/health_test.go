package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BulzN/gslbd/internal/qos"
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

func TestExpectBody(t *testing.T) {
	var body atomic.Value
	body.Store("status: ready")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body.Load().(string)) // always 200
	}))
	defer srv.Close()
	c := NewChecker(4, quiet)
	defer c.Close()
	spec := fastSpec("http")
	spec.ExpectBody = "ready"
	target := Target{Addr: netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://")), Spec: spec}
	statuses, ready := c.Sync([]Target{target})
	st := statuses[target]
	<-ready
	if !st.Up() {
		t.Fatalf("body has the text but the check is down: %+v", st.Info())
	}
	body.Store("status: degraded")
	waitFor(t, "down on a 200 whose body lacks the text", func() bool { return !st.Up() })
	if e := st.Info().Error; !strings.Contains(e, `body does not contain "ready"`) {
		t.Fatalf("error = %q", e)
	}
	body.Store("ready")
	waitFor(t, "up again", st.Up)
}

// The text must be found within the first 4 KiB, which bounds the read.
func TestExpectBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 5000)+"ready")
	}))
	defer srv.Close()
	c := NewChecker(4, quiet)
	defer c.Close()
	spec := fastSpec("http")
	spec.ExpectBody = "ready"
	target := Target{Addr: netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://")), Spec: spec}
	statuses, ready := c.Sync([]Target{target})
	<-ready
	if statuses[target].Up() {
		t.Fatal("text after the first 4 KiB was found")
	}
}

// detection measures how long a backend that has just died takes to be
// marked down.
func detection(t *testing.T, fast time.Duration) time.Duration {
	t.Helper()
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
	spec := Spec{Type: "tcp", Interval: 300 * time.Millisecond, FastInterval: fast, Timeout: 100 * time.Millisecond, Rise: 1, Fall: 4}
	target := Target{Addr: netip.MustParseAddrPort(l.Addr().String()), Spec: spec}
	statuses, ready := c.Sync([]Target{target})
	st := statuses[target]
	<-ready
	if !st.Up() {
		t.Fatal("not up")
	}
	// Let the probe cycle settle so the failure does not land at a lucky moment.
	time.Sleep(350 * time.Millisecond)
	_ = l.Close()
	start := time.Now()
	deadline := start.Add(5 * time.Second)
	for st.Up() {
		if time.Now().After(deadline) {
			t.Fatal("never marked down")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// fast_interval shortens detection: fall 4 at a 300 ms interval needs three
// full gaps after the first failure, about 0.9 s or more, and the same check
// with a 20 ms fast interval needs one gap plus three short ones.
func TestFastInterval(t *testing.T) {
	slow := detection(t, 0)
	fast := detection(t, 20*time.Millisecond)
	t.Logf("fall 4, interval 300ms: %v without fast_interval, %v with 20ms", slow, fast)
	if slow < 700*time.Millisecond {
		t.Errorf("without fast_interval detection took %v, want at least 3 gaps", slow)
	}
	if fast > 550*time.Millisecond {
		t.Errorf("with fast_interval detection took %v, want one gap and a little", fast)
	}
}

// verdicts feeds probes lost as the Gilbert channel g to the detector for n
// probes, and returns the share of probes made while the verdict was up and
// the number of times it went down.
func verdicts(sp Spec, g qos.Gilbert, n int, seed uint64) (upShare float64, downs int) {
	r := rand.New(rand.NewPCG(seed, 7))
	var d detector
	up, bad, upProbes := true, false, 0
	for range n {
		if bad {
			bad = r.Float64() >= g.B
		} else {
			bad = r.Float64() < g.A
		}
		if up {
			upProbes++
		}
		d.add(&sp, !bad)
		if next := d.next(&sp, up); next != up {
			up = next
			d.score = 0
			if !up {
				downs++
			}
		}
	}
	return float64(upProbes) / float64(n), downs
}

// The decision code against the chain that predicts it, with no clock: a
// backend losing a quarter of its probes is served almost always by the
// consecutive counter and about a third of the time by the cusum, as qos.Duty
// says, and the false downs of a healthy backend come as often as the chain
// says, in bursts as well.
func TestDetectorsMatchTheirChains(t *testing.T) {
	cons := Spec{Rise: 2, Fall: 3}
	cu := qos.NewCusum(0.01, 0.25, 43200)
	cusum := Spec{Rise: 8, CusumFail: cu.Fail, CusumSucc: cu.Succ, CusumH: cu.H}
	gray := qos.Independent(0.25)

	const n = 2_000_000
	gotC, _ := verdicts(cons, gray, n, 1)
	gotU, _ := verdicts(cusum, gray, n, 1)
	wantC, wantU := qos.DutyConsecutive(gray, 2, 3), cu.Duty(gray, 8)
	t.Logf("25%% loss, served: consecutive %.3f (chain %.3f), cusum %.3f (chain %.3f)", gotC, wantC, gotU, wantU)
	if math.Abs(gotC-wantC) > 0.01 || math.Abs(gotU-wantU) > 0.01 {
		t.Errorf("duty differs from the chain")
	}

	// False downs: a healthy backend whose probes are lost 5% in bursts of 4,
	// against a cusum set loosely enough to alarm often enough to count.
	burst := qos.NewGilbert(0.05, 4)
	loose := qos.NewCusum(0.05, 0.4, 3000)
	for name, c := range map[string]struct {
		sp   Spec
		want float64 // probes between false downs
	}{
		"consecutive": {cons, burst.Cycle(2, 3)},
		"cusum":       {Spec{Rise: 3, CusumFail: loose.Fail, CusumSucc: loose.Succ, CusumH: loose.H}, loose.ToAlarm(burst) + burst.ToRise(3)},
	} {
		_, downs := verdicts(c.sp, burst, n, 2)
		want := float64(n) / c.want
		t.Logf("%s, 5%% loss in bursts of 4: %d false downs, chain says %.0f", name, downs, want)
		if math.Abs(float64(downs)-want) > 5*math.Sqrt(want)+2 {
			t.Errorf("%s: %d false downs, chain says %.0f", name, downs, want)
		}
	}
}

// A dead backend: the cusum needs the failures that fill it, as many as fall.
func TestCusumDetectsADeadBackend(t *testing.T) {
	cu := qos.NewCusum(0.01, 0.25, 43200)
	sp := Spec{Rise: 8, CusumFail: cu.Fail, CusumSucc: cu.Succ, CusumH: cu.H}
	var d detector
	n := 0
	for d.next(&sp, true) && n < 1000 { // the bound keeps a broken detector from hanging the test
		d.add(&sp, false)
		n++
	}
	if want := (cu.H + cu.Fail - 1) / cu.Fail; n != want {
		t.Errorf("down after %d failures, want %d", n, want)
	}
	t.Logf("a dead backend is down after %d probes with cusum %+v", n, cu)
}
