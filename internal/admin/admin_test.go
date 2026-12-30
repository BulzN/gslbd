package admin

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/querylog"
	"github.com/BulzN/gslbd/internal/state"
	"github.com/BulzN/gslbd/internal/telemetry"
)

// snapshot builds a configuration of n domains with per backends each, all
// health checked, every probe verdict up.
func snapshot(tb testing.TB, n, per int, pins *state.Pins) *state.Snapshot {
	tb.Helper()
	var b strings.Builder
	b.WriteString("zones: [{name: gslb.test, ns: [ns1.example.net]}]\n")
	b.WriteString("checks: {web: {type: http, path: /health, interval: 1s, timeout: 500ms}}\ndomains:\n")
	for d := range n {
		fmt.Fprintf(&b, "  - name: d%05d.gslb.test\n    check: web\n    backends:\n", d)
		for i := range per {
			fmt.Fprintf(&b, "      - {addr: 10.%d.%d.%d, port: 8080}\n", d/256, d%256, i+1)
		}
	}
	cfg, err := config.Parse([]byte(b.String()))
	if err != nil {
		tb.Fatal(err)
	}
	statuses := map[health.Target]*health.Status{}
	for _, t := range state.Targets(cfg) {
		st := &health.Status{}
		st.Force(true)
		statuses[t] = st
	}
	s, err := state.BuildPinned(cfg, statuses, pins, 1)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func handler(tb testing.TB, s *state.Snapshot, pins *state.Pins, log *slog.Logger) http.Handler {
	tb.Helper()
	var snap atomic.Pointer[state.Snapshot]
	snap.Store(s)
	var ready atomic.Bool
	ready.Store(true)
	return Handler(Options{Snap: &snap, Registry: &telemetry.Registry{}, Ready: &ready, Pins: pins, Log: log, Token: "test-token", Who: "tester"})
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// TestOverrideLogged: every accepted change of an override is logged with
// its address, the value before and after, and where the request came from.
// A refused one changes nothing and logs nothing.
func TestOverrideLogged(t *testing.T) {
	pins, _ := state.OpenPins("")
	var logs bytes.Buffer
	h := handler(t, snapshot(t, 2, 2, pins), pins, slog.New(slog.NewTextHandler(&logs, nil)))
	put := func(target, host, remote string) int {
		req := httptest.NewRequest(http.MethodPut, target, nil)
		req.Header.Set("Authorization", "Bearer test-token")
		req.Host, req.RemoteAddr = host, remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := put("/api/v1/pins/10.0.0.1?state=drain&was_state=auto&was_weight=100", "127.0.0.1:9353", "127.0.0.1:40000"); code != http.StatusOK {
		t.Fatalf("drain: %d", code)
	}
	if code := put("/api/v1/pins/10.0.0.1?weight=50&was_state=drain&was_weight=100", "localhost:9353", "[::1]:40001"); code != http.StatusOK {
		t.Fatalf("weight: %d", code)
	}
	if code := put("/api/v1/pins/10.0.0.2?state=down&was_state=auto&was_weight=100", "example.net:9353", "127.0.0.1:40002"); code != http.StatusForbidden {
		t.Fatalf("rebinding host: %d", code)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/pins/10.0.0.1?state=up&was_state=drain&was_weight=50", nil)
	req.Host, req.RemoteAddr = "127.0.0.1:9353", "127.0.0.1:40003"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("write without token: %d", rec.Code)
	}
	if code := put("/api/v1/pins/10.0.0.1?state=up&was_state=auto&was_weight=100", "127.0.0.1:9353", "127.0.0.1:40004"); code != http.StatusConflict {
		t.Fatalf("stale write: %d", code)
	}
	got := logs.String()
	for _, want := range []string{
		`msg="override set" who=tester addr=10.0.0.1 from=auto/100% to=drain/100% remote=127.0.0.1:40000`,
		`msg="override set" who=tester addr=10.0.0.1 from=drain/100% to=drain/50% remote=[::1]:40001`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("log lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "10.0.0.2") {
		t.Fatalf("a refused change was logged:\n%s", got)
	}
}

func TestPrivateEndpointsAndVoteProof(t *testing.T) {
	pins, _ := state.OpenPins("")
	var snap atomic.Pointer[state.Snapshot]
	snap.Store(snapshot(t, 1, 1, pins))
	var ready atomic.Bool
	ready.Store(true)
	token := strings.Repeat("test-token-", 3)
	h := Handler(Options{Snap: &snap, Registry: &telemetry.Registry{}, Ready: &ready, QueryLog: querylog.NewHub(), Pins: pins, Token: token})

	for _, path := range []string{"/api/v1/log?limit=1&q=rcode+==+NOPE", "/debug/pprof/", "/debug/pprof/cmdline"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.0.2.10:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("remote %s without token = %d, want 401", path, rec.Code)
		}
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.0.2.10:40000"
		req.Header.Set("Authorization", "Bearer "+token)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusUnauthorized {
			t.Fatalf("remote %s with token = 401", path)
		}
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:40000"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusUnauthorized {
			t.Fatalf("loopback %s without token = 401", path)
		}
	}

	nonce := strings.Repeat("nonce-", 3)
	rec := get(h, "/api/v1/votes?nonce="+nonce)
	if rec.Code != http.StatusOK || rec.Header().Get(ProofHeader) != Proof(token, nonce, rec.Body.Bytes()) {
		t.Fatalf("votes proof = %q, body = %s", rec.Header().Get(ProofHeader), rec.Body.String())
	}
}

// discard is a ResponseWriter that counts what it is sent, like a real
// connection would take it: no buffer that grows.
type discard struct {
	h http.Header
	n int
}

func (d *discard) Header() http.Header         { return d.h }
func (d *discard) Write(p []byte) (int, error) { d.n += len(p); return len(p), nil }
func (d *discard) WriteHeader(int)             {}

// BenchmarkStatus is GET /api/v1/status, which peers of 0.1 and scripts
// read, with 500 and 10,000 checked backends, plain and gzipped. Its
// cost is linear in the backends, and it reports the bytes per answer.
func BenchmarkStatus(b *testing.B) {
	for _, n := range []int{100, 2000} {
		for _, enc := range []string{"", "gzip"} {
			b.Run(fmt.Sprintf("backends=%d/encoding=%s", n*5, enc), func(b *testing.B) {
				h := handler(b, snapshot(b, n, 5, nil), nil, nil)
				req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
				req.Header.Set("Accept-Encoding", enc)
				w := &discard{h: http.Header{}}
				h.ServeHTTP(w, req)
				size := w.n
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					h.ServeHTTP(&discard{h: http.Header{}}, req)
				}
				b.ReportMetric(float64(size), "bytes/answer")
			})
		}
	}
}
