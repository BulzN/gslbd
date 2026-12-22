package admin

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/health"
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
	return Handler(Options{Snap: &snap, Registry: &telemetry.Registry{}, Ready: &ready, Pins: pins, Log: log})
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// TestUI covers how the page is served: the policy and cache headers, every
// asset index.html names, and no directory listing or stale cache on a miss.
func TestUI(t *testing.T) {
	h := handler(t, snapshot(t, 1, 1, nil), nil, nil)
	rec := get(h, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<div id="root">`) {
		t.Fatalf("GET / = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != uiPolicy {
		t.Fatalf("Content-Security-Policy = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("index Cache-Control = %q", got)
	}
	assets := regexp.MustCompile(`/assets/[^"]+`).FindAllString(rec.Body.String(), -1)
	if len(assets) < 2 {
		t.Fatalf("index.html names %v, want a script and a stylesheet", assets)
	}
	for _, a := range assets {
		rec := get(h, a)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s = %d, %d bytes", a, rec.Code, rec.Body.Len())
		}
		if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "immutable") {
			t.Fatalf("%s Cache-Control = %q", a, got)
		}
		if got, want := rec.Header().Get("Content-Type"), map[bool]string{true: "text/javascript", false: "text/css"}[strings.HasSuffix(a, ".js")]; !strings.HasPrefix(got, want) {
			t.Fatalf("%s Content-Type = %q, want %s", a, got, want)
		}
	}
	if rec := get(h, "/licenses.txt"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "react-dom") || !strings.Contains(rec.Body.String(), "Elia Kuratli") {
		t.Fatalf("GET /licenses.txt = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	for _, path := range []string{"/assets/", "/assets/missing.js", "/index.html", "/ui/index.html"} {
		rec := get(h, path)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, rec.Code)
		}
		if strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
			t.Fatalf("GET %s: a miss is cached for good", path)
		}
	}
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
		req.Host, req.RemoteAddr = host, remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := put("/api/v1/pins/10.0.0.1?state=drain", "127.0.0.1:9353", "127.0.0.1:40000"); code != http.StatusOK {
		t.Fatalf("drain: %d", code)
	}
	if code := put("/api/v1/pins/10.0.0.1?weight=50", "localhost:9353", "[::1]:40001"); code != http.StatusOK {
		t.Fatalf("weight: %d", code)
	}
	if code := put("/api/v1/pins/10.0.0.2?state=down", "example.net:9353", "127.0.0.1:40002"); code != http.StatusForbidden {
		t.Fatalf("rebinding host: %d", code)
	}
	got := logs.String()
	for _, want := range []string{
		`msg="override set" addr=10.0.0.1 from=auto/100% to=drain/100% remote=127.0.0.1:40000`,
		`msg="override set" addr=10.0.0.1 from=drain/100% to=drain/50% remote=[::1]:40001`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("log lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "10.0.0.2") {
		t.Fatalf("a refused change was logged:\n%s", got)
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

// BenchmarkStatus is GET /api/v1/status, which the page reads every 2
// seconds, with 500 and 10,000 checked backends, plain and gzipped. Its
// cost is linear in the backends; it reports the bytes per answer.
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
