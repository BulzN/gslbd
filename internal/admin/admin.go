// Package admin serves the operator HTTP endpoints: liveness, readiness,
// Prometheus metrics, the JSON status API the UI consumes, and pprof.
// It binds to localhost by default; it is not hardened for the internet.
package admin

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"cng-gslb/internal/health"
	"cng-gslb/internal/querylog"
	"cng-gslb/internal/state"
	"cng-gslb/internal/telemetry"
)

// Options wires the admin endpoints to the daemon.
type Options struct {
	Snap     *atomic.Pointer[state.Snapshot]
	Registry *telemetry.Registry
	Ready    *atomic.Bool
	// Live is the liveness check: it must exercise the DNS data path, not
	// just this HTTP server, so a wedged DNS reader fails /healthz (the
	// role of Vinyl's manager pinging its child).
	Live        func(context.Context) error
	Generations func() []Generation
	Use         func(id uint64) error
	QueryLog    *querylog.Hub
}

// Generation is one retained configuration (Vinyl's vcl.list).
type Generation struct {
	ID       uint64    `json:"id"`
	LoadedAt time.Time `json:"loaded_at"`
	SHA256   string    `json:"sha256"`
	Domains  int       `json:"domains"`
	Active   bool      `json:"active"`
}

// Handler returns the admin HTTP handler. It is a control plane: bind it
// to localhost or a management network only.
func Handler(o Options) http.Handler {
	snap, reg, ready, live := o.Snap, o.Registry, o.Ready, o.Live
	mux := http.NewServeMux()
	// Live query log, VSL style: GET /api/v1/log?q=<query>&limit=<n> streams
	// matching answered queries as NDJSON until limit lines, the client
	// leaves, or 10 minutes pass. Nothing is recorded while nobody reads.
	mux.HandleFunc("GET /api/v1/log", func(w http.ResponseWriter, r *http.Request) {
		q, err := querylog.Parse(r.URL.Query().Get("q"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		limit := math.MaxInt
		if v := r.URL.Query().Get("limit"); v != "" {
			if limit, err = strconv.Atoi(v); err != nil || limit < 1 {
				http.Error(w, "limit: positive integer", http.StatusBadRequest)
				return
			}
		}
		rc := http.NewResponseController(w)
		sub := o.QueryLog.Subscribe(q, 1024)
		defer o.QueryLog.Unsubscribe(sub)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_ = rc.Flush()
		deadline := time.After(10 * time.Minute)
		for sent := 0; sent < limit; sent++ {
			select {
			case line := <-sub.Lines():
				// A reader that stops reading is cut off after 1s instead of
				// pinning this goroutine (and shutdown) forever.
				_ = rc.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := w.Write(line); err != nil {
					return
				}
				if rc.Flush() != nil {
					return
				}
			case <-r.Context().Done():
				return
			case <-deadline:
				return
			}
		}
	})
	mux.HandleFunc("GET /api/v1/config/generations", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, o.Generations())
	})
	mux.HandleFunc("POST /api/v1/config/use", func(w http.ResponseWriter, r *http.Request) {
		if !fromLoopback(r) {
			// ICANN KINDNS platform hardening: restrict management access.
			http.Error(w, "configuration changes are accepted from loopback only", http.StatusForbidden)
			return
		}
		id, err := strconv.ParseUint(r.URL.Query().Get("generation"), 10, 64)
		if err != nil {
			http.Error(w, "generation: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := o.Use(id); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, o.Generations())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := live(ctx); err != nil {
			http.Error(w, "dns self-check failed: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		telemetry.WritePrometheus(w, reg.Gather())
	})
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, status(snap.Load()))
	})
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	return mux
}

func fromLoopback(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// Status is the JSON document of GET /api/v1/status.
type Status struct {
	PID        int            `json:"pid"`
	Generation uint64         `json:"generation"`
	LoadedAt   time.Time      `json:"loaded_at"`
	Domains    []DomainStatus `json:"domains"`
}

// DomainStatus describes one domain.
type DomainStatus struct {
	Name       string          `json:"name"`
	TTL        uint32          `json:"ttl"`
	MaxAnswers int             `json:"max_answers"`
	FailOpen   bool            `json:"fail_open"`
	Affinity   bool            `json:"affinity"`
	UpShare    float64         `json:"up_threshold"`
	Backends   []BackendStatus `json:"backends"`
}

// BackendStatus describes one backend.
type BackendStatus struct {
	Addr     string       `json:"addr"`
	Weight   uint32       `json:"weight"`
	Priority uint32       `json:"priority"`
	Region   string       `json:"region,omitempty"`
	Checked  bool         `json:"checked"` // false: no health check configured
	Up       bool         `json:"up"`
	Health   *health.Info `json:"health,omitempty"`
}

func status(s *state.Snapshot) Status {
	out := Status{PID: os.Getpid(), Generation: s.Generation, LoadedAt: s.Loaded, Domains: []DomainStatus{}}
	for _, d := range s.Domains {
		ds := DomainStatus{Name: d.Name, TTL: d.TTL, MaxAnswers: d.MaxAnswers, FailOpen: d.FailOpen, Affinity: d.Affinity, UpShare: d.UpShare}
		for _, bs := range [][]state.Backend{d.V4, d.V6} {
			for i := range bs {
				b := &bs[i]
				st := BackendStatus{Addr: b.Addr.String(), Weight: b.Weight, Priority: b.Priority, Region: s.RegionName(b.Region), Up: b.Up()}
				if b.Health != nil {
					info := b.Health.Info()
					st.Checked, st.Health = true, &info
				}
				ds.Backends = append(ds.Backends, st)
			}
		}
		out.Domains = append(out.Domains, ds)
	}
	return out
}
