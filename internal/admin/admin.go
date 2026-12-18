// Package admin serves the operator HTTP endpoints: liveness, readiness,
// Prometheus metrics, the JSON status API the UI consumes, and pprof.
// It binds to localhost by default. It is not hardened for the internet.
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

	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/querylog"
	"github.com/BulzN/gslbd/internal/state"
	"github.com/BulzN/gslbd/internal/telemetry"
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
	Pins        *state.Pins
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
	if o.Pins == nil {
		o.Pins, _ = state.OpenPins("") // in memory, never fails
	}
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
	// Backend pins, HAProxy's "set server state" and Vinyl's
	// backend.set_health: PUT /api/v1/pins/<address>?state=auto|up|drain.
	// The address is pinned in every domain that lists it.
	mux.HandleFunc("GET /api/v1/pins", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, o.Pins.List())
	})
	mux.HandleFunc("PUT /api/v1/pins/{addr}", func(w http.ResponseWriter, r *http.Request) {
		if !fromLoopback(r) {
			http.Error(w, "pins are accepted from loopback only", http.StatusForbidden)
			return
		}
		a, err := netip.ParseAddr(r.PathValue("addr"))
		if err != nil {
			http.Error(w, "addr: "+err.Error(), http.StatusBadRequest)
			return
		}
		pin, ok := state.ParsePin(r.URL.Query().Get("state"))
		if !ok {
			http.Error(w, "state: one of auto, up, drain", http.StatusBadRequest)
			return
		}
		if !snap.Load().HasBackend(a) {
			http.Error(w, "no domain lists "+a.String(), http.StatusNotFound)
			return
		}
		if err := o.Pins.Set(a, pin); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, o.Pins.List())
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
	Addr     string `json:"addr"`
	Weight   uint32 `json:"weight"`
	Priority uint32 `json:"priority"`
	Region   string `json:"region,omitempty"`
	Checked  bool   `json:"checked"`       // false: no health check configured
	Up       bool   `json:"up"`            // what DNS is serving (majority, when peers are set)
	LocalUp  bool   `json:"local_up"`      // this process's probe; peers vote on this, not on up
	Pin      string `json:"pin,omitempty"` // operator override, absent on auto
	// With affinity only: estimated first answers since the configuration
	// was loaded, the share of the domain's answers that is, and the share
	// its weight asks for among the backends of its priority and family.
	// They are comparable when the domain has one priority and no regions.
	Answers     uint64       `json:"answers,omitempty"`
	AnswerShare float64      `json:"answer_share,omitempty"`
	WeightShare float64      `json:"weight_share,omitempty"`
	Health      *health.Info `json:"health,omitempty"`
}

func status(s *state.Snapshot) Status {
	out := Status{PID: os.Getpid(), Generation: s.Generation, LoadedAt: s.Loaded, Domains: []DomainStatus{}}
	for _, d := range s.Domains {
		ds := DomainStatus{Name: d.Name, TTL: d.TTL, MaxAnswers: d.MaxAnswers, FailOpen: d.FailOpen, Affinity: d.Affinity, UpShare: d.UpShare}
		for _, bs := range [][]state.Backend{d.V4, d.V6} {
			first := len(ds.Backends)
			for i := range bs {
				b := &bs[i]
				st := BackendStatus{Addr: b.Addr.String(), Weight: b.Weight, Priority: b.Priority, Region: s.RegionName(b.Region), Up: b.Up(), LocalUp: true}
				if pin := b.Pin(); pin != state.PinAuto {
					st.Pin = pin.String()
				}
				if b.Health != nil {
					info := b.Health.Info()
					st.Checked, st.LocalUp, st.Health = true, info.Up, &info
				}
				st.Answers = b.Answers()
				ds.Backends = append(ds.Backends, st)
			}
			shares(ds.Backends[first:], bs)
		}
		out.Domains = append(out.Domains, ds)
	}
	return out
}

// shares fills the answer and weight shares of one family of a domain with
// affinity. out holds the status of bs, in the same order.
func shares(out []BackendStatus, bs []state.Backend) {
	var answers uint64
	weight := map[uint32]uint64{} // by priority
	for i := range bs {
		answers += out[i].Answers
		weight[bs[i].Priority] += uint64(bs[i].Weight)
	}
	if answers == 0 {
		return
	}
	for i := range bs {
		out[i].AnswerShare = float64(out[i].Answers) / float64(answers)
		if w := weight[bs[i].Priority]; w > 0 {
			out[i].WeightShare = float64(bs[i].Weight) / float64(w)
		}
	}
}
