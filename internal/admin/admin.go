// Package admin serves the operator HTTP endpoints: liveness, readiness,
// Prometheus metrics, the JSON status and override API, the operator page
// (page.go: HTML and forms, no JavaScript), and pprof.
// It binds to localhost by default. It is not hardened for the internet.
package admin

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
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
	// Log records every override an operator sets: who changed what, from
	// which value. nil: slog.Default().
	Log *slog.Logger
	// Token is the shared secret a write must present. Empty refuses every
	// write. Who is the identity written to the audit log, and empty means
	// "operator". The token itself is never logged.
	Token string
	Who   string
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
	if o.Log == nil {
		o.Log = slog.Default()
	}
	mux := http.NewServeMux()
	// Live query log, VSL style: GET /api/v1/log?q=<query>&limit=<n> streams
	// matching answered queries as NDJSON until limit lines, the client
	// leaves, or 10 minutes pass. Nothing is recorded while nobody reads.
	mux.HandleFunc("GET /api/v1/log", func(w http.ResponseWriter, r *http.Request) {
		if !o.private(w, r) {
			return
		}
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
		if !o.writable(w, r) {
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
	// Operator overrides of a backend address, in every domain that lists
	// it (HAProxy's "set server state" and "set weight", gdnsd's
	// admin_state): PUT /api/v1/pins/<address>?state=auto|up|drain|down
	// &weight=<percent of the configured weight>. was_state and was_weight
	// are the values the client last saw. If either field being changed no
	// longer holds that value, the write is refused. A parameter left out
	// keeps its value. The answer is every override in place.
	mux.HandleFunc("GET /api/v1/pins", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, o.Pins.List())
	})
	// The same for a peer (health.share_overrides), with the time of each, and
	// a proof that whoever answers holds the admin token.
	mux.HandleFunc("GET /api/v1/shared", func(w http.ResponseWriter, r *http.Request) {
		m, on := o.Pins.Shared()
		nonce := r.URL.Query().Get("nonce")
		if !on || len(o.Token) < MinSharedToken || len(nonce) < 16 || len(nonce) > 64 {
			http.NotFound(w, r)
			return
		}
		body, err := json.Marshal(m)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ProofHeader, Proof(o.Token, nonce, body))
		_, _ = w.Write(body)
	})
	mux.HandleFunc("PUT /api/v1/pins/{addr}", func(w http.ResponseWriter, r *http.Request) {
		if !o.writable(w, r) {
			return
		}
		a, err := netip.ParseAddr(r.PathValue("addr"))
		if err != nil {
			http.Error(w, "addr: "+err.Error(), http.StatusBadRequest)
			return
		}
		args := r.URL.Query()
		if !args.Has("state") && !args.Has("weight") {
			http.Error(w, "give state, weight or both", http.StatusBadRequest)
			return
		}
		pin, ok := state.ParsePin(args.Get("state"))
		if args.Has("state") && !ok {
			http.Error(w, "state: one of auto, up, drain, down", http.StatusBadRequest)
			return
		}
		pct, err := strconv.ParseUint(args.Get("weight"), 10, 32)
		if args.Has("weight") && (err != nil || pct > state.MaxWeightPercent) {
			http.Error(w, "weight: percent of the configured weight, 0 to "+strconv.Itoa(state.MaxWeightPercent), http.StatusBadRequest)
			return
		}
		if !snap.Load().HasBackend(a) {
			http.Error(w, "no domain lists "+a.String(), http.StatusNotFound)
			return
		}
		if !args.Has("was_state") || !args.Has("was_weight") {
			http.Error(w, "give was_state and was_weight, the override as last read", http.StatusBadRequest)
			return
		}
		was, okWas := formOverride(args.Get("was_state"), args.Get("was_weight"))
		if !okWas {
			http.Error(w, "was_state: auto, up, drain or down; was_weight: 0 to "+strconv.Itoa(state.MaxWeightPercent), http.StatusBadRequest)
			return
		}
		var c change
		c.was = &was
		if args.Has("state") {
			c.state = &pin
		}
		if args.Has("weight") {
			w32 := uint32(pct)
			c.weight = &w32
		}
		_, _, conflict, err := o.apply(a, c, r.RemoteAddr, o.who(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if conflict {
			http.Error(w, "override changed since it was read", http.StatusConflict)
			return
		}
		writeJSON(w, o.Pins.List())
	})
	// What a backend can take, told from outside: PUT /api/v1/reports/<address>
	// ?capacity=<0..100>&ttl=<duration>. 0 takes it out, 100 ends the report,
	// and a report not renewed within ttl ends by itself, see state.Pins.Report.
	// Reporters call this every few seconds for every address, so the answer
	// is empty and only a change that takes a backend out or back is logged.
	mux.HandleFunc("GET /api/v1/reports", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, o.Pins.Reports())
	})
	mux.HandleFunc("PUT /api/v1/reports/{addr}", func(w http.ResponseWriter, r *http.Request) {
		if !o.writable(w, r) {
			return
		}
		a, err := netip.ParseAddr(r.PathValue("addr"))
		if err != nil {
			http.Error(w, "addr: "+err.Error(), http.StatusBadRequest)
			return
		}
		args := r.URL.Query()
		capacity, err := strconv.ParseUint(args.Get("capacity"), 10, 32)
		if err != nil || capacity > state.FullCapacity {
			http.Error(w, "capacity: percent the backend can serve now, 0 to "+strconv.Itoa(state.FullCapacity), http.StatusBadRequest)
			return
		}
		ttl, err := time.ParseDuration(args.Get("ttl"))
		if err != nil || ttl < minReportTTL || ttl > maxReportTTL {
			http.Error(w, "ttl: how long the report holds unless renewed, "+minReportTTL.String()+" to "+maxReportTTL.String(), http.StatusBadRequest)
			return
		}
		if !snap.Load().HasBackend(a) {
			http.Error(w, "no domain lists "+a.String(), http.StatusNotFound)
			return
		}
		before, err := o.Pins.Report(a, uint32(capacity), ttl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if (before == 0) != (capacity == 0) {
			o.Log.Info("capacity reported", "who", o.who(r), "addr", a, "from", before, "to", capacity, "ttl", ttl, "remote", r.RemoteAddr)
		}
		w.WriteHeader(http.StatusNoContent)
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
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept")
		if strings.Contains(r.Header.Get("Accept"), "application/openmetrics-text") {
			w.Header().Set("Content-Type", telemetry.OpenMetricsType)
			telemetry.WriteOpenMetrics(w, reg.Gather())
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		telemetry.WritePrometheus(w, reg.Gather())
	})
	// The page reads the status every 2 seconds, and it is linear in the
	// backends: about 300 bytes each in compact JSON, which a browser (and
	// Go's HTTP client) takes gzipped, at a tenth of that.
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		st := status(snap.Load())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Vary", "Accept-Encoding")
		if !acceptsGzip(r) {
			_ = json.NewEncoder(w).Encode(st)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzipWriters.Get().(*gzip.Writer)
		zw.Reset(w)
		_ = json.NewEncoder(zw).Encode(st)
		_ = zw.Close()
		gzipWriters.Put(zw)
	})
	// Peers (health.peers) read this node's probe verdicts here: probe
	// address:port -> up, for checked backends whose probe has answered.
	// The address alone is not enough: one IP on two ports is two probes.
	// When a nonce is given and the shared token is long enough, the answer
	// carries a Proof like /api/v1/shared.
	mux.HandleFunc("GET /api/v1/votes", func(w http.ResponseWriter, r *http.Request) {
		body, err := json.Marshal(votes(snap.Load()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if nonce := r.URL.Query().Get("nonce"); len(o.Token) >= MinSharedToken && len(nonce) >= 16 && len(nonce) <= 64 {
			w.Header().Set(ProofHeader, Proof(o.Token, nonce, body))
		}
		_, _ = w.Write(body)
	})
	pprofGate := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if o.private(w, r) {
				h(w, r)
			}
		}
	}
	mux.HandleFunc("GET /debug/pprof/", pprofGate(pprof.Index))
	mux.HandleFunc("GET /debug/pprof/cmdline", pprofGate(pprof.Cmdline))
	mux.HandleFunc("GET /debug/pprof/profile", pprofGate(pprof.Profile))
	mux.HandleFunc("GET /debug/pprof/symbol", pprofGate(pprof.Symbol))
	mux.HandleFunc("GET /debug/pprof/trace", pprofGate(pprof.Trace))
	servePage(mux, &o)
	// A browser on the operator's machine must not be usable to change
	// anything from another site's page (CSRF).
	return http.NewCrossOriginProtection().Handler(mux)
}

// writable admits a request that changes state, or answers 401 or 403. It
// must come from loopback (ICANN KINDNS platform hardening: restrict
// management access), name this server by an IP address or "localhost",
// and present the shared admin token. A page whose host name an attacker
// re-points at 127.0.0.1 (DNS rebinding) is same-origin to the browser, so
// the cross-origin check alone would let it through.
func (o *Options) writable(w http.ResponseWriter, r *http.Request) bool {
	if msg := refusal(r); msg != "" {
		http.Error(w, msg, http.StatusForbidden)
		return false
	}
	if o.who(r) == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="gslbd"`)
		http.Error(w, "admin token required", http.StatusUnauthorized)
		return false
	}
	return true
}

// private admits a request for the query log or a profile. On loopback it
// needs no token, and outside loopback it needs the shared admin token.
func (o *Options) private(w http.ResponseWriter, r *http.Request) bool {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && ap.Addr().Unmap().IsLoopback() {
		return true
	}
	if o.who(r) == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="gslbd"`)
		http.Error(w, "admin token required outside loopback", http.StatusUnauthorized)
		return false
	}
	return true
}

// refusal says why a request may not change anything, or "" when it may.
func refusal(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		return "changes are accepted from loopback only"
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && host != "localhost" {
		return "changes need a Host header that is an IP address or localhost"
	}
	return ""
}

// A report shorter than a second would lapse between two renewals. One longer
// than an hour is not a report any more but an override, which has its own API.
const (
	minReportTTL = time.Second
	maxReportTTL = time.Hour
)

// change is what an operator asks of one address's override: the fields to
// set (nil: leave it), and, from a page, the value it showed, so that a
// change someone else made in between is reported instead of overwritten.
type change struct {
	state  *state.Pin
	weight *uint32
	was    *state.Override // nil: no check (the JSON API)
}

// apply makes the change under the override store's lock, so the check of
// was and the write are one step, and logs it: the audit trail of who
// steered traffic by hand. conflict: a field to change no longer holds the
// value in was, and nothing was written.
func (o *Options) apply(a netip.Addr, c change, remote, who string) (before, after state.Override, conflict bool, err error) {
	err = o.Pins.Update(a, func(v state.Override) (state.Override, bool) {
		before, after = v, v
		if c.was != nil && (c.state != nil && v.State != c.was.State || c.weight != nil && v.Weight != c.was.Weight) {
			conflict = true
			return v, false
		}
		if c.state != nil {
			after.State = *c.state
		}
		if c.weight != nil {
			after.Weight = *c.weight
		}
		return after, true
	})
	if err == nil && !conflict && after != before {
		o.Log.Info("override set", "who", who, "addr", a, "from", before.String(), "to", after.String(), "remote", remote)
	}
	return before, after, conflict, err
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// gzipWriters keeps the compressors of the status (each holds about 1 MB
// of tables) across requests.
var gzipWriters = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed) // a valid level: no error
	return zw
}}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		coding, q, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.TrimSpace(coding) == "gzip" && strings.ReplaceAll(strings.TrimSpace(q), " ", "") != "q=0" {
			return true
		}
	}
	return false
}

// votes is the body of GET /api/v1/votes.
func votes(s *state.Snapshot) map[string]bool {
	m := map[string]bool{}
	for _, d := range s.Domains {
		for _, bs := range [][]state.Backend{d.V4, d.V6} {
			for i := range bs {
				if h := bs[i].Health; h != nil {
					if info := h.Info(); info.Checked {
						m[bs[i].VoteKey()] = info.Up
					}
				}
			}
		}
	}
	return m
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
	LocalUp  bool   `json:"local_up"`      // this process's probe, peers vote on this, not on up
	Pin      string `json:"pin,omitempty"` // operator override, absent on auto
	// The operator's weight override, in percent of weight, 100 when none.
	WeightPercent uint32 `json:"weight_percent"`
	// What was last reported of its capacity, in percent, 100 when nothing is.
	Capacity uint32 `json:"capacity"`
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
		ds := DomainStatus{Name: d.Name, TTL: d.TTL, MaxAnswers: d.MaxAnswers, FailOpen: d.FailOpen, Affinity: d.Affinity, UpShare: d.UpShare,
			Backends: make([]BackendStatus, 0, len(d.V4)+len(d.V6))}
		for _, bs := range [][]state.Backend{d.V4, d.V6} {
			first := len(ds.Backends)
			for i := range bs {
				b := &bs[i]
				ov := b.Override()
				st := BackendStatus{Addr: b.Addr.String(), Weight: b.Weight, Priority: b.Priority, Region: s.RegionName(b.Region), Up: b.Up(), LocalUp: true, WeightPercent: ov.Weight, Capacity: b.Capacity()}
				if ov.State != state.PinAuto {
					st.Pin = ov.State.String()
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
		w, _ := bs[i].Live()
		weight[bs[i].Priority] += w
	}
	if answers == 0 {
		return
	}
	for i := range bs {
		out[i].AnswerShare = float64(out[i].Answers) / float64(answers)
		if total := weight[bs[i].Priority]; total > 0 {
			w, _ := bs[i].Live()
			out[i].WeightShare = float64(w) / float64(total)
		}
	}
}
