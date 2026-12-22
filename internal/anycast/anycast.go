// Package anycast announces the DNS service prefixes while gslbd is ready
// and its DNS path answers, and withdraws them when it is not, by putting
// routes into a kernel routing table that the host's BGP daemon (BIRD, FRR)
// exports. It speaks no BGP itself.
//
// The routes go through a TUN device that gslbd opens and never makes
// persistent, so the device, and every route through it, lives exactly as
// long as the process: a crash, a SIGKILL or an OOM kill withdraws the
// prefixes with no cleanup code running. A process that hangs keeps its
// routes, as an embedded BGP speaker whose keepalive goroutine still runs
// would; the watchdog that restarts a hung gslbd (systemd WatchdogSec, a
// Kubernetes liveness probe on /healthz) is what withdraws them then.
package anycast

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BulzN/gslbd/internal/telemetry"
)

// Rise and Fall are how many checks in a row it takes to announce and to
// withdraw. A withdrawal moves every resolver of the site to another one,
// so one lost self-check does not cause it.
const (
	Rise = 2
	Fall = 3
)

// Routes is what puts the prefixes into the kernel and takes them out. Both
// methods are idempotent.
type Routes interface {
	Announce() error
	Withdraw() error
}

// Speaker decides when to announce.
type Speaker struct {
	routes   Routes
	prefixes []netip.Prefix
	log      *slog.Logger

	mu        sync.Mutex
	announced atomic.Bool
	changes   atomic.Uint64
	stopped   bool // after Stop, nothing is announced again
}

// NewSpeaker returns a Speaker that starts withdrawn.
func NewSpeaker(r Routes, prefixes []netip.Prefix, log *slog.Logger) *Speaker {
	return &Speaker{routes: r, prefixes: prefixes, log: log}
}

// Checker runs the checks that decide the announcement. ready is the
// daemon's readiness, which withdraws at once when false; healthy is the
// DNS self-check, which withdraws after Fall failures and announces after
// Rise successes.
type Checker struct {
	s        *Speaker
	interval time.Duration
	ready    func() bool
	healthy  func(context.Context) error
	ok, bad  int
}

// Checker returns the checks for s. The first success announces: the
// daemon only starts them once it is ready and has probed its backends,
// and in a SIGUSR2 upgrade the old process withdraws as soon as this one
// reports ready, so waiting for Rise would leave a gap.
func (s *Speaker) Checker(interval time.Duration, ready func() bool, healthy func(context.Context) error) *Checker {
	return &Checker{s: s, interval: interval, ready: ready, healthy: healthy, ok: Rise - 1}
}

// Step runs one check and acts on it.
func (c *Checker) Step(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, c.interval)
	err := c.healthy(cctx)
	cancel()
	switch {
	case !c.ready():
		c.ok, c.bad = 0, Fall
		c.s.set(false, "not ready")
	case err != nil:
		c.ok, c.bad = 0, c.bad+1
		if c.bad >= Fall {
			c.s.set(false, "dns self-check failing: "+err.Error())
		}
	default:
		c.ok, c.bad = c.ok+1, 0
		if c.ok >= Rise {
			c.s.set(true, "ready and answering")
		}
	}
}

// Run calls Step every interval until ctx ends.
func (c *Checker) Run(ctx context.Context) {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		c.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Stop withdraws for good: shutdown, so the network moves resolvers away
// while this process still answers what reaches it.
func (s *Speaker) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.set(false, "shutting down")
}

func (s *Speaker) set(up bool, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if up && s.stopped || up == s.announced.Load() {
		return
	}
	f, verb := s.routes.Withdraw, "withdrawn"
	if up {
		f, verb = s.routes.Announce, "announced"
	}
	if err := f(); err != nil {
		s.log.Error("anycast: routes not "+verb, "prefixes", s.prefixes, "err", err)
		return
	}
	s.announced.Store(up)
	s.changes.Add(1)
	s.log.Info("anycast: prefixes "+verb, "prefixes", s.prefixes, "reason", why)
}

// Announced reports whether the prefixes are in the kernel table.
func (s *Speaker) Announced() bool { return s.announced.Load() }

// Collect reports the announcement (fixed cardinality: 2 series).
func (s *Speaker) Collect(add func(telemetry.Metric)) {
	v := int64(0)
	if s.announced.Load() {
		v = 1
	}
	add(telemetry.Metric{Name: "gslb.anycast.announced", Unit: "1", Help: "1 while the anycast prefixes are announced.", Kind: telemetry.Gauge, Points: []telemetry.Point{{Value: v}}})
	add(telemetry.Metric{Name: "gslb.anycast.changes", Unit: "{change}", Help: "Announcements and withdrawals of the anycast prefixes.", Kind: telemetry.Sum, Points: []telemetry.Point{{Value: int64(s.changes.Load())}}}) //nolint:gosec // counter fits
}
