// Package health runs active health checks and publishes their verdicts as
// atomics, so that the DNS hot path reads health with one atomic load per
// backend: no map, no lock, no string key.
//
// Concurrency model:
//   - one goroutine per unique target (address + check spec), owning its
//     rise/fall counters, so they need no synchronisation;
//   - a global semaphore caps probes in flight, bounding sockets and file
//     descriptors no matter how many targets exist;
//   - jittered intervals so thousands of probes never fire in lockstep;
//   - a target shared by several domains is probed once.
package health

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BulzN/gslbd/internal/telemetry"
)

// Spec describes how to probe a target. It is comparable, so a Target can be
// a map key and identical probes are deduplicated.
type Spec struct {
	Type          string // tcp, udp, http, https, dns
	Send          string // tcp, udp: written after connecting
	Query         string // dns: name to ask for, fully qualified
	QType         uint16 // dns: record type to ask for
	Path          string
	Host          string
	ExpectLo      int
	ExpectHi      int
	Interval      time.Duration
	FastInterval  time.Duration // probe gap while the verdict is in doubt, 0 means Interval
	Timeout       time.Duration
	ExpectBody    string // must appear in the first 4 KiB of the body (http, https), of what the backend sends (tcp, udp), or in an answer record (dns)
	Rise          int
	Fall          int
	TLSSkipVerify bool
	// With the cusum detector (internal/qos): a failure adds CusumFail to the
	// score, a success takes off CusumSucc, down at CusumH. All zero: the
	// consecutive detector, down after Fall failures in a row.
	CusumFail, CusumSucc, CusumH int
}

// Target is one thing to probe.
type Target struct {
	Addr netip.AddrPort
	Spec Spec
}

// Info is the diagnostic state of a target, for the status API.
type Info struct {
	Up        bool          `json:"up"`
	Checked   bool          `json:"checked"` // at least one probe completed
	LastCheck time.Time     `json:"last_check"`
	Latency   time.Duration `json:"latency_ns"`
	Error     string        `json:"error,omitempty"`
	Since     time.Time     `json:"since"` // time of the last state change
}

// Status is the published verdict for a target. Up is safe to call from any
// goroutine at any rate.
type Status struct {
	up      atomic.Bool
	upSince atomic.Int64 // Mono() of the last transition to up; 0 if never
	info    atomic.Pointer[Info]
	// quorum, when set, makes Up report serve instead of the local probe.
	// serve is the majority decision. The local probe stays in Info.
	quorum atomic.Bool
	serve  atomic.Bool
}

// Up reports the verdict DNS should use. With no peers configured that is
// the local probe. With peers, it is the last majority decision.
func (s *Status) Up() bool {
	if s.quorum.Load() {
		return s.serve.Load()
	}
	return s.up.Load()
}

// UseQuorum switches Up to the majority bit. The first switch copies the
// local verdict so DNS does not see a false down before the first vote.
func (s *Status) UseQuorum(on bool) {
	if on && !s.quorum.Load() {
		s.serve.Store(s.up.Load())
	}
	s.quorum.Store(on)
}

// SetServing records the majority decision. It does not change the local probe.
func (s *Status) SetServing(up bool) { s.serve.Store(up) }

// UpSince returns the Mono() time of the last transition to up, 0 if none.
func (s *Status) UpSince() int64 { return s.upSince.Load() }

// Force sets the verdict without probing, recording a transition like a
// probe would. Tests use it; a running probe overwrites it.
func (s *Status) Force(up bool) { s.set(up) }

func (s *Status) set(up bool) {
	if up && !s.up.Load() {
		s.upSince.Store(Mono())
	}
	s.up.Store(up)
}

var epoch = time.Now()

// Mono returns monotonic nanoseconds since process start, never 0.
func Mono() int64 { return int64(time.Since(epoch)) + 1 }

// Info returns the latest diagnostic state.
func (s *Status) Info() Info {
	if p := s.info.Load(); p != nil {
		return *p
	}
	return Info{}
}

// Checker owns the probe goroutines.
type Checker struct {
	// Dial opens probe connections; nil: a net.Dialer. Set before the first
	// Sync. The deterministic simulator (internal/sim) puts a simulated
	// network here.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	log *slog.Logger
	sem chan struct{}

	results  [3]atomic.Uint64 // by resultSuccess, resultFailure, resultLocal
	duration telemetry.Histogram
	durShard *telemetry.HistShard

	mu     sync.Mutex // guards probes; only taken on Sync and Close
	probes map[Target]*probe
	wg     sync.WaitGroup
}

type probe struct {
	status *Status
	cancel context.CancelFunc
}

// NewChecker returns a Checker allowing maxInFlight concurrent probes.
func NewChecker(maxInFlight int, log *slog.Logger) *Checker {
	c := &Checker{
		log:    log,
		sem:    make(chan struct{}, maxInFlight),
		probes: map[Target]*probe{},
	}
	c.durShard = c.duration.Shard() // probes are rare: one shared shard is enough
	return c
}

const (
	resultSuccess = iota
	resultFailure
	resultLocal
)

var resultNames = [...]string{"success", "failure", "local_error"}

// Collect reports probe outcomes and latency (fixed cardinality: 3 + 1).
func (c *Checker) Collect(add func(telemetry.Metric)) {
	pts := make([]telemetry.Point, len(resultNames))
	for i, n := range resultNames {
		pts[i] = telemetry.Point{Attrs: []telemetry.Attr{{Key: "result", Value: n}}, Value: int64(c.results[i].Load())} //nolint:gosec // counters fit
	}
	add(telemetry.Metric{Name: "gslb.health.checks", Unit: "{check}", Help: "Health probes by result. local_error: the prober's own resources failed (not counted against the backend).", Kind: telemetry.Sum, Points: pts})
	add(telemetry.Metric{Name: "gslb.health.check.duration", Unit: "s", Help: "Health probe duration.", Kind: telemetry.ExpHistogram, Points: []telemetry.Point{{Hist: c.duration.Point()}}})
	c.mu.Lock()
	n := len(c.probes)
	c.mu.Unlock()
	add(telemetry.Metric{Name: "gslb.health.targets", Unit: "{target}", Help: "Distinct probed targets.", Kind: telemetry.Gauge, Points: []telemetry.Point{{Value: int64(n)}}})
}

// isLocal reports errors caused by the prober's host, not the backend:
// out of file descriptors, buffers, memory or ephemeral ports, or the
// process having been frozen while the probe ran. Counting
// them as backend failures would let a local resource leak fail every
// backend at once.
func isLocal(err error) bool {
	if errors.Is(err, errStalled) {
		return true
	}
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Sync makes the running probes match targets: new targets start, missing
// ones stop, unchanged ones keep running with their state, so a reload never
// resets health. It returns the status of every target and a channel closed
// once every newly started probe has completed its first check.
func (c *Checker) Sync(targets []Target) (map[Target]*Status, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()

	want := make(map[Target]bool, len(targets))
	statuses := make(map[Target]*Status, len(targets))
	var first sync.WaitGroup

	for _, t := range targets {
		want[t] = true
		if p, ok := c.probes[t]; ok {
			statuses[t] = p.status
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		p := &probe{status: &Status{}, cancel: cancel}
		c.probes[t] = p
		statuses[t] = p.status
		first.Add(1)
		c.wg.Add(1)
		go c.run(ctx, t, p.status, sync.OnceFunc(first.Done))
	}
	for t, p := range c.probes {
		if !want[t] {
			p.cancel()
			delete(c.probes, t)
		}
	}

	ready := make(chan struct{})
	go func() { first.Wait(); close(ready) }()
	return statuses, ready
}

// Close stops every probe and waits for them to exit.
func (c *Checker) Close() {
	c.mu.Lock()
	for t, p := range c.probes {
		p.cancel()
		delete(c.probes, t)
	}
	c.mu.Unlock()
	c.wg.Wait()
}

func (c *Checker) run(ctx context.Context, t Target, st *Status, firstDone func()) {
	defer c.wg.Done()
	defer firstDone() // also on early cancel, so Sync's channel always closes

	check := c.newCheckFunc(t)
	var det detector
	var logWindow time.Time
	var logged, suppressed int
	timer := time.NewTimer(0) // first probe immediately
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		start := time.Now()
		ran, err := c.probeOnce(ctx, t.Spec.Timeout, check)
		if ctx.Err() != nil {
			return
		}
		err = classifyStall(err, ran, t.Spec.Timeout)
		c.durShard.Record(time.Since(start))
		switch {
		case err == nil:
			c.results[resultSuccess].Add(1)
			det.add(&t.Spec, true)
		case isLocal(err):
			// Says nothing about the backend: keep the verdict and counters.
			c.results[resultLocal].Add(1)
			prev := st.info.Load()
			info := &Info{Up: st.up.Load(), Checked: prev != nil, LastCheck: start, Latency: time.Since(start), Error: "local: " + err.Error()}
			if prev != nil {
				info.Since = prev.Since
			}
			st.info.Store(info)
			firstDone()
			timer.Reset(jitter(t.Spec.Interval))
			continue
		default:
			c.results[resultFailure].Add(1)
			det.add(&t.Spec, false)
		}

		prev := st.info.Load()
		up := st.up.Load()
		if prev == nil { // first observation decides, no hysteresis
			up = err == nil
		} else {
			up = det.next(&t.Spec, up)
		}
		if up != st.up.Load() {
			det.score = 0 // a new verdict starts a new sum
		}

		info := &Info{Up: up, Checked: true, LastCheck: start, Latency: time.Since(start)}
		if err != nil {
			info.Error = err.Error()
		}
		info.Since = start
		if prev != nil && prev.Up == up {
			info.Since = prev.Since
		}
		st.set(up)
		st.info.Store(info)
		if prev != nil && prev.Up != up {
			// At most 5 transition logs per target per minute: a flapping
			// backend must not turn into a log flood during an incident.
			if time.Since(logWindow) > time.Minute {
				if suppressed > 0 {
					c.log.Warn("health transitions suppressed", "target", t.Addr.String(), "count", suppressed)
				}
				logWindow, logged, suppressed = start, 0, 0
			}
			if logged < 5 {
				logged++
				c.log.Info("health changed", "target", t.Addr.String(), "type", t.Spec.Type, "up", up, "error", info.Error)
			} else {
				suppressed++
			}
		}
		firstDone()

		// While the verdict is in doubt (a streak against it has begun but
		// not finished) probe at the fast interval, so a real change is
		// confirmed sooner without probing a steady backend any harder.
		gap := t.Spec.Interval
		if f := t.Spec.FastInterval; f > 0 && ((up && det.failRun > 0) || (!up && det.okRun > 0)) {
			gap = f
		}
		timer.Reset(jitter(gap))
	}
}

// probeOnce runs one check under the global concurrency limit.
// It returns how long the check itself ran, excluding the wait for a slot.
func (c *Checker) probeOnce(ctx context.Context, timeout time.Duration, check checkFunc) (time.Duration, error) {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	defer func() { <-c.sem }()
	// The deadline is computed from the same clock reading that the run time
	// is measured from. A process frozen after the deadline was armed but
	// before the start was read would otherwise wake with the deadline long
	// past and a run time of microseconds, and classifyStall would blame
	// the backend. TestChaosFreezeThaw caught it: a probe started as SIGSTOP
	// arrived failed with "context deadline exceeded" after 112 µs, and with
	// fall 1 the healthy backend went down (3 of 31 runs in a 4-CPU
	// container, 1 of 120 on the CI runner).
	start := time.Now()
	ctx, cancel := context.WithDeadline(ctx, start.Add(timeout))
	defer cancel()
	err := check(ctx)
	return time.Since(start), err
}

// stallSlack is how far past its own timeout a check may finish before the
// prober, not the backend, is presumed to have been stalled: the context
// ends a check within milliseconds of its deadline unless the whole
// process was frozen (SIGSTOP, VM pause, CPU starvation).
const stallSlack = 250 * time.Millisecond

var errStalled = errors.New("prober stalled past the probe timeout")

// classifyStall marks a failed check that ran well past its own timeout
// as a prober stall, which isLocal then keeps from counting against the
// backend.
func classifyStall(err error, ran, timeout time.Duration) error {
	if err != nil && ran > timeout+stallSlack {
		return fmt.Errorf("%w (%v for a %v timeout): %w", errStalled, ran.Round(time.Millisecond), timeout, err)
	}
	return err
}

// jitter spreads d by +-10% so probes do not synchronise.
func jitter(d time.Duration) time.Duration {
	spread := int64(d / 5)
	if spread <= 0 {
		return d
	}
	return d - time.Duration(spread/2) + time.Duration(rand.Int64N(spread))
}

type checkFunc func(context.Context) error

func (c *Checker) newCheckFunc(t Target) checkFunc {
	addr := t.Addr.String()
	base := c.Dial
	if base == nil {
		base = new(net.Dialer).DialContext
	}
	// Every dial ends with its probe. net/http keeps dialling in the
	// background after the request is cancelled, and a plain net.Dialer has
	// no timeout of its own: each probe of a blackholed backend would leave a
	// goroutine and a SYN_SENT socket for the kernel's connect timeout
	// (~127 s on Linux), thousands during a partition. Found by the
	// deterministic simulation (internal/sim, invariant I9).
	limit := t.Spec.Timeout
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		return base(ctx, network, addr)
	}
	switch t.Spec.Type {
	case "tcp", "udp":
		return streamCheck(dial, t.Spec.Type, addr, t.Spec.Send, t.Spec.ExpectBody)
	case "dns":
		return dnsCheck(dial, addr, t.Spec.Query, t.Spec.QType, t.Spec.ExpectBody)
	}

	// A fresh connection per probe (no keep-alive): a pooled connection can
	// stay up while new connections to the backend fail, which hides outages.
	// Proxy is nil on purpose: probes must never go through HTTP_PROXY.
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:            dial,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 64 << 10,
			TLSClientConfig: &tls.Config{
				ServerName:         t.Spec.Host,
				InsecureSkipVerify: t.Spec.TLSSkipVerify, //nolint:gosec // explicit per-check opt-in
				MinVersion:         tls.VersionTLS12,
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	url := t.Spec.Type + "://" + addr + t.Spec.Path
	lo, hi, host, want := t.Spec.ExpectLo, t.Spec.ExpectHi, t.Spec.Host, t.Spec.ExpectBody

	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		if host != "" {
			req.Host = host
		}
		req.Header.Set("User-Agent", "gslbd-health/1")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
		if resp.StatusCode < lo || resp.StatusCode > hi {
			return fmt.Errorf("status %d not in %d-%d", resp.StatusCode, lo, hi)
		}
		if want != "" && !bytes.Contains(body, []byte(want)) {
			return fmt.Errorf("body does not contain %q", want)
		}
		return nil
	}
}

// detector holds what the probes of one target have shown so far, and turns it
// into a verdict. It has no clock and no I/O, so tests can feed it outcomes.
type detector struct {
	okRun, failRun int // consecutive successes, consecutive failures
	score          int // the cusum sum, see Spec.CusumFail
}

// add counts one probe.
func (d *detector) add(sp *Spec, ok bool) {
	if ok {
		d.okRun, d.failRun = d.okRun+1, 0
		d.score = max(0, d.score-sp.CusumSucc)
		return
	}
	d.okRun, d.failRun = 0, d.failRun+1
	d.score += sp.CusumFail
}

// next is the verdict after the probes counted so far, given the one now.
// Down needs the failure rule: fall in a row, or the cusum at its threshold.
// Up needs rise successes in a row, for both detectors: a backend that loses
// part of its probes must not come back on two lucky ones.
func (d *detector) next(sp *Spec, up bool) bool {
	switch {
	case !up && d.okRun >= sp.Rise:
		return true
	case up && sp.CusumH == 0 && d.failRun >= sp.Fall:
		return false
	case up && sp.CusumH > 0 && d.score >= sp.CusumH:
		return false
	}
	return up
}
