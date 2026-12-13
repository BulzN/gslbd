// Package sim is gslbd's deterministic simulation (DST).
//
// It runs the real configuration parser, health checker, snapshot builder,
// DNS answer path, rate limiter and DNSSEC signer against a simulated
// world: backends that are real HTTP servers on in-memory connections, a
// network that refuses, blackholes, delays and runs out of descriptors on
// a seeded schedule, configuration reloads and resolvers sending queries.
// Every response and every health transition is checked against ground
// truth by invariants (see Run).
//
// Determinism comes from where it runs: compiled to wasip1 and executed by
// the host test (dst_test.go) under wazero, the program's only sources of
// time and randomness are host functions driven by the seed. Go's runtime
// is single-threaded there, timers fire in virtual time (a sleep advances
// the clock instantly), and map order, select choices, crypto/rand and
// maphash seeds all derive from the seed, so a seed replays bit for bit.
// Natively (go test -run Native) the same code runs, but not
// deterministically.
package sim

import (
	"context"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"
)

// Features select the fault types and subsystems of one run. Swarm testing
// (Groce et al., ISSTA 2012): each seed enables a random subset, which
// finds more bugs than enabling everything, because some faults mask
// others.
type Features uint32

const (
	FRefuse     Features = 1 << iota // backends go down: connection refused
	FBlackhole                       // connections hang until the probe times out
	FHTTP500                         // backends answer 500
	FSlow                            // latency up to 80% of the probe timeout
	FGray                            // random 500s (no ground-truth change)
	FFlap                            // rapid up/down cycles
	FEMFILE                          // the prober runs out of descriptors
	FReload                          // configuration reloads change the backend set
	FAllDown                         // every backend down at once
	FDNSSEC                          // the zone is signed; DO responses are validated
	FRRL                             // response rate limiting, with a flooding client
	FPriority                        // two priority groups
	NumFeatures = 12
)

var featureNames = [...]string{"refuse", "blackhole", "http500", "slow", "gray", "flap", "emfile", "reload", "alldown", "dnssec", "rrl", "priority"}

func (f Features) String() string {
	s := ""
	for i := range NumFeatures {
		if f&(1<<i) != 0 {
			if s != "" {
				s += ","
			}
			s += featureNames[i]
		}
	}
	return s
}

// mode is a backend's ground truth.
type mode int

const (
	up mode = iota
	refuse
	blackhole
	http500
)

func (m mode) String() string { return [...]string{"up", "refuse", "blackhole", "http500"}[m] }

// backend is a simulated server: an HTTP server on in-memory connections.
type backend struct {
	addr   string // ip:port
	ip     string
	weight int
	prio   int
	mode   mode
	since  time.Time // ground truth: in this mode since
	gray   float64   // probability of a 500 while up
	slow   bool
	ln     *pipeListener
	srv    *http.Server
	gone   bool // removed by a reload
}

// world is everything outside gslbd.
type world struct {
	mu       sync.Mutex
	rng      *rand.Rand
	f        Features
	timeout  time.Duration
	backends map[string]*backend // by ip:port
	emfile   bool                // the prober's descriptors are exhausted
	trace    func(format string, args ...any)
}

func newWorld(seed uint64, f Features, timeout time.Duration, trace func(string, ...any)) *world {
	return &world{rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), f: f, timeout: timeout, backends: map[string]*backend{}, trace: trace}
}

// intn and float are the scenario's randomness, shared under the lock.
func (w *world) intn(n int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rng.IntN(n)
}

func (w *world) float() float64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rng.Float64()
}

// latency is one network round trip: mostly a few milliseconds, with a
// heavy (Pareto) tail, capped at 80% of the probe timeout for backends
// that are up (FSlow), so "up" stays observable as up.
func (w *world) latency(b *backend) time.Duration {
	base := time.Millisecond + time.Duration(w.intn(3000))*time.Microsecond
	if b.slow {
		u := max(w.float(), 1e-9)
		tail := time.Duration(float64(20*time.Millisecond) / math.Pow(u, 1/1.5)) // Pareto, alpha 1.5
		base = min(base+tail, w.timeout*8/10)
	}
	return base
}

func (w *world) addBackend(ip string, weight, prio int, now time.Time) *backend {
	b := &backend{addr: ip + ":80", ip: ip, weight: weight, prio: prio, since: now, ln: newPipeListener()}
	if w.f&FGray != 0 && w.intn(3) == 0 {
		b.gray = 0.05 + 0.2*w.float()
	}
	b.slow = w.f&FSlow != 0 && w.intn(2) == 0
	b.srv = &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.mu.Lock()
		m, gray := b.mode, b.gray > 0 && w.rng.Float64() < b.gray
		w.mu.Unlock()
		if m == http500 || gray {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		rw.WriteHeader(http.StatusOK)
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = b.srv.Serve(b.ln) }()
	w.mu.Lock()
	w.backends[b.addr] = b
	w.mu.Unlock()
	return b
}

func (w *world) setMode(b *backend, m mode, now time.Time) {
	w.mu.Lock()
	changed := b.mode != m
	b.mode, b.since = m, now
	w.mu.Unlock()
	if changed {
		w.trace("truth %s %s", b.ip, m)
	}
}

func (w *world) closeAll() {
	w.mu.Lock()
	bs := make([]*backend, 0, len(w.backends))
	for _, b := range w.backends {
		bs = append(bs, b)
	}
	w.mu.Unlock()
	for _, b := range bs {
		_ = b.srv.Close()
	}
}

var errRefused = &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}

// Dial is the health checker's network.
func (w *world) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	w.mu.Lock()
	b, ok := w.backends[addr]
	emfile := w.emfile
	w.mu.Unlock()
	if emfile {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("socket", syscall.EMFILE)}
	}
	if !ok {
		return nil, errRefused
	}
	if err := sleep(ctx, w.latency(b)/2); err != nil {
		return nil, err
	}
	w.mu.Lock()
	m, gone := b.mode, b.gone
	w.mu.Unlock()
	switch {
	case gone || m == refuse:
		return nil, errRefused
	case m == blackhole:
		<-ctx.Done()
		return nil, ctx.Err()
	}
	client, server := net.Pipe()
	if !b.ln.deliver(server) {
		_ = client.Close()
		return nil, errRefused
	}
	return client, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pipeListener is a net.Listener fed by Dial.
type pipeListener struct {
	ch     chan net.Conn
	done   chan struct{}
	closed sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) deliver(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closed.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }
