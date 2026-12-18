package sim

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnssec"
	"github.com/BulzN/gslbd/internal/dnsserver"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/qos"
	"github.com/BulzN/gslbd/internal/rrl"
	"github.com/BulzN/gslbd/internal/state"
)

// Options of one run.
type Options struct {
	Seed     uint64
	Features Features
	Duration time.Duration // virtual time of the faulty phase
	Dir      string        // writable directory (DNSSEC keys); "" disables FDNSSEC
	Trace    io.Writer     // optional event log
}

// Result of one run. Hash covers every event in order, so two runs of a
// seed are the same run exactly when their hashes match.
type Result struct {
	Seed       uint64         `json:"seed"`
	Features   string         `json:"features"`
	Hash       string         `json:"hash"`
	Events     int            `json:"events"`
	Stats      map[string]int `json:"stats"`
	Violations []string       `json:"violations"`
}

// check parameters (jittered by +-10% in the checker).
const (
	interval = time.Second
	timeout  = 400 * time.Millisecond
)

type run struct {
	o     Options
	w     *world
	rise  int
	fall  int
	start time.Time

	mu         sync.Mutex
	hash       interface{ Write([]byte) (int, error) }
	events     int
	stats      map[string]int
	violations []string

	snap     atomic.Pointer[state.Snapshot]
	checker  *health.Checker
	statuses map[health.Target]*health.Status
	srv      *dnsserver.Server
	cfg      *config.Config
	allowed  map[string]bool // addresses of the current configuration
	failOpen bool
	maxAns   int
	keys     []*dnssec.Key
	zsk      *dns.DNSKEY
}

// Run executes one simulated scenario and checks every invariant.
//
//	I1 wire: every response parses, echoes the question, is authoritative,
//	   and answers only addresses of the configuration in force.
//	I2 selection respects health: a backend whose status is down is only
//	   answered when every backend is down and the domain fails open.
//	I3 detection bound: a backend hard down for longer than
//	   T_D = fall x (1.1 x interval + timeout), with no local fault
//	   meanwhile, is marked down. The next probe starts an interval
//	   (jittered +-10%) after the previous one ends, and a blackholed probe
//	   ends at its timeout. Probes that fail locally (descriptor exhaustion)
//	   count neither way, so a local fault pauses detection by design. T_D
//	   is the detection time of Chen, Toueg and Aguilera (IEEE Trans.
//	   Computers 51(5):561-580, 2002).
//	I4 recovery bound: a backend up for longer than
//	   timeout + rise x (1.1 x interval + max latency), with no local fault
//	   meanwhile, is marked up.
//	I5 no false alarms: a backend that is not gray and has been up for
//	   longer than T_D is never marked down, descriptor exhaustion included.
//	I6 convergence: once faults stop, every backend comes up and answers
//	   follow the weights (Pearson chi-square, alpha 1e-6).
//	I7 DNSSEC: DO responses verify against the zone's keys.
//	I8 RRL: clients below the rate are never limited.
//	I9 cleanup: no goroutine outlives the run.
func Run(o Options) Result {
	r := &run{o: o, stats: map[string]int{}, hash: fnv.New64a(), start: time.Now()}
	trace := func(format string, args ...any) { r.event(fmt.Sprintf(format, args...)) }
	r.w = newWorld(o.Seed, o.Features, timeout, trace)
	baseline := runtime.NumGoroutine()
	if o.Dir == "" {
		o.Features &^= FDNSSEC
		r.o.Features = o.Features
	}
	r.rise, r.fall = 1+r.w.intn(3), 1+r.w.intn(4)
	r.failOpen = r.w.intn(2) == 0
	r.maxAns = 1 + r.w.intn(2)

	n := 3 + r.w.intn(4)
	for i := range n {
		prio := 0
		if o.Features&FPriority != 0 && i >= n/2 {
			prio = 1
		}
		r.w.addBackend(fmt.Sprintf("10.0.0.%d", i+1), 1+r.w.intn(100), prio, r.start)
	}
	if err := r.apply(); err != nil {
		r.violate("startup: %v", err)
		return r.result()
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	end := r.start.Add(o.Duration)
	wg.Add(3)
	go func() { defer wg.Done(); r.faults(ctx, end) }()
	go func() { defer wg.Done(); r.monitor(ctx) }()
	go func() { defer wg.Done(); r.clients(ctx, end) }()
	if o.Features&FRRL != 0 {
		wg.Add(1)
		go func() { defer wg.Done(); r.flooder(ctx, end) }()
	}
	time.Sleep(time.Until(end))
	cancel()
	wg.Wait()

	r.converge()
	r.checker.Close()
	r.w.closeAll()
	time.Sleep(2 * time.Second) // let HTTP connections and timers wind down
	if g := runtime.NumGoroutine(); g > baseline+2 {
		buf := make([]byte, 1<<16)
		r.violate("I9 cleanup: %d goroutines, %d at start:\n%s", g, baseline, buf[:runtime.Stack(buf, true)])
	}
	return r.result()
}

func (r *run) event(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events++
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Since(r.start))) //nolint:gosec // positive
	_, _ = r.hash.Write(ts[:])
	_, _ = r.hash.Write([]byte(s))
	if r.o.Trace != nil {
		fmt.Fprintf(r.o.Trace, "%12v %s\n", time.Since(r.start).Round(time.Millisecond), s)
	}
}

func (r *run) stat(k string) {
	r.mu.Lock()
	r.stats[k]++
	r.mu.Unlock()
}

func (r *run) violate(format string, args ...any) {
	msg := fmt.Sprintf("+%v ", time.Since(r.start).Round(time.Millisecond)) + fmt.Sprintf(format, args...)
	r.event("VIOLATION " + msg)
	r.mu.Lock()
	if len(r.violations) < 20 {
		r.violations = append(r.violations, msg)
	}
	r.mu.Unlock()
}

func (r *run) result() Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Result{Seed: r.o.Seed, Features: r.o.Features.String(), Hash: fmt.Sprintf("%016x", r.hash.(interface{ Sum64() uint64 }).Sum64()),
		Events: r.events, Stats: r.stats, Violations: r.violations}
}

// config renders the world as a gslbd configuration.
func (r *run) config() string {
	var b strings.Builder
	b.WriteString("zones: [{name: gslb.test, ns: [ns1.example.net, ns2.example.net], ttl: 300, minimum: 60")
	if r.o.Features&FDNSSEC != 0 && len(r.keys) > 0 {
		ps := make([]string, 0, len(r.keys))
		for _, k := range r.keys {
			ps = append(ps, fmt.Sprintf("%q", k.File))
		}
		b.WriteString(", dnssec: {keys: [" + strings.Join(ps, ", ") + "]}")
	}
	b.WriteString("}]\n")
	fmt.Fprintf(&b, "checks: {web: {type: http, path: /h, interval: %v, timeout: %v, rise: %d, fall: %d}}\n", interval, timeout, r.rise, r.fall)
	if r.o.Features&FRRL != 0 {
		b.WriteString("rate_limit: {responses_per_second: 50, slip: 2}\n")
	}
	onAll := "servfail"
	if r.failOpen {
		onAll = "fail_open"
	}
	fmt.Fprintf(&b, "domains:\n  - {name: app.gslb.test, ttl: 30, check: web, max_answers: %d, on_all_down: %s, backends: [", r.maxAns, onAll)
	var ips []string
	r.w.mu.Lock()
	for _, bk := range r.w.backends {
		if !bk.gone {
			ips = append(ips, bk.addr)
		}
	}
	sort.Strings(ips)
	for i, a := range ips {
		bk := r.w.backends[a]
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "{addr: %s, port: 80, weight: %d, priority: %d}", bk.ip, bk.weight, bk.prio)
	}
	r.w.mu.Unlock()
	b.WriteString("]}\n  - {name: v6.gslb.test, backends: [{addr: \"2001:db8::1\"}]}\n")
	return b.String()
}

// apply builds the configuration and snapshot exactly as gslbd's daemon
// does: parse, sync health targets, build, swap.
func (r *run) apply() error {
	if r.o.Features&FDNSSEC != 0 && r.keys == nil {
		p, err := dnssec.Generate(r.o.Dir, "gslb.test", dns.ECDSAP256SHA256, true, dnssec.Key{})
		if err != nil {
			return err
		}
		k, err := dnssec.LoadKey(p, "gslb.test")
		if err != nil {
			return err
		}
		r.keys, r.zsk = []*dnssec.Key{k}, k.DNSKEY
	}
	text := r.config()
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		return fmt.Errorf("%w\n%s", err, text)
	}
	if r.checker == nil {
		r.checker = health.NewChecker(64, slog.New(slog.NewTextHandler(io.Discard, nil)))
		r.checker.Dial = r.w.Dial
	}
	statuses, ready := r.checker.Sync(state.Targets(cfg))
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
	}
	snap, err := state.Build(cfg, statuses, uint64(r.events)) //nolint:gosec // positive
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cfg, r.statuses = cfg, statuses
	r.allowed = map[string]bool{"2001:db8::1": true}
	for _, d := range cfg.Domains {
		for _, b := range d.Backends {
			r.allowed[b.IP.String()] = true
		}
	}
	r.mu.Unlock()
	r.snap.Store(snap)
	if r.srv == nil {
		opts := dnsserver.Options{MaxUDPSize: 1232, MaxTCPConns: 64, TCPIdle: 10 * time.Second}
		if rl := cfg.RateLimit; rl.ResponsesPerSecond > 0 {
			opts.RateLimit = &rrl.Config{PerSecond: rl.ResponsesPerSecond, Window: rl.Window.D(), Slip: *rl.Slip, V4Bits: rl.IPv4Prefix, V6Bits: rl.IPv6Prefix, Entries: rl.TableSize, Exempt: rl.ExemptPrefixes}
		}
		r.srv = dnsserver.New(&r.snap, opts, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	r.event("apply " + strings.Join(r.allowedList(), ","))
	return nil
}

func (r *run) allowedList() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.allowed))
	for a := range r.allowed {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func (r *run) live() []*backend {
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	var out []*backend
	for _, b := range r.w.backends {
		if !b.gone {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ip < out[j].ip })
	return out
}

// faults changes the world on a seeded schedule until end.
func (r *run) faults(ctx context.Context, end time.Time) {
	f := r.o.Features
	var modes []mode
	if f&FRefuse != 0 {
		modes = append(modes, refuse)
	}
	if f&FBlackhole != 0 {
		modes = append(modes, blackhole)
	}
	if f&FHTTP500 != 0 {
		modes = append(modes, http500)
	}
	next := 10
	for {
		pause := time.Duration(1+r.w.intn(15)) * time.Second
		if f&FFlap != 0 && r.w.intn(2) == 0 {
			pause = time.Duration(200+r.w.intn(1500)) * time.Millisecond
		}
		if sleep(ctx, pause) != nil || time.Now().After(end) {
			return
		}
		bs := r.live()
		switch k := r.w.intn(10); {
		case k < 6 && len(modes) > 0:
			b := bs[r.w.intn(len(bs))]
			m := up
			if b.mode == up {
				m = modes[r.w.intn(len(modes))]
			}
			r.w.setMode(b, m, time.Now())
		case k == 6 && f&FAllDown != 0 && len(modes) > 0:
			m := modes[r.w.intn(len(modes))]
			for _, b := range bs {
				r.w.setMode(b, m, time.Now())
			}
		case k == 7 && f&FEMFILE != 0:
			r.w.mu.Lock()
			r.w.emfile = !r.w.emfile
			on := r.w.emfile
			r.w.mu.Unlock()
			r.event(fmt.Sprintf("emfile %v", on))
			if on {
				r.stat("emfile_windows")
			}
		case k >= 8 && f&FReload != 0:
			if len(bs) > 2 && r.w.intn(2) == 0 {
				b := bs[r.w.intn(len(bs))]
				r.w.mu.Lock()
				b.gone = true
				r.w.mu.Unlock()
				_ = b.srv.Close()
			} else {
				next++
				r.w.addBackend(fmt.Sprintf("10.0.0.%d", next), 1+r.w.intn(100), 0, time.Now())
			}
			if err := r.apply(); err != nil {
				r.violate("reload: %v", err)
			}
			r.stat("reloads")
		}
	}
}

// monitor samples health every 100 ms against ground truth (I3, I4, I5).
func (r *run) monitor(ctx context.Context) {
	const sample = 100 * time.Millisecond
	dmax := time.Duration(r.fall)*(interval*11/10+timeout) + sample
	rmax := timeout + time.Duration(r.rise)*(interval*11/10+timeout*4/10) + sample
	lastLocal := time.Time{}
	prev := map[string]bool{}
	for sleep(ctx, 100*time.Millisecond) == nil {
		now := time.Now()
		r.w.mu.Lock()
		if r.w.emfile {
			lastLocal = now
		}
		r.w.mu.Unlock()
		r.mu.Lock()
		statuses := r.statuses
		r.mu.Unlock()
		for t, st := range statuses {
			r.w.mu.Lock()
			b := r.w.backends[t.Addr.String()]
			var m mode
			var since time.Time
			var gray float64
			if b != nil {
				m, since, gray = b.mode, b.since, b.gray
			}
			r.w.mu.Unlock()
			if b == nil || gray > 0 {
				continue // gray backends may legitimately be either
			}
			isUp := st.Up()
			key := t.Addr.String()
			if was, ok := prev[key]; ok && was != isUp {
				r.event(fmt.Sprintf("status %s up=%v (truth %s)", key, isUp, m))
				r.stat("transitions")
				if !isUp && m == up && now.Sub(since) > dmax {
					cause := "false alarm"
					if now.Sub(lastLocal) < dmax {
						cause = "a local fault (descriptor exhaustion)"
					}
					r.violate("I5 %s marked down by %s after %v up", key, cause, now.Sub(since).Round(time.Millisecond))
				}
			}
			prev[key] = isUp
			switch {
			case m != up && isUp && now.Sub(since) > dmax && now.Sub(lastLocal) > dmax:
				r.violate("I3 %s %s for %v but still up (bound %v)", key, m, now.Sub(since).Round(time.Millisecond), dmax)
			case m == up && !isUp && now.Sub(since) > rmax && now.Sub(lastLocal) > rmax:
				r.violate("I4 %s up for %v but still down (bound %v)", key, now.Sub(since).Round(time.Millisecond), rmax)
			}
		}
	}
}

var nextID atomic.Uint32

func (r *run) query(name string, qtype uint16, do bool, src netip.Addr) (*dns.Msg, []byte) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Id = uint16(nextID.Add(1)) //nolint:gosec // wraps
	m.SetEdns0(1232, do)
	req, err := m.Pack()
	if err != nil {
		r.violate("pack: %v", err)
		return nil, nil
	}
	out := r.srv.Answer(nil, req, src, false)
	if out == nil {
		return nil, nil
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(out); err != nil {
		r.violate("I1 unparsable response to %s: %v", name, err)
		return nil, out
	}
	if resp.Id != m.Id || !resp.Response || len(resp.Question) != 1 || !strings.EqualFold(resp.Question[0].Name, name) {
		r.violate("I1 response does not match query %s: %v", name, resp)
	}
	return resp, out
}

// clients are resolvers sending queries at Poisson-distributed times.
func (r *run) clients(ctx context.Context, end time.Time) {
	var wg sync.WaitGroup
	for c := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := netip.AddrFrom4([4]byte{198, 51, byte(c), 7})
			for {
				// Exponential inter-arrival times, mean 40 ms.
				gap := time.Duration(-math.Log(max(r.w.float(), 1e-12)) * float64(40*time.Millisecond))
				if sleep(ctx, gap) != nil || time.Now().After(end) {
					return
				}
				r.ask(src)
			}
		}()
	}
	wg.Wait()
}

func (r *run) ask(src netip.Addr) {
	do := r.o.Features&FDNSSEC != 0 && r.w.intn(2) == 0
	switch k := r.w.intn(10); {
	case k < 7:
		resp, raw := r.query("app.gslb.test.", dns.TypeA, do, src)
		if resp == nil {
			r.violate("I8 no response to a client below the rate limit")
			return
		}
		r.event(fmt.Sprintf("answer %x", fnvBytes(raw)))
		r.stat("queries")
		r.checkAnswer(resp)
		if do && r.w.intn(4) == 0 {
			r.verify(resp)
		}
	case k < 9:
		resp, raw := r.query(fmt.Sprintf("n%d.gslb.test.", r.w.intn(1000)), dns.TypeA, do, src)
		if resp != nil {
			r.event(fmt.Sprintf("nx %x", fnvBytes(raw)))
			if resp.Rcode != dns.RcodeNameError {
				r.violate("I1 NXDOMAIN expected, got %s", dns.RcodeToString[resp.Rcode])
			}
			if do && r.w.intn(4) == 0 {
				r.verify(resp)
			}
		}
	default:
		resp, _ := r.query("v6.gslb.test.", dns.TypeAAAA, do, src)
		if resp != nil && (len(resp.Answer) == 0 || resp.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::1") {
			r.violate("I1 v6 answer: %v", resp.Answer)
		}
	}
}

func fnvBytes(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

// checkAnswer is I1 and I2 for the A answer of app.gslb.test.
func (r *run) checkAnswer(resp *dns.Msg) {
	if resp.Truncated {
		r.violate("I8 a client below the rate limit got a truncated slip")
		return
	}
	r.mu.Lock()
	allowed, statuses := r.allowed, r.statuses
	r.mu.Unlock()
	if resp.Rcode == dns.RcodeServerFailure {
		r.stat("servfail")
		for _, st := range statuses {
			if st.Up() {
				r.violate("I2 SERVFAIL while a backend is up")
				break
			}
		}
		return
	}
	if !resp.Authoritative || resp.Rcode != dns.RcodeSuccess {
		r.violate("I1 rcode %s AA %v", dns.RcodeToString[resp.Rcode], resp.Authoritative)
		return
	}
	anyUp := false
	upOf := map[string]bool{}
	for t, st := range statuses {
		upOf[t.Addr.Addr().String()] = st.Up()
		anyUp = anyUp || st.Up()
	}
	n := 0
	for _, rr := range resp.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		n++
		ip := a.A.String()
		if !allowed[ip] {
			r.violate("I1 answered %s, not in the configuration in force", ip)
		}
		if a.Hdr.Ttl != 30 {
			r.violate("I1 TTL %d, configured 30", a.Hdr.Ttl)
		}
		if !upOf[ip] && anyUp {
			r.violate("I2 answered %s, which is down, while another backend is up", ip)
		}
		if !anyUp && !r.failOpen {
			r.violate("I2 answered %s with every backend down and no fail-open", ip)
		}
	}
	if n == 0 || n > r.maxAns {
		r.violate("I1 %d answers, max_answers %d", n, r.maxAns)
	}
}

// verify is I7: every signed RRset in the response verifies. SERVFAIL
// carries no RRsets, so nothing to sign.
func (r *run) verify(resp *dns.Msg) {
	if r.zsk == nil || resp.Rcode == dns.RcodeServerFailure {
		return
	}
	r.stat("dnssec_verified")
	sets := map[string][]dns.RR{}
	var sigs []*dns.RRSIG
	for _, rr := range append(slices.Clone(resp.Answer), resp.Ns...) {
		if s, ok := rr.(*dns.RRSIG); ok {
			sigs = append(sigs, s)
		} else {
			k := strings.ToLower(rr.Header().Name) + "/" + dns.TypeToString[rr.Header().Rrtype]
			sets[k] = append(sets[k], rr)
		}
	}
	if len(sigs) == 0 {
		r.violate("I7 DO response without signatures")
		return
	}
	for _, s := range sigs {
		set := sets[strings.ToLower(s.Hdr.Name)+"/"+dns.TypeToString[s.TypeCovered]]
		if err := s.Verify(r.zsk, set); err != nil {
			r.violate("I7 %s/%s: %v", s.Hdr.Name, dns.TypeToString[s.TypeCovered], err)
		}
		if !s.ValidityPeriod(time.Now()) {
			r.violate("I7 %s/%s signature outside its validity period", s.Hdr.Name, dns.TypeToString[s.TypeCovered])
		}
	}
}

// flooder sends from one network far above the rate limit; the clients
// (other networks) must stay unaffected (I8).
func (r *run) flooder(ctx context.Context, end time.Time) {
	src := netip.MustParseAddr("203.0.113.66")
	limited := 0
	for sleep(ctx, 2*time.Millisecond) == nil && time.Now().Before(end) {
		if resp, _ := r.query("app.gslb.test.", dns.TypeA, false, src); resp == nil || resp.Truncated {
			limited++
		}
	}
	r.mu.Lock()
	r.stats["flood_limited"] = limited
	r.mu.Unlock()
	if limited == 0 {
		r.violate("I8 a client at 500 q/s was never rate limited (50/s configured)")
	}
}

// converge heals the world and checks I6.
func (r *run) converge() {
	r.w.mu.Lock()
	r.w.emfile = false
	r.w.mu.Unlock()
	for _, b := range r.live() {
		r.w.mu.Lock()
		b.gray, b.slow = 0, false
		r.w.mu.Unlock()
		r.w.setMode(b, up, time.Now())
	}
	time.Sleep(time.Duration(r.rise+2) * interval * 12 / 10)
	r.mu.Lock()
	statuses := r.statuses
	r.mu.Unlock()
	for t, st := range statuses {
		if !st.Up() {
			r.violate("I6 %s still down after the faults stopped", t.Addr)
		}
	}
	// Weights: first answers of the top priority group, against weight
	// shares. Pearson's statistic with Wilson-Hilferty's approximation of
	// the chi-square quantile at alpha = 1e-6 (z = 4.753).
	bs := r.live()
	top := map[string]float64{}
	total := 0.0
	minPrio := math.MaxInt
	for _, b := range bs {
		minPrio = min(minPrio, b.prio)
	}
	for _, b := range bs {
		if b.prio == minPrio {
			top[b.ip] = float64(b.weight)
			total += float64(b.weight)
		}
	}
	if len(top) < 2 {
		return
	}
	const samples = 4000
	seen := map[string]float64{}
	for i := range samples {
		// A /24 per sample, so RRL (if on) never limits the sampler.
		src := netip.AddrFrom4([4]byte{100, 64 + byte(i>>8), byte(i), 1})
		resp, _ := r.query("app.gslb.test.", dns.TypeA, false, src)
		if resp == nil || len(resp.Answer) == 0 {
			continue
		}
		seen[resp.Answer[0].(*dns.A).A.String()]++
	}
	got := 0.0
	for _, c := range seen {
		got += c
	}
	if got < samples*9/10 {
		r.violate("I6 only %.0f of %d sampling queries answered after the faults stopped", got, samples)
	}
	chi := 0.0
	for ip, w := range top {
		exp := got * w / total
		chi += (seen[ip] - exp) * (seen[ip] - exp) / exp
	}
	df := float64(len(top) - 1)
	crit := df * math.Pow(1-2/(9*df)+4.753*math.Sqrt(2/(9*df)), 3)
	r.mu.Lock()
	r.stats["chi2_x1000"] = int(chi * 1000)
	r.mu.Unlock()
	if chi > crit {
		r.violate("I6 answer distribution %v does not follow weights %v (chi2 %.1f > %.1f)", seen, top, chi, crit)
	}
}

// KeyDir makes a per-run directory for DNSSEC keys.
func KeyDir(base string, seed uint64) (string, error) {
	d := filepath.Join(base, fmt.Sprintf("seed-%d", seed))
	return d, os.MkdirAll(d, 0o700)
}

// QoS is the result of a failure-detector measurement (RunQoS).
type QoS struct {
	Probes     int `json:"probes"`
	FalseDowns int `json:"false_downs"`
	Samples    int `json:"samples"`    // looks at the verdict, evenly spaced
	UpSamples  int `json:"up_samples"` // of them, with the verdict up
}

// QoSOptions describe a failure-detector measurement.
type QoSOptions struct {
	Loss, Burst float64 // mean loss of the probes, and mean burst; Burst 0: independent
	Rise, Fall  int
	Cusum       bool    // the cusum detector, with the three values below
	Healthy     float64 // loss of a healthy backend, for the cusum
	Failed      float64 // loss to find, for the cusum
	Every       time.Duration
	Duration    time.Duration
}

// RunQoS measures the health checker as a failure detector: one backend
// that is up but loses probes as a Gilbert channel (independently when Burst
// is 0), probed for the given virtual duration. It counts the false "down"
// transitions and how often the verdict was up. The host compares both with
// the chains of internal/qos (see dst_test.go).
func RunQoS(seed uint64, o QoSOptions) QoS {
	w := newWorld(seed, 0, timeout, func(string, ...any) {})
	b := w.addBackend("10.0.0.1", 1, 0, time.Now())
	var probes atomic.Int64
	g := qos.Independent(o.Loss)
	if o.Burst > 0 {
		g = qos.NewGilbert(o.Loss, o.Burst)
	}
	b.srv.Handler = gilbertHandler(&probes, w, g)
	detector := ""
	if o.Cusum {
		detector = fmt.Sprintf(", detector: cusum, healthy_loss: %v, failed_loss: %v, false_down_every: %v", o.Healthy, o.Failed, o.Every)
	} else {
		detector = fmt.Sprintf(", fall: %d", o.Fall)
	}
	cfg, err := config.Parse(fmt.Appendf(nil, "zones: [{name: gslb.test, ns: [ns1.example.net, ns2.example.net]}]\n"+
		"checks: {web: {type: http, path: /h, interval: %v, timeout: %v, rise: %d%s}}\n"+
		"domains: [{name: app.gslb.test, check: web, backends: [{addr: 10.0.0.1, port: 80}]}]\n", interval, timeout, o.Rise, detector))
	if err != nil {
		panic(err)
	}
	c := health.NewChecker(4, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Dial = w.Dial
	statuses, _ := c.Sync(state.Targets(cfg))
	var st *health.Status
	for _, s := range statuses {
		st = s
	}
	var res QoS
	prev := true
	for end := time.Now().Add(o.Duration); time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond) // well under the 1 s interval: no transition is missed
		up := st.Up()
		res.Samples++
		if up {
			res.UpSamples++
		}
		if up != prev {
			if !up {
				res.FalseDowns++
			}
			prev = up
		}
	}
	c.Close()
	w.closeAll()
	res.Probes = int(probes.Load())
	return res
}
