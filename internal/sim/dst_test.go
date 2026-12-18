package sim

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BulzN/gslbd/internal/qos"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

var (
	dstSeeds    = flag.Int("dst.seeds", 16, "number of seeds (make dst: 256)")
	dstFirst    = flag.Uint64("dst.first", 1, "first seed")
	dstSeed     = flag.Uint64("dst.seed", 0, "replay this seed only")
	dstFeatures = flag.String("dst.features", "", "feature mask for -dst.seed (default: the seed's swarm draw)")
	dstDuration = flag.Duration("dst.duration", 2*time.Minute, "virtual duration of the faulty phase")
	dstTrace    = flag.Bool("dst.trace", false, "print the event log of -dst.seed")
)

var (
	guestOnce sync.Once
	guestRT   wazero.Runtime
	guestMod  wazero.CompiledModule
	guestErr  error
)

// guest compiles internal/sim/guest to wasip1 and wazero once per process.
func guest(t testing.TB) (wazero.Runtime, wazero.CompiledModule) {
	t.Helper()
	guestOnce.Do(func() {
		dir, err := os.MkdirTemp("", "gslbd-dst")
		if err != nil {
			guestErr = err
			return
		}
		wasm := filepath.Join(dir, "guest.wasm")
		cmd := exec.Command("go", "build", "-o", wasm, "github.com/BulzN/gslbd/internal/sim/guest")
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
		if out, err := cmd.CombinedOutput(); err != nil {
			guestErr = fmt.Errorf("build guest: %w: %s", err, out)
			return
		}
		raw, err := os.ReadFile(wasm)
		if err != nil {
			guestErr = err
			return
		}
		ctx := context.Background()
		cache, _ := wazero.NewCompilationCacheWithDir(filepath.Join(os.TempDir(), "gslbd-dst-cache"))
		guestRT = wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCompilationCache(cache))
		wasi_snapshot_preview1.MustInstantiate(ctx, guestRT)
		guestMod, guestErr = guestRT.CompileModule(ctx, raw)
	})
	if guestErr != nil {
		t.Fatal(guestErr)
	}
	return guestRT, guestMod
}

// seedReader is the guest's entropy (random_get): a PCG stream of the seed.
type seedReader struct{ r *rand.Rand }

func (s seedReader) Read(p []byte) (int, error) {
	for i := 0; i < len(p); i += 8 {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], s.r.Uint64())
		copy(p[i:], b[:])
	}
	return len(p), nil
}

// epoch is the virtual wall clock at the start of every run.
var epoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano()

// runGuest runs the guest once. The only time and randomness it sees are
// these closures: a virtual clock that advances only when the guest sleeps
// (poll_oneoff calls Nanosleep), and a PCG stream of the seed.
func runGuest(t testing.TB, seed uint64, args ...string) ([]byte, []byte, error) {
	t.Helper()
	rt, mod := guest(t)
	dir := t.TempDir()
	var mono int64 = 1
	var stdout, stderr bytes.Buffer
	cfg := wazero.NewModuleConfig().
		WithName("").
		WithArgs(append([]string{"guest", "-seed", fmt.Sprint(seed), "-dir", "/work"}, args...)...).
		WithStdout(&stdout).WithStderr(&stderr).
		WithRandSource(seedReader{rand.New(rand.NewPCG(seed, 0x6a09e667f3bcc908))}).
		WithNanotime(func() int64 { return mono }, 1).
		WithWalltime(func() (int64, int32) { ns := epoch + mono; return ns / 1e9, int32(ns % 1e9) }, 1). //nolint:gosec // < 1e9
		WithNanosleep(func(ns int64) { mono += max(ns, 1) }).
		WithOsyield(func() {}).
		WithFSConfig(wazero.NewFSConfig().WithDirMount(dir, "/work"))
	m, err := rt.InstantiateModule(context.Background(), mod, cfg)
	if m != nil {
		_ = m.Close(context.Background())
	}
	var exit *sys.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 0 {
		err = nil
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

func runSeed(t testing.TB, seed uint64, f Features, d time.Duration, trace bool) (Result, []byte) {
	t.Helper()
	args := []string{"-features", fmt.Sprint(uint32(f)), "-duration", d.String()}
	if trace {
		args = append(args, "-trace")
	}
	out, errOut, err := runGuest(t, seed, args...)
	var r Result
	if err != nil || json.Unmarshal(out, &r) != nil {
		r = Result{Seed: seed, Features: f.String(), Violations: []string{fmt.Sprintf("guest failed: %v\n%s\n%s", err, out, tail(errOut, 4000))}}
	}
	return r, errOut
}

func tail(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

// swarm draws a seed's feature set: each feature with probability 1/2.
func swarm(seed uint64) Features {
	r := rand.New(rand.NewPCG(seed, 0xbb67ae8584caa73b))
	var f Features
	for i := range NumFeatures {
		if r.IntN(2) == 0 {
			f |= 1 << i
		}
	}
	return f
}

// shrink is delta debugging over the feature set, then the duration:
// the smallest configuration of this seed that still fails.
// It keeps the failure's class (the invariant of its first violation), so
// it cannot slide to a different bug.
func shrink(t *testing.T, seed uint64, f Features, d time.Duration, class string) (Features, time.Duration) {
	fails := func(f Features, d time.Duration) bool {
		r, _ := runSeed(t, seed, f, d, false)
		for _, v := range r.Violations {
			if invariant(v) == class {
				return true
			}
		}
		return false
	}
	for i := range NumFeatures {
		bit := Features(1) << i
		if f&bit != 0 && fails(f&^bit, d) {
			f &^= bit
		}
	}
	for d > 10*time.Second && fails(f, d/2) {
		d /= 2
	}
	return f, d
}

// invariant extracts "I3" from "+1.2s I3 ...".
func invariant(v string) string {
	for _, w := range strings.Fields(v) {
		if len(w) >= 2 && w[0] == 'I' && w[1] >= '0' && w[1] <= '9' {
			return w
		}
	}
	return v
}

// TestDST runs the simulation for many seeds, each with its own swarm of
// features, in parallel. A failing seed is shrunk and printed with the
// command that replays it, event log included.
func TestDST(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short or race build (run: make dst)")
	}
	type job struct {
		seed uint64
		f    Features
	}
	var jobs []job
	if *dstSeed != 0 {
		f := swarm(*dstSeed)
		if *dstFeatures != "" {
			var v uint64
			if _, err := fmt.Sscanf(*dstFeatures, "%v", &v); err != nil {
				t.Fatal(err)
			}
			f = Features(v) //nolint:gosec // bit mask
		}
		jobs = append(jobs, job{*dstSeed, f})
	} else {
		for s := *dstFirst; s < *dstFirst+uint64(*dstSeeds); s++ { //nolint:gosec // positive
			jobs = append(jobs, job{s, swarm(s)})
		}
	}
	guest(t)
	results := make([]Result, len(jobs))
	traces := make([][]byte, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.NumCPU())
	start := time.Now()
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i], traces[i] = runSeed(t, j.seed, j.f, *dstDuration, *dstTrace)
		}()
	}
	wg.Wait()
	events, queries := 0, 0
	for i, r := range results {
		events += r.Events
		queries += r.Stats["queries"]
		if *dstTrace {
			t.Logf("seed %d event log:\n%s", r.Seed, traces[i])
		}
		if len(r.Violations) == 0 {
			continue
		}
		f, d := jobs[i].f, *dstDuration
		if *dstSeed == 0 {
			f, d = shrink(t, jobs[i].seed, f, d, invariant(r.Violations[0]))
		}
		t.Errorf("seed %d [%s]: %d violations; first:\n%s\nminimal: features [%s] duration %v\nreplay: go test ./internal/sim -run 'TestDST$' -dst.seed=%d -dst.features=%#x -dst.duration=%v -dst.trace -v",
			r.Seed, r.Features, len(r.Violations), strings.Join(r.Violations[:min(3, len(r.Violations))], "\n"), f, d, r.Seed, uint32(f), d)
	}
	t.Logf("%d seeds x %v virtual in %v: %d events, %d answers checked", len(jobs), *dstDuration, time.Since(start).Round(time.Millisecond), events, queries)
}

// TestDSTDeterminism: the same seed is the same run, bit for bit. Without
// this, a failing seed would not replay and DST would be ordinary random
// testing.
func TestDSTDeterminism(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short or race build (run: make dst)")
	}
	for _, seed := range []uint64{3, 7} {
		all := Features(1<<NumFeatures - 1)
		a, _ := runSeed(t, seed, all, 40*time.Second, false)
		b, _ := runSeed(t, seed, all, 40*time.Second, false)
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if !bytes.Equal(ja, jb) {
			t.Fatalf("seed %d diverged:\n%s\n%s", seed, ja, jb)
		}
		if a.Events < 1000 {
			t.Fatalf("seed %d: only %d events", seed, a.Events)
		}
		t.Logf("seed %d: %d events, hash %s, twice", seed, a.Events, a.Hash)
	}
}

// TestFailureDetectorQoS checks the health checker against the closed form
// of its mistake recurrence time (Chen, Toueg, Aguilera, IEEE Trans.
// Computers 51(5):561-580, 2002). Each probe fails independently with probability
// p. Up -> down needs fall consecutive failures, down -> up rise
// consecutive successes; the expected number of trials to a run of k
// events of probability q is (q^-k - 1)/(1 - q). A mistake cycle is one of
// each, so over N probes the expected number of false downs is
//
//	N / [ (p^-f - 1)/(1-p) + ((1-p)^-r - 1)/p ].
//
// The measured count must lie within 5 standard deviations (Poisson
// approximation, conservative for these rare renewals). Runs are
// deterministic, so this is a property of the implementation, not a flaky
// sample.
func TestFailureDetectorQoS(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short or race build (run: make dst)")
	}
	for _, tc := range []struct {
		p          float64
		rise, fall int
	}{{0.1, 2, 2}, {0.2, 1, 3}, {0.05, 1, 1}} {
		out, errOut, err := runGuest(t, 11, "-qos", fmt.Sprint(tc.p), "-rise", fmt.Sprint(tc.rise), "-fall", fmt.Sprint(tc.fall), "-duration", "10h")
		var q QoS
		if err != nil || json.Unmarshal(out, &q) != nil {
			t.Fatalf("guest: %v %s %s", err, out, tail(errOut, 2000))
		}
		p, f, r := tc.p, float64(tc.fall), float64(tc.rise)
		cycle := (math.Pow(p, -f)-1)/(1-p) + (math.Pow(1-p, -r)-1)/p
		want := float64(q.Probes) / cycle
		sd := math.Sqrt(want)
		t.Logf("p=%.2f rise=%d fall=%d: %d probes, %d false downs, theory %.1f (T_MR = %.1f probes)", p, tc.rise, tc.fall, q.Probes, q.FalseDowns, want, cycle)
		if math.Abs(float64(q.FalseDowns)-want) > 5*sd+2 {
			t.Fatalf("false downs %d, theory %.1f +- %.1f (5 sd)", q.FalseDowns, want, 5*sd)
		}
	}
}

// qosRun runs the checker in the simulation with the given options.
func qosRun(t *testing.T, seed uint64, loss, burst float64, rise, fall int, dur string, extra ...string) QoS {
	t.Helper()
	args := []string{"-qos", fmt.Sprint(loss), "-burst", fmt.Sprint(burst), "-rise", fmt.Sprint(rise), "-fall", fmt.Sprint(fall), "-duration", dur}
	out, errOut, err := runGuest(t, seed, append(args, extra...)...)
	var q QoS
	if err != nil || json.Unmarshal(out, &q) != nil {
		t.Fatalf("guest: %v %s %s", err, out, tail(errOut, 2000))
	}
	return q
}

// TestFailureDetectorBursts is TestFailureDetectorQoS with loss in bursts,
// which is what the probes of a real backend see. The count of false downs
// must match the chain of internal/qos, the same code that gslbd -check uses
// to print its numbers, for the consecutive detector and for the cusum.
func TestFailureDetectorBursts(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short or race build (run: make dst)")
	}
	const hours = 10
	for _, tc := range []struct {
		name        string
		loss, burst float64
		rise, fall  int
		extra       []string
		cycle       float64 // probes between false downs, from the chain
	}{
		{"consecutive, bursts of 3", 0.05, 3, 2, 3, nil, qos.NewGilbert(0.05, 3).Cycle(2, 3)},
		{"consecutive, bursts of 6", 0.03, 6, 3, 4, nil, qos.NewGilbert(0.03, 6).Cycle(3, 4)},
		{"consecutive, independent", 0.15, 0, 2, 3, nil, qos.Independent(0.15).Cycle(2, 3)},
		{"cusum, bursts of 3", 0.05, 3, 3, 0, []string{"-cusum", "-healthy", "0.05", "-failed", "0.4", "-every", "50m"},
			qos.NewCusum(0.05, 0.4, 3000).ToAlarm(qos.NewGilbert(0.05, 3)) + qos.NewGilbert(0.05, 3).ToRise(3)},
		{"cusum, independent", 0.1, 0, 3, 0, []string{"-cusum", "-healthy", "0.05", "-failed", "0.4", "-every", "50m"},
			qos.NewCusum(0.05, 0.4, 3000).ToAlarm(qos.Independent(0.1)) + qos.Independent(0.1).ToRise(3)},
	} {
		q := qosRun(t, 21, tc.loss, tc.burst, tc.rise, max(tc.fall, 1), fmt.Sprintf("%dh", hours), tc.extra...)
		want := float64(q.Probes) / tc.cycle
		t.Logf("%s: %d probes, %d false downs, chain says %.1f (one per %.0f probes)", tc.name, q.Probes, q.FalseDowns, want, tc.cycle)
		if math.Abs(float64(q.FalseDowns)-want) > 5*math.Sqrt(want)+2 {
			t.Errorf("%s: %d false downs, chain says %.1f", tc.name, q.FalseDowns, want)
		}
	}
}

// TestGrayFailureServing: a backend that loses a quarter of its probes. The
// share of the time its verdict is up must match the chain: nearly always for
// the consecutive detector, about a third of the time for the cusum.
func TestGrayFailureServing(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short or race build (run: make dst)")
	}
	g := qos.Independent(0.25)
	cu := qos.NewCusum(0.01, 0.25, 43200)
	for _, tc := range []struct {
		name  string
		rise  int
		fall  int
		extra []string
		want  float64
	}{
		{"consecutive fall 3 rise 2", 2, 3, nil, qos.DutyConsecutive(g, 2, 3)},
		{"cusum rise 9", 9, 0, []string{"-cusum"}, cu.Duty(g, 9)},
	} {
		q := qosRun(t, 33, 0.25, 0, tc.rise, max(tc.fall, 1), "20h", tc.extra...)
		got := float64(q.UpSamples) / float64(q.Samples)
		t.Logf("%s: served %.3f of the time, chain says %.3f", tc.name, got, tc.want)
		if math.Abs(got-tc.want) > 0.02 {
			t.Errorf("%s: served %.3f, chain says %.3f", tc.name, got, tc.want)
		}
	}
}
