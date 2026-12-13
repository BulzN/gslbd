package rrl

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func limiter(perSecond float64, slip int) *Limiter {
	return New(Config{PerSecond: perSecond, Window: 15 * time.Second, Slip: slip, V4Bits: 24, V6Bits: 56,
		Entries: 1024, Seed: maphash.MakeSeed()})
}

func count(l *Limiter, start int64, n int, step time.Duration, client string, name string) (allow, drop, slip int) {
	c := netip.MustParseAddr(client)
	var slips int
	for i := range n {
		switch l.Decide(start+int64(i)*int64(step), c, ClassAnswer, []byte(name), &slips) {
		case Allow:
			allow++
		case Drop:
			drop++
		case Slip:
			slip++
		}
	}
	return
}

func TestRateAndBurst(t *testing.T) {
	l := limiter(10, 2)
	// A 1000/s flood at 10/s: one second of burst credit (10, plus the
	// first) passes; then, as in BIND's RRL, limited responses are charged
	// too, so nothing more passes while the flood lasts.
	allow, drop, slip := count(l, 1e9, 1000, time.Millisecond, "192.0.2.1", "app.")
	if allow < 10 || allow > 12 {
		t.Fatalf("allowed %d of a 1 s flood at 10/s with 1 s burst, want 11", allow)
	}
	// Below the rate nothing is limited.
	if a, _, _ := count(limiter(10, 2), 1e9, 50, 200*time.Millisecond, "192.0.2.1", "app."); a != 50 {
		t.Fatalf("5/s against a 10/s limit: %d/50 allowed", a)
	}
	if slip == 0 || drop == 0 || slip < drop-1 || slip > drop+1 {
		t.Fatalf("slip 2: limited responses should alternate drop/slip, got drop %d slip %d", drop, slip)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l := limiter(10, 0)
	count(l, 1e9, 1000, time.Millisecond, "192.0.2.1", "app.")
	// Same /24, other name: its own key.
	if a, _, _ := count(l, 2e9, 5, time.Millisecond, "192.0.2.99", "other."); a != 5 {
		t.Fatalf("other name limited: %d/5", a)
	}
	// Other /24, same name: its own key.
	if a, _, _ := count(l, 2e9, 5, time.Millisecond, "192.0.3.1", "app."); a != 5 {
		t.Fatalf("other network limited: %d/5", a)
	}
	// Same /24 and name: still limited (the address within the /24 does not matter).
	if a, _, _ := count(l, 2e9, 5, time.Millisecond, "192.0.2.200", "app."); a != 0 {
		t.Fatalf("same key not limited: %d/5", a)
	}
}

func TestDebtAndRecovery(t *testing.T) {
	l := limiter(10, 0)
	// A 5 s flood builds debt; RRL keeps limiting while it lasts...
	count(l, 1e9, 5000, time.Millisecond, "192.0.2.1", "app.")
	if a, _, _ := count(l, 6e9, 10, 10*time.Millisecond, "192.0.2.1", "app."); a != 0 {
		t.Fatalf("limited right after the flood: %d allowed", a)
	}
	// ...but never longer than the window after it stops.
	if a, _, _ := count(l, 6e9+int64(16*time.Second), 5, time.Millisecond, "192.0.2.1", "app."); a != 5 {
		t.Fatalf("still limited past the window: %d/5", a)
	}
}

func TestExemptAndAllocation(t *testing.T) {
	l := New(Config{PerSecond: 1, Window: time.Second, V4Bits: 24, V6Bits: 56, Entries: 64,
		Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Seed: maphash.MakeSeed()})
	if a, _, _ := count(l, 1e9, 100, time.Microsecond, "10.1.2.3", "app."); a != 100 {
		t.Fatalf("exempt network limited: %d/100", a)
	}
	c, name := netip.MustParseAddr("2001:db8::1"), []byte("\x03app\x04gslb\x00")
	var slips int
	if n := testing.AllocsPerRun(1000, func() { l.Decide(1e9, c, ClassAnswer, name, &slips) }); n != 0 {
		t.Fatalf("Decide allocates %v times", n)
	}
}

func BenchmarkDecide(b *testing.B) {
	l := limiter(1000, 2)
	c, name := netip.MustParseAddr("192.0.2.1"), []byte("\x03app\x04gslb\x04test\x00")
	b.ReportAllocs()
	now := int64(1e9)
	var slips int
	for b.Loop() {
		now += 1000
		l.Decide(now, c, ClassAnswer, name, &slips)
	}
}

// TestConcurrentExactness: eight workers hammering one key share one
// budget exactly (one second of burst), and the race detector stays quiet.
func TestConcurrentExactness(t *testing.T) {
	l := limiter(100, 0)
	c, name := netip.MustParseAddr("192.0.2.1"), []byte("app.")
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var slips int
			for range 10000 {
				if l.Decide(1e9, c, ClassAnswer, name, &slips) == Allow {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if a := allowed.Load(); a != 101 {
		t.Fatalf("8 workers x 10000 at one instant: %d allowed, want exactly 101 (1 s of burst at 100/s, plus the first)", a)
	}
}

// BenchmarkDecideContended is the attack case: every core on one key.
func BenchmarkDecideContended(b *testing.B) {
	l := limiter(1000, 2)
	c, name := netip.MustParseAddr("192.0.2.1"), []byte("\x03app\x04gslb\x04test\x00")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var slips int
		for pb.Next() {
			l.Decide(int64(1e9), c, ClassAnswer, name, &slips)
		}
	})
}
