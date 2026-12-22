package state

import (
	"fmt"
	"math"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/BulzN/gslbd/internal/health"
)

func pool(n int) []Backend {
	bs := make([]Backend, n)
	for i := range bs {
		a := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		st := &health.Status{}
		st.Force(true)
		bs[i] = Backend{Addr: a, Weight: uint32(1 + i%3), Health: st, hash: addrHash(a)}
	}
	return bs
}

// BenchmarkSelect measures selection against pool size: weighted random is
// a linear scan with one atomic load per backend; affinity (weighted
// rendezvous hashing) adds a hash and a logarithm per backend. The result
// decides when a precomputed table (Maglev / HRW-filled, O(1) per query,
// rebuilt on health change) is worth its complexity.
func BenchmarkSelect(b *testing.B) {
	client := Client{Addr: netip.MustParseAddr("192.0.2.77")}
	for _, n := range []int{2, 4, 16, 64, 100} {
		for _, affinity := range []bool{false, true} {
			d := &Domain{MaxAnswers: 1, FailOpen: true, Affinity: affinity, V4: pool(n)}
			var dst [16]netip.Addr
			b.Run(fmt.Sprintf("n=%d/affinity=%v", n, affinity), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if len(d.Select(dst[:0], false, client)) != 1 {
						b.Fatal("no answer")
					}
				}
			})
		}
	}
}

// rampBackends returns a ramping backend of weight w and settled ones of the
// given weights, and a selector whose clock stands r of the way through a
// one second rampup of the first.
func rampBackends(t *testing.T, r float64, w uint32, settled ...uint32) ([]Backend, *selector) {
	t.Helper()
	bs := weighted(append([]uint32{w}, settled...)...)
	for i := 1; i < len(bs); i++ {
		bs[i].Health = nil // never ramps
	}
	return bs, &selector{rampup: int64(1e9), now: bs[0].Health.UpSince() + int64(r*1e9)}
}

// The share of the ramping backend grows linearly with time, from 0 to its
// full share, whatever the other weights are, and the shares add up to 1.
func TestRampupShareIsLinear(t *testing.T) {
	for _, tc := range []struct {
		name string
		w    uint32
		rest []uint32
	}{
		{"big among small", 9, []uint32{1}},
		{"equal pair", 1, []uint32{1}},
		{"small among big", 1, []uint32{4, 5}},
	} {
		full := float64(tc.w)
		for _, o := range tc.rest {
			full += float64(o)
		}
		full = float64(tc.w) / full
		for _, r := range []float64{0.05, 0.1, 0.25, 0.5, 0.75, 0.95} {
			bs, sel := rampBackends(t, r, tc.w, tc.rest...)
			_, up, _, rp := sel.group(bs, 0)
			sum := sel.total(bs, up, &rp)
			got := float64(sel.weight(&bs[0], sel.eligible(&bs[0]), &rp)) / float64(sum)
			if want := r * full; math.Abs(got-want) > 1e-6 {
				t.Errorf("%s at r=%.2f: share %.6f, want %.6f", tc.name, r, got, want)
			}
			var total float64
			for i := range bs {
				total += float64(sel.weight(&bs[i], sel.eligible(&bs[i]), &rp)) / float64(sum)
			}
			if math.Abs(total-1) > 1e-6 {
				t.Errorf("%s at r=%.2f: shares add up to %.6f", tc.name, r, total)
			}
		}
	}
}

// Through the real pick path: the observed share follows the formula.
func TestRampupShareIsObserved(t *testing.T) {
	bs, sel := rampBackends(t, 0.5, 9, 1)
	const n = 200000
	hit := 0
	var buf [4]netip.Addr
	for range n {
		if got := sel.pick(bs, 1, buf[:0]); len(got) == 1 && got[0] == bs[0].Addr {
			hit++
		}
	}
	within(t, "ramping weight 9 of 10 at half time", hit, n, 0.45)
}

// Raising r only ever moves clients to the ramping backend, and when nothing
// has settled the ramp still picks something.
func TestRampupMovesClientsOneWay(t *testing.T) {
	cs := clientNets()[:8000]
	pickAll := func(r float64) []netip.Addr {
		bs, sel := rampBackends(t, r, 6, 2, 2, 2)
		sel.affinity = true
		out := make([]netip.Addr, len(cs))
		var buf [4]netip.Addr
		for i, c := range cs {
			sel.key = addrHash(c.Addr)
			out[i] = sel.pick(bs, 1, buf[:0])[0]
		}
		return out
	}
	ramping := weighted(6)[0].Addr
	prev := pickAll(0.05)
	for _, r := range []float64{0.2, 0.4, 0.7, 0.99} {
		cur := pickAll(r)
		for i := range cs {
			if cur[i] != prev[i] && cur[i] != ramping {
				t.Fatalf("r=%.2f: client moved from %v to %v, not to the ramping backend", r, prev[i], cur[i])
			}
		}
		prev = cur
	}

	// Only ramping backends: picks still work.
	bs := weighted(3, 1)
	sel := &selector{rampup: int64(1e9), now: bs[0].Health.UpSince() + 1000}
	var buf [4]netip.Addr
	if got := sel.pick(bs, 1, buf[:0]); len(got) != 1 {
		t.Fatalf("all ramping: got %v", got)
	}
}

// BenchmarkSelectCounted is affinity selection with the sampled answer
// counter on, as it runs in a domain with affinity.
func BenchmarkSelectCounted(b *testing.B) {
	client := Client{Addr: netip.MustParseAddr("192.0.2.77")}
	for _, counted := range []bool{false, true} {
		bs := pool(16)
		if counted {
			for i := range bs {
				bs[i].picks = new(atomic.Uint64)
			}
		}
		d := &Domain{MaxAnswers: 1, FailOpen: true, Affinity: true, V4: bs}
		var dst [16]netip.Addr
		b.Run(fmt.Sprintf("n=16/counted=%v", counted), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				d.Select(dst[:0], false, client)
			}
		})
		// Every core on the same backend, the worst case for one counter.
		b.Run(fmt.Sprintf("n=16/counted=%v/parallel", counted), func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				var dst [16]netip.Addr
				for pb.Next() {
					d.Select(dst[:0], false, client)
				}
			})
		})
	}
}
