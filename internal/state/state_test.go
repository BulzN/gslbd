package state

import (
	"fmt"
	"net/netip"
	"testing"

	"cng-gslb/internal/health"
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

func TestSelectRampupFixedPoint(t *testing.T) {
	// Weight 1 must still ramp: fixed-point weights keep resolution.
	st := &health.Status{}
	st.Force(true)
	b := Backend{Weight: 1, Health: st}
	s := selector{rampup: int64(1e9), now: st.UpSince() + int64(1e8)} // 10% into a 1s ramp
	if w := s.weight(&b); w < 90 || w > 115 {
		t.Fatalf("weight 1 at 10%% of rampup = %d/1024, want ~102", w)
	}
	s.now = st.UpSince() + int64(2e9)
	if w := s.weight(&b); w != 1024 {
		t.Fatalf("after rampup weight = %d, want 1024", w)
	}
}
