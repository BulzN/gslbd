// SPDX-License-Identifier: AGPL-3.0-or-later

package state

import (
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"testing"
)

// unit is what weight 1 is worth in picking weight without an override: 100%
// of the configured weight, at FullCapacity.
const unit = 100 * FullCapacity

// share is what the definition of pickSpread asks for, computed the slow and
// obvious way: which backends are in every set, how many points are left for
// the others, and what those weigh together.
func share(ws []uint32, k uint64) (heavy []bool, left, rest uint64) {
	heavy, left = make([]bool, len(ws)), k
	for {
		rest = 0
		for i, w := range ws {
			if !heavy[i] {
				rest += uint64(w)
			}
		}
		next := slices.Clone(heavy)
		for i, w := range ws {
			if w > 0 && !heavy[i] && uint64(w)*left >= rest {
				next[i] = true
			}
		}
		if slices.Equal(next, heavy) {
			return heavy, left, rest
		}
		heavy, left = next, k
		for _, h := range heavy {
			if h && left > 0 {
				left--
			}
		}
	}
}

// TestSpreadIsExact runs pickSpread over every random number it can be given
// and counts, so the probabilities are compared as whole numbers and not as
// statistics: the first answer follows the weights, a light backend is in the
// set with probability left x w / rest, a heavy one always is, an answer has
// min(k, n) different addresses, and a tier has at most n different sets.
func TestSpreadIsExact(t *testing.T) {
	for _, ws := range [][]uint32{
		{1}, {1, 1}, {1, 1, 1, 1}, {3, 1, 1, 1}, {1, 1, 1, 3}, {10, 1, 1, 1},
		{4, 4, 2, 2, 1, 1}, {1, 2, 3, 4, 5}, {5, 4, 3, 2, 1}, {8, 4, 2, 1, 1},
		{1, 0, 3, 0, 2}, {7, 5, 1, 1, 1, 1}, {1, 1, 1, 1, 1, 1, 1},
	} {
		n, sum := 0, uint64(0)
		for _, w := range ws {
			if w > 0 {
				n++
			}
			sum += uint64(w)
		}
		for _, k := range []int{1, 2, 3, 4, 16} {
			t.Run(fmt.Sprintf("%v/k=%d", ws, k), func(t *testing.T) {
				bs := weighted(ws...)
				heavy, left, rest := share(ws, uint64(k))
				var firsts, in [8]uint64
				sets := map[uint]bool{}
				sel := &selector{}
				var buf [16]netip.Addr
				draw := func(r, v, times uint64) {
					out := sel.pickSpread(bs, sum*unit, k, buf[:0], &ramp{}, r, v)
					if len(out) != min(k, n) {
						t.Fatalf("r=%d v=%d: %v, want %d answers", r, v, out, min(k, n))
					}
					var set uint
					for j, a := range out {
						i := int(a.As4()[3]) - 1
						if j == 0 {
							firsts[i] += times
						}
						set |= 1 << i
						in[i] += times
					}
					if bits.OnesCount(set) != len(out) {
						t.Fatalf("r=%d v=%d: %v repeats an address", r, v, out)
					}
					sets[set] = true
				}
				// v only matters when the first answer is a heavy backend, and
				// then the outcome is constant between multiples of unit. The
				// other way round, every r is tried.
				vs := max(rest, 1)
				var before uint64
				for i, w := range ws {
					for r := before * unit; r < (before+uint64(w))*unit; {
						if heavy[i] {
							for v := range vs {
								draw(r, v*unit, unit)
							}
							r += unit
						} else {
							draw(r, 0, vs)
							r++
						}
					}
					before += uint64(w)
				}
				total := sum * unit * vs
				for i, w := range ws {
					if want := total / sum * uint64(w); firsts[i] != want {
						t.Errorf("weight %d (#%d): first %d of %d times, want %d", w, i, firsts[i], total, want)
					}
					want := total
					if !heavy[i] {
						want = total / vs * left * uint64(w)
					}
					if k > 1 && in[i] != want {
						t.Errorf("weight %d (#%d): in the set %d of %d times, want %d", w, i, in[i], total, want)
					}
				}
				if len(sets) > n {
					t.Errorf("%d different sets for %d backends", len(sets), n)
				}
			})
		}
	}
}

// Through Select: two backends of the same weight get the same share of the
// addresses answered, whoever is listed before them. Taking the next ones in
// the list gave the one after the heavy backend 50 times what its twin got.
func TestSpreadIgnoresListOrder(t *testing.T) {
	bs := weighted(100, 1, 1, 1)
	d := &Domain{MaxAnswers: 2, V4: bs}
	const n = 60000
	in := map[netip.Addr]int{}
	var buf [16]netip.Addr
	for range n {
		for _, a := range d.Select(buf[:0], false, Client{}) {
			in[a]++
		}
	}
	for _, b := range bs[1:] {
		within(t, "weight 1 next to weight 100, "+b.Addr.String(), in[b.Addr], n, 1.0/3)
	}
	if n := testing.AllocsPerRun(100, func() { d.Select(buf[:0], false, Client{}) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

// A tier longer than the weights pickSpread keeps on the stack follows the
// same rule, with no allocation.
func TestSpreadLongTier(t *testing.T) {
	ws := make([]uint32, 200)
	for i := range ws {
		ws[i] = 1
	}
	ws[150] = 200
	bs := weighted(ws...)
	d := &Domain{MaxAnswers: 4, V4: bs}
	const n = 40000
	in := map[netip.Addr]int{}
	var buf [16]netip.Addr
	for range n {
		out := d.Select(buf[:0], false, Client{})
		if len(out) != 4 {
			t.Fatalf("%v", out)
		}
		for _, a := range out {
			in[a]++
		}
	}
	if in[bs[150].Addr] != n {
		t.Errorf("the backend with half the weight is in %d of %d sets", in[bs[150].Addr], n)
	}
	for _, i := range []int{0, 63, 64, 149, 151, 199} {
		within(t, fmt.Sprintf("weight 1 at %d", i), in[bs[i].Addr], n, 3.0/199)
	}
	if n := testing.AllocsPerRun(100, func() { d.Select(buf[:0], false, Client{}) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

func BenchmarkSelectSpread(b *testing.B) {
	for _, n := range []int{4, 16, 64, 100} {
		for _, k := range []int{2, 4, 8} {
			d := &Domain{MaxAnswers: k, FailOpen: true, V4: pool(n)}
			var dst [16]netip.Addr
			b.Run(fmt.Sprintf("n=%d/k=%d", n, k), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					d.Select(dst[:0], false, Client{})
				}
			})
		}
	}
}
