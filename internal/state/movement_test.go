package state

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/BulzN/gslbd/internal/health"
)

// These tests state, as properties, what "sticky with minimal disruption"
// means for weighted rendezvous hashing, and check each one over many client
// networks. Exact properties (nothing else moves) are asserted exactly.
// Statistical ones (how many move, how even the split is) are asserted with
// a 5 sigma binomial bound, so a correct implementation fails about once in
// two million runs and a broken one fails every time.

const movementClients = 40000

func weighted(ws ...uint32) []Backend {
	bs := make([]Backend, len(ws))
	for i, w := range ws {
		a := netip.AddrFrom4([4]byte{10, 1, 0, byte(i + 1)})
		st := &health.Status{}
		st.Force(true)
		bs[i] = Backend{Addr: a, Weight: w, Health: st, hash: addrHash(a)}
	}
	return bs
}

func clientNets() []Client {
	r := rand.New(rand.NewPCG(1, 2))
	cs := make([]Client, movementClients)
	for i := range cs {
		a := netip.AddrFrom4([4]byte{byte(r.UintN(223) + 1), byte(r.UintN(256)), byte(r.UintN(256)), 0})
		cs[i] = Client{Addr: a}
	}
	return cs
}

// answers returns, per client, the answered addresses in order.
func answers(bs []Backend, k int, cs []Client) [][]netip.Addr {
	d := &Domain{MaxAnswers: k, Affinity: true, V4: bs}
	out := make([][]netip.Addr, len(cs))
	var buf [16]netip.Addr
	for i, c := range cs {
		out[i] = slices.Clone(d.Select(buf[:0], false, c))
	}
	return out
}

func first(a [][]netip.Addr) []netip.Addr {
	f := make([]netip.Addr, len(a))
	for i := range a {
		f[i] = a[i][0]
	}
	return f
}

// within fails when got is further than 5 sigma from n*p.
func within(t *testing.T, what string, got int, n int, p float64) {
	t.Helper()
	mean, sigma := float64(n)*p, math.Sqrt(float64(n)*p*(1-p))
	if math.Abs(float64(got)-mean) > 5*sigma+1 {
		t.Errorf("%s: %d of %d, expected %.0f +- %.0f (5 sigma)", what, got, n, mean, 5*sigma)
	}
}

func TestMovementShare(t *testing.T) {
	ws := []uint32{1, 2, 3, 5, 10}
	var sum uint32
	for _, w := range ws {
		sum += w
	}
	bs := weighted(ws...)
	got := map[netip.Addr]int{}
	for _, a := range first(answers(bs, 1, clientNets())) {
		got[a]++
	}
	for i, b := range bs {
		within(t, fmt.Sprintf("share of weight %d", ws[i]), got[b.Addr], movementClients, float64(ws[i])/float64(sum))
	}
}

// Taking a backend down moves its clients and nobody else, and its clients
// spread over the others in proportion to their weights.
func TestMovementOnFailure(t *testing.T) {
	ws := []uint32{1, 2, 3, 5, 10}
	cs := clientNets()
	bs := weighted(ws...)
	before := first(answers(bs, 1, cs))
	for i := range bs {
		bs[i].Health.Force(false)
		after := first(answers(bs, 1, cs))
		bs[i].Health.Force(true)

		moved, onto := 0, map[netip.Addr]int{}
		for c := range cs {
			if before[c] != bs[i].Addr {
				if after[c] != before[c] {
					t.Fatalf("backend %d down: client %v moved from %v to %v without being on it", i, cs[c].Addr, before[c], after[c])
				}
				continue
			}
			moved++
			if after[c] == bs[i].Addr {
				t.Fatalf("backend %d down but still answered", i)
			}
			onto[after[c]]++
		}
		var rest uint32
		for j, w := range ws {
			if j != i {
				rest += w
			}
		}
		for j, b := range bs {
			if j != i {
				within(t, fmt.Sprintf("down %d: refugees to weight %d", i, ws[j]), onto[b.Addr], moved, float64(ws[j])/float64(rest))
			}
		}
	}
}

// Adding a backend takes clients from the others and only to itself.
func TestMovementOnAdd(t *testing.T) {
	cs := clientNets()
	bs := weighted(1, 2, 3, 5, 10, 4)
	old := first(answers(bs[:5], 1, cs))
	grown := first(answers(bs, 1, cs))
	moved := 0
	for c := range cs {
		if grown[c] != old[c] {
			moved++
			if grown[c] != bs[5].Addr {
				t.Fatalf("client %v moved between old backends: %v to %v", cs[c].Addr, old[c], grown[c])
			}
		}
	}
	within(t, "clients taken by a new weight 4 of 25", moved, movementClients, 4.0/25)
}

// A weight change is one-directional: raising it only gains clients,
// lowering it only loses them. This is what makes rampup a smooth ramp and
// not a reshuffle.
func TestMovementOnWeightChange(t *testing.T) {
	cs := clientNets()
	bs := weighted(4, 4, 4, 4)
	before := first(answers(bs, 1, cs))
	for _, w := range []uint32{5, 8, 16, 2, 1} {
		bs[1].Weight = w
		after := first(answers(bs, 1, cs))
		for c := range cs {
			if after[c] == before[c] {
				continue
			}
			if w > 4 && after[c] != bs[1].Addr {
				t.Fatalf("weight 4 to %d: client moved to %v, not to the raised backend", w, after[c])
			}
			if w < 4 && before[c] != bs[1].Addr {
				t.Fatalf("weight 4 to %d: client left %v, not the lowered backend", w, before[c])
			}
		}
	}
}

// The pick must not depend on the order backends are listed in, or on the
// process: two gslbd instances with the same backends agree.
func TestMovementIsOrderIndependent(t *testing.T) {
	cs := clientNets()[:5000]
	a := weighted(1, 2, 3, 5, 10)
	b := slices.Clone(a)
	r := rand.New(rand.NewPCG(7, 7))
	r.Shuffle(len(b), func(i, j int) { b[i], b[j] = b[j], b[i] })
	if !slices.Equal(first(answers(a, 1, cs)), first(answers(b, 1, cs))) {
		t.Fatal("answers depend on the order backends are listed in")
	}
}

// With several answers, a failure must cost a client only the answer that
// failed: every surviving address stays in its set, and one new address
// joins. Otherwise a resolver's cached set is invalidated more than it has to be.
func TestMovementMultiAnswer(t *testing.T) {
	cs := clientNets()
	bs := weighted(1, 2, 3, 5, 10, 4, 4, 2)
	for _, k := range []int{2, 3} {
		before := answers(bs, k, cs)
		for i := range bs {
			bs[i].Health.Force(false)
			after := answers(bs, k, cs)
			bs[i].Health.Force(true)
			for c := range cs {
				for _, a := range before[c] {
					if a != bs[i].Addr && !slices.Contains(after[c], a) {
						t.Fatalf("k=%d, backend %d down: client %v lost surviving answer %v (%v -> %v)", k, i, cs[c].Addr, a, before[c], after[c])
					}
				}
				if len(after[c]) != k {
					t.Fatalf("k=%d: got %d answers", k, len(after[c]))
				}
			}
		}
	}
}

// When a backend fails, the clients that had it as their second answer must
// not all land on one neighbour. Spread is by weight, not by list position.
func TestMovementSecondAnswerSpread(t *testing.T) {
	cs := clientNets()
	bs := weighted(4, 4, 4, 4, 4, 4)
	two := answers(bs, 2, cs)
	second := map[netip.Addr]int{}
	n := 0
	for c := range cs {
		if two[c][0] == bs[0].Addr {
			second[two[c][1]]++
			n++
		}
	}
	for _, b := range bs[1:] {
		within(t, "second answer of backend 0's clients on "+b.Addr.String(), second[b.Addr], n, 1.0/5)
	}
}

// A domain asked for no answers gives none, and does not panic.
func TestSelectZeroAnswers(t *testing.T) {
	d := &Domain{MaxAnswers: 0, Affinity: true, V4: weighted(1, 1)}
	var buf [4]netip.Addr
	if got := d.Select(buf[:0], false, Client{Addr: netip.MustParseAddr("192.0.2.0")}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

// The sampled answer counter estimates the split, and only for affinity.
func TestAnswerCounter(t *testing.T) {
	bs := weighted(1, 3)
	for i := range bs {
		bs[i].picks = new(atomic.Uint64)
	}
	d := &Domain{MaxAnswers: 1, Affinity: true, V4: bs}
	cs := clientNets()
	var buf [4]netip.Addr
	for round := range 4 {
		for _, c := range cs {
			c.Addr = netip.AddrFrom4([4]byte{c.Addr.As4()[0], c.Addr.As4()[1], byte(round), 0})
			d.Select(buf[:0], false, c)
		}
	}
	total := bs[0].Answers() + bs[1].Answers()
	want := uint64(4 * len(cs))
	if total < want*9/10 || total > want*11/10 {
		t.Errorf("estimated %d answers for %d queries", total, want)
	}
	// Answers multiplies the sample by answerSample. The binomial is over
	// the queries that were actually counted, not over that estimate.
	sampled := int(bs[0].picks.Load() + bs[1].picks.Load())
	within(t, "sampled share of weight 3 of 4", int(bs[1].picks.Load()), sampled, 0.75)

	plain := weighted(1, 3) // no counter
	for i := range 10000 { // a query that was put off and comes again
		c := cs[i%len(cs)]
		c.Again = true
		d.Select(buf[:0], false, c)
	}
	if n := int(bs[0].picks.Load() + bs[1].picks.Load()); n != sampled {
		t.Fatalf("queries that came again were counted, %d and not %d", n, sampled)
	}
	if (&Domain{MaxAnswers: 1, V4: plain}).Select(buf[:0], false, cs[0]); plain[0].Answers()+plain[1].Answers() != 0 {
		t.Error("counted without affinity")
	}
}
