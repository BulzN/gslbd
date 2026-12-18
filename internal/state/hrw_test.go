package state

import (
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/BulzN/gslbd/internal/health"
)

const q40 = 1 << 40

func TestLnTableMatchesTheLibrary(t *testing.T) {
	for i := range lnTable {
		want := math.Log(1 + float64(i)/4096)
		if got := float64(lnTable[i]) / q40; math.Abs(got-want) > 1e-12 {
			t.Fatalf("lnTable[%d] = %.15f, want %.15f", i, got, want)
		}
	}
	if got := float64(ln2Q40) / q40; math.Abs(got-math.Ln2) > 1e-12 {
		t.Fatalf("ln2Q40 = %v", got)
	}
}

// negLn against the library, as an absolute error in nats, and as a relative
// one where the value is small and a relative error is what ranks scores.
func TestNegLnAccuracy(t *testing.T) {
	xs := []uint64{0, 1, 2, 3, 1<<53 - 1, 1<<53 - 2, 1 << 52, 1<<52 - 1, 1<<52 + 1, 1 << 40, 1 << 20, 12345}
	// Around every power of two (where e changes) and at the edge of the series.
	for b := 1; b < 53; b++ {
		xs = append(xs, 1<<b-1, 1<<b, 1<<b+1)
	}
	edge := uint64(1<<54-1<<46) >> 1
	xs = append(xs, edge-2, edge-1, edge, edge+1, edge+2)
	r := rand.New(rand.NewPCG(3, 4))
	for range 200000 {
		xs = append(xs, r.Uint64()>>11)
	}
	var worstAbs, worstRel float64
	for _, x := range xs {
		u := (float64(x) + 0.5) / (1 << 53)
		want := -math.Log(u)
		if x > 1<<52 { // u near 1: log1p keeps the digits the library would lose
			want = -math.Log1p(-(1 - u))
		}
		got := float64(negLn(x)) / q40
		worstAbs = max(worstAbs, math.Abs(got-want))
		if want > 1e-3 {
			worstRel = max(worstRel, math.Abs(got-want)/want)
		}
		if math.Abs(got-want) > 1e-7 {
			t.Fatalf("negLn(%d) = %.12f, want %.12f", x, got, want)
		}
	}
	t.Logf("worst error over %d points: %.2e absolute, %.2e relative (for values above 1e-3)", len(xs), worstAbs, worstRel)
	if worstRel > 1e-4 {
		t.Errorf("relative error %.2e", worstRel)
	}
}

// -ln u falls as u rises. The interpolation may wobble by its own error at
// the joins, never more.
func TestNegLnIsMonotone(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	prev := ^uint64(0)
	var worst float64
	for i := range 2_000_000 {
		x := uint64(i) * (1 << 53 / 2_000_000)
		v := negLn(x + r.Uint64N(1<<53/2_000_000))
		if v > prev {
			worst = max(worst, float64(v-prev)/q40)
		}
		prev = v
	}
	if worst > 1e-7 {
		t.Fatalf("-ln rose by %.2e somewhere", worst)
	}
}

func TestBeatsIsATotalOrder(t *testing.T) {
	mk := func(w, l, h uint64, a byte) scored {
		return scored{w: w, l: l, b: &Backend{hash: h, Addr: netip.AddrFrom4([4]byte{10, 0, 0, a})}}
	}
	cases := []struct {
		a, b scored
		want bool
	}{
		{mk(2, 10, 1, 1), mk(1, 10, 2, 2), true},        // double the weight
		{mk(1, 5, 1, 1), mk(1, 10, 2, 2), true},         // half the l
		{mk(1, 10, 1, 1), mk(2, 20, 2, 2), true},        // equal score, lower hash wins
		{mk(2, 20, 2, 2), mk(1, 10, 1, 1), false},       // and not the other way
		{mk(1, 0, 9, 1), mk(1000, 1, 1, 2), true},       // zero l is infinite
		{mk(1, 0, 1, 1), mk(1, 0, 2, 2), true},          // two infinite, hash decides
		{mk(1, 10, 7, 1), mk(1, 10, 7, 2), true},        // same score and hash, address decides
		{mk(1<<40, 1<<45, 1, 1), mk(3, 1, 2, 2), false}, // big products do not overflow
	}
	for i, c := range cases {
		if got := c.a.beats(&c.b); got != c.want {
			t.Errorf("case %d: beats = %v, want %v", i, got, c.want)
		}
		if c.want && c.b.beats(&c.a) {
			t.Errorf("case %d: both beat each other", i)
		}
	}
	a := mk(1, 10, 1, 1)
	if a.beats(&a) {
		t.Error("a score beats itself")
	}
}

// vectors are the numbers every architecture must reproduce exactly. They
// were computed once, then confirmed on amd64, arm64, s390x (big endian),
// ppc64le, riscv64 and 386 (32 bit) by make determinism.
func vectors() (logs, winners uint64) {
	hl := fnv.New64a()
	var b [8]byte
	put := func(h interface{ Write([]byte) (int, error) }, v uint64) {
		for i := range b {
			b[i] = byte(v >> (8 * i))
		}
		_, _ = h.Write(b[:])
	}
	for i := range uint64(3_000_000) {
		put(hl, negLn(mix(i+1)>>11))
	}
	hw := fnv.New64a()
	bs := weighted(1, 2, 3, 5, 10, 4, 4, 2, 7, 9)
	for i := range bs {
		bs[i].Health = &health.Status{}
		bs[i].Health.Force(true)
	}
	d := &Domain{MaxAnswers: 3, Affinity: true, V4: bs}
	var buf [16]netip.Addr
	for i := range uint64(400_000) {
		a := netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 0})
		for _, ans := range d.Select(buf[:0], false, Client{Addr: a}) {
			put(hw, uint64(ans.As4()[3]))
		}
	}
	return hl.Sum64(), hw.Sum64()
}

func TestVectors(t *testing.T) {
	const wantLogs, wantWinners uint64 = 0xfa6212286a637bf7, 0xd6a0221e5bdc1caa
	logs, winners := vectors()
	t.Logf("logs %#x winners %#x", logs, winners)
	if logs != wantLogs || winners != wantWinners {
		t.Fatalf("vectors changed: logs %#x (want %#x), winners %#x (want %#x)", logs, wantLogs, winners, wantWinners)
	}
}
