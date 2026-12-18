package state

import "math/bits"

//go:generate go run hrw_gen.go

// Weighted rendezvous hashing scores a client and a backend with
// w / -ln(u), where w is the weight and u is a uniform number in (0,1) taken
// from a hash of the two. The backend with the highest score wins.
//
// The score is computed with integers only, on purpose. Floating point gives
// the same answer on every machine for + - * / and square root, but not for
// the logarithm: the math library and the compiler (which may fuse x*y+z into
// one rounding on arm64, ppc64, s390x and riscv64, as the Go specification
// allows) can change the last bits. Two gslbd nodes on different machines
// would then disagree on a client whose two best scores are within a few
// ulps, and they would answer it differently. With integers every node
// computes the same bits, by construction, and the tests run the same
// vectors on six architectures to show it.

// negLn returns -ln(u) with 40 fraction bits, for u = (x + 1/2) / 2^53 and x
// a 53 bit integer, so 0 < u < 1.
//
// Write m = 2x + 1, so u = m / 2^54, and m = 2^e f with 1 <= f < 2. Then
// -ln u = (54 - e) ln 2 - ln f. ln f comes from a table of 4096 intervals with
// linear interpolation, which is within 2^-26 of the true value. Close to
// u = 1 the subtraction would lose all its digits, so there -ln u is summed
// from its series in v = 1 - u.
func negLn(x uint64) uint64 {
	m := x<<1 | 1
	if m > 1<<54-1<<46 { // v = 1 - u < 2^-8
		v := (1<<54 - m) >> 14 // 40 fraction bits
		v2 := v * v >> 40
		v3 := v2 * v >> 40
		v4 := v3 * v >> 40
		v5 := v4 * v >> 40
		return v + v2/2 + v3/3 + v4/4 + v5/5
	}
	lz := uint(bits.LeadingZeros64(m))
	e := 63 - lz
	norm := m << lz // the leading one is bit 63
	i := norm >> 51 & 4095
	rest := norm & (1<<51 - 1)
	lo, hi := lnTable[i], lnTable[i+1]
	lnf := lo + (hi-lo)*(rest>>21)>>30
	return uint64(54-e)*ln2Q40 - lnf
}

// scored is a backend with its weight and its -ln(u) for one client.
type scored struct {
	w, l uint64
	b    *Backend
}

// beats reports whether c has a higher score than d, that is w/l > w'/l',
// decided as w l' > w' l in 128 bits, with no division and no rounding. It is
// a strict total order: equal scores are ordered by the hash of the address,
// then by the address, so every node ranks the same way even on a tie. A zero
// l is an infinite score, which the cross product orders correctly.
func (c *scored) beats(d *scored) bool {
	h1, l1 := bits.Mul64(c.w, d.l)
	h2, l2 := bits.Mul64(d.w, c.l)
	if h1 != h2 {
		return h1 > h2
	}
	if l1 != l2 {
		return l1 > l2
	}
	if c.b.hash != d.b.hash {
		return c.b.hash < d.b.hash
	}
	return c.b.Addr.Less(d.b.Addr)
}
