package telemetry

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// OTLP base-2 exponential histogram (OpenTelemetry metrics data model).
//
// Bucket i covers (base^i, base^(i+1)] with base = 2^(2^-Scale). At Scale 3
// there are 8 buckets per power of two, each about 9% wide, so any quantile
// is known within ~9% relative error, in fixed memory, for any distribution.
//
// The index is computed without a logarithm (the spec's "lookup table"
// method): the float64 exponent gives the power of two, and the mantissa is
// compared with the 2^Scale-1 precomputed mantissas of the sub-boundaries.
// O(2^Scale) comparisons, no allocation, no floating-point math.
const (
	Scale    = 3
	minExp   = -30 // 2^-30 s ~ 0.93 ns
	maxExp   = 10  // 2^10 s = 1024 s
	minIndex = minExp << Scale
	nBuckets = (maxExp - minExp) << Scale
)

// subBoundaries[j] is the 52-bit mantissa of 2^((j+1)/2^Scale).
var subBoundaries = func() (b [1<<Scale - 1]uint64) {
	for j := range b {
		b[j] = math.Float64bits(math.Exp2(float64(j+1)/(1<<Scale))) & (1<<52 - 1)
	}
	return b
}()

// bucketIndex returns the OTLP bucket index of v > 0 at Scale.
func bucketIndex(v float64) int {
	bits := math.Float64bits(v)
	exp := int(bits>>52&0x7ff) - 1023
	mant := bits & (1<<52 - 1)
	if mant == 0 {
		// An exact power of two is the upper (inclusive) boundary of the
		// bucket below it.
		return exp<<Scale - 1
	}
	j := 0
	for j < len(subBoundaries) && subBoundaries[j] < mant {
		j++
	}
	return exp<<Scale + j
}

// HistShard is the part of a Histogram one goroutine records into. Adds on
// a shard nobody else writes are uncontended.
type HistShard struct {
	count  atomic.Uint64
	zero   atomic.Uint64
	sumNs  atomic.Uint64
	counts [nBuckets]atomic.Uint64
	_      [128]byte
}

// Record adds one duration. Three uncontended atomic adds; no allocation.
// Durations outside [~1ns, 1024s] land in the edge buckets.
func (s *HistShard) Record(d time.Duration) {
	s.count.Add(1)
	if d <= 0 {
		s.zero.Add(1)
		return
	}
	s.sumNs.Add(uint64(d))
	i := min(max(bucketIndex(d.Seconds())-minIndex, 0), nBuckets-1)
	s.counts[i].Add(1)
}

// Histogram is a sharded exponential histogram of durations in seconds.
type Histogram struct {
	mu     sync.Mutex
	shards []*HistShard
}

// Shard returns a new shard for one recording goroutine.
func (h *Histogram) Shard() *HistShard {
	s := &HistShard{}
	h.mu.Lock()
	h.shards = append(h.shards, s)
	h.mu.Unlock()
	return s
}

// HistPoint is a histogram snapshot in OTLP form: Buckets[k] counts bucket
// index Offset+k.
type HistPoint struct {
	Count   uint64
	Zero    uint64
	Sum     float64 // seconds
	Scale   int32
	Offset  int32
	Buckets []uint64
}

// Point sums the shards. Called at collection time only.
func (h *Histogram) Point() *HistPoint {
	var all [nBuckets]uint64
	p := &HistPoint{Scale: Scale}
	var sumNs uint64
	h.mu.Lock()
	for _, s := range h.shards {
		p.Count += s.count.Load()
		p.Zero += s.zero.Load()
		sumNs += s.sumNs.Load()
		for i := range all {
			all[i] += s.counts[i].Load()
		}
	}
	h.mu.Unlock()
	p.Sum = float64(sumNs) / 1e9
	lo, hi := 0, nBuckets-1
	for lo <= hi && all[lo] == 0 {
		lo++
	}
	for hi >= lo && all[hi] == 0 {
		hi--
	}
	if lo <= hi {
		p.Offset = int32(minIndex + lo)
		p.Buckets = append([]uint64(nil), all[lo:hi+1]...)
	}
	return p
}

// Quantile estimates the q-quantile (0..1) in seconds from the bucket
// midpoints (geometric), within one bucket width. Zero if empty.
func (p *HistPoint) Quantile(q float64) float64 {
	if p.Count == 0 {
		return 0
	}
	rank := uint64(math.Ceil(q * float64(p.Count)))
	if rank <= p.Zero {
		return 0
	}
	seen := p.Zero
	base := math.Exp2(math.Exp2(-float64(p.Scale)))
	for k, c := range p.Buckets {
		seen += c
		if seen >= rank {
			lower := math.Pow(base, float64(int(p.Offset)+k))
			return lower * math.Sqrt(base)
		}
	}
	return math.Pow(base, float64(int(p.Offset)+len(p.Buckets)))
}
