// Package rrl is DNS Response Rate Limiting (Vixie & Schryver, ISC-TN-2012-1,
// as in BIND) implemented with the Generic Cell Rate Algorithm.
//
// RRL keeps an authoritative server from being used to reflect and
// amplify traffic at a victim whose address is spoofed in the queries. It
// limits identical responses to one client network: the key is the
// client's prefix (/24 for IPv4, /56 for IPv6), the response class, and the
// imputed name (the query name for answers, the zone for negative answers,
// nothing for errors).
//
// GCRA (ITU-T I.371) keeps one number per key, the theoretical arrival time
// TAT. With period T = 1/rate and burst tolerance tau, a response at time t
// conforms if max(TAT, t) - t <= tau; it then sets TAT = max(TAT, t) + T.
// Like RRL, a non-conforming response still adds T to TAT (capped at t +
// window), so a sustained flood stays limited until it stops. O(1) per
// response, 16 bytes per key, no allocation.
//
// One table serves every DNS worker, updated with compare-and-swap, so
// rates are exact whatever the client's port behaviour. (Per-worker tables
// would need the rate split N ways, and Poisson clustering of a client's
// queries onto one worker then limits legitimate traffic well below the
// configured rate; the end-to-end test caught exactly that.) Contention is
// confined to keys under attack, whose responses are being dropped anyway.
package rrl

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Action is the decision for one response.
type Action uint8

// Decisions. Slip means: send a minimal truncated response (TC=1) instead,
// so a real client retries over TCP, which cannot be spoofed.
const (
	Allow Action = iota
	Drop
	Slip
)

// Response classes, part of the key.
const (
	ClassAnswer   = iota // positive answer: keyed on the query name
	ClassNegative        // NXDOMAIN or NODATA: keyed on the zone
	ClassError           // errors: keyed on the client network only
)

// Config of the limiter.
type Config struct {
	PerSecond float64       // identical responses per second per key
	Window    time.Duration // longest a limited key stays limited after the flood
	Slip      int           // every Slip-th limited response is truncated; 0 never
	V4Bits    int           // client prefix lengths
	V6Bits    int
	Entries   int // keys tracked
	Exempt    []netip.Prefix
	Seed      maphash.Seed
}

const ways = 4

type entry struct {
	tag atomic.Uint64
	tat atomic.Int64
}

// Limiter is safe for concurrent use.
type Limiter struct {
	sets  [][ways]entry
	locks [256]struct {
		sync.Mutex
		_ [56]byte // one cache line each
	}
	mask   uint64
	period int64 // ns between conforming responses for one key
	tau    int64 // burst tolerance: one second of credit
	window int64
	slip   int
	v4, v6 int
	exempt []netip.Prefix
	seed   maphash.Seed
}

// New returns a limiter. A zero Seed draws a random one.
func New(c Config) *Limiter {
	if c.Seed == (maphash.Seed{}) {
		c.Seed = maphash.MakeSeed()
	}
	n := 1
	for n*ways < c.Entries {
		n <<= 1
	}
	return &Limiter{
		sets:   make([][ways]entry, n),
		mask:   uint64(n - 1), //nolint:gosec // n > 0
		period: int64(float64(time.Second) / c.PerSecond),
		tau:    int64(time.Second),
		window: int64(c.Window),
		slip:   c.Slip,
		v4:     c.V4Bits,
		v6:     c.V6Bits,
		exempt: c.Exempt,
		seed:   c.Seed,
	}
}

// Decide accounts one response to client at monotonic time now (ns).
// slips is the caller's own counter of limited responses (one per worker,
// so no shared counter is contended during a flood).
func (l *Limiter) Decide(now int64, client netip.Addr, class uint8, name []byte, slips *int) Action {
	for _, p := range l.exempt {
		if p.Contains(client) {
			return Allow
		}
	}
	tag := l.key(client, class, name) | 1 // 0 marks an empty way
	s := &l.sets[tag&l.mask]
	var e *entry
	for i := range s {
		if s[i].tag.Load() == tag {
			e = &s[i]
			break
		}
	}
	if e == nil {
		e = l.insert(s, tag)
	}
	for {
		old := e.tat.Load()
		t := max(old, now)
		if t-now > l.tau {
			if !e.tat.CompareAndSwap(old, min(t+l.period, now+l.window)) {
				continue
			}
			if l.slip > 0 {
				if *slips++; *slips >= l.slip {
					*slips = 0
					return Slip
				}
			}
			return Drop
		}
		if e.tat.CompareAndSwap(old, t+l.period) {
			return Allow
		}
	}
}

// insert claims a way for tag. Only new keys come here, so a striped lock
// costs the hot path nothing; under it, concurrent inserters of one key
// find the first one's way instead of each claiming one and each starting
// a fresh budget (which let one key through more than its burst). The way
// replaced is the one whose schedule ends first, the most likely expired.
// Its TAT is reset with a CAS from the value read before the claim, so an
// update made since by a peer that already found the new tag is kept.
func (l *Limiter) insert(s *[ways]entry, tag uint64) *entry {
	mu := &l.locks[tag&l.mask&255]
	mu.Lock()
	defer mu.Unlock()
	for i := range s {
		if s[i].tag.Load() == tag {
			return &s[i]
		}
	}
	oldest := 0
	for i := 1; i < ways; i++ {
		if s[i].tat.Load() < s[oldest].tat.Load() {
			oldest = i
		}
	}
	e := &s[oldest]
	prev := e.tat.Load()
	e.tag.Store(tag)
	e.tat.CompareAndSwap(prev, 0)
	return e
}

// key hashes class | client prefix | imputed name. maphash is keyed per
// process, so an attacker cannot precompute colliding keys.
func (l *Limiter) key(client netip.Addr, class uint8, name []byte) uint64 {
	var buf [1 + 16 + 255]byte
	buf[0] = class
	bits := l.v6
	if client.Is4() {
		bits = l.v4
	}
	p, _ := client.Prefix(bits)
	a := p.Addr().As16()
	copy(buf[1:], a[:])
	n := 17 + copy(buf[17:], name)
	return maphash.Bytes(l.seed, buf[:n])
}
