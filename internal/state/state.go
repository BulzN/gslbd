// Package state compiles a validated configuration into an immutable
// Snapshot that the DNS hot path reads without locks.
//
// Writers (startup, reload) build a complete new Snapshot and publish it
// with one atomic pointer store. Readers load the pointer once per query and
// never see a half-applied change. Health is not part of the rebuild: each
// Backend points at a live health.Status, so a health flip costs one atomic
// store and no reallocation.
package state

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnssec"
	"github.com/BulzN/gslbd/internal/geoip"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/telemetry"
)

// Snapshot is an immutable view of everything the DNS server answers from.
type Snapshot struct {
	Generation uint64
	Loaded     time.Time
	Zones      []*Zone   // sorted by name, for the API
	Domains    []*Domain // sorted by name, for the API
	Regions    []string  // region id -> name; id 0 is "no region"

	zones   map[string]*Zone      // key: lower-case wire-format name
	domains map[string]*Domain    // key: lower-case wire-format name
	records map[string][]*Records // key: lower-case wire-format name
	others  map[string]bool       // names that exist without being a domain: owners of records, and empty non-terminals
	agents  map[string]bool       // agent domains of RFC 9567 in zones served here
	listed  map[netip.Addr]bool   // every backend address
	topo    []topoLevel           // longest prefix first
	geo     *geoip.Table          // clients no topology prefix matches; nil: none
	order   [][]uint16            // region id -> itself, then its fallbacks
}

// topoLevel holds the topology prefixes of one length and family. Longest
// prefix match is one map probe per distinct length, without allocation.
type topoLevel struct {
	bits int
	v4   bool
	m    map[netip.Prefix]uint16
}

// Zone is an authoritative zone with its apex records pre-encoded.
type Zone struct {
	Name   string
	TTL    uint32   // SOA and NS records
	NegTTL uint32   // negative answers: min(TTL, SOA minimum), RFC 2308
	SOA    []byte   // SOA RDATA in wire format
	Serial uint32   // SOA SERIAL, copied into ZONEVERSION (RFC 9660)
	NS     [][]byte // NS RDATA (target names) in wire format

	ErrorReports []byte // agent domain in wire format (RFC 9567); nil: none

	Sec *dnssec.Zone // nil: unsigned
}

// Domain is a GSLB name.
type Domain struct {
	Name       string
	TTL        uint32
	MaxAnswers int
	FailOpen   bool
	UpShare    float64   // up_threshold
	Rampup     int64     // slow start after recovery, nanoseconds; 0: off
	Warmup     float64   // share of answers sent to the next priority
	Affinity   bool      // sticky per client network
	Geo        bool      // some backend has a region
	V4, V6     []Backend // sorted by priority, then config order
}

// ClientAware reports whether the answer depends on the client address,
// which decides the EDNS Client Subnet scope of the response (RFC 7871).
func (d *Domain) ClientAware() bool { return d.Affinity || d.Geo }

// Backend is one answer candidate.
type Backend struct {
	Addr     netip.Addr
	Probe    netip.AddrPort // health target; zero when the backend is not checked
	Weight   uint32
	Priority uint32
	Region   uint16         // 0: none
	Health   *health.Status // nil: not checked, always up
	hash     uint64         // of Addr, for rendezvous hashing
	pin      *atomic.Uint32 // operator override and reported capacity, see Pins, nil for none
	picks    *atomic.Uint64 // sampled first answers, with affinity only, see Answers
}

// VoteKey is the identity peers use for this backend's probe. Two domains
// can list the same IP on different ports, and those are different probes.
// An unchecked backend has no vote.
func (b Backend) VoteKey() string {
	if b.Probe.IsValid() {
		return b.Probe.String()
	}
	return b.Addr.String()
}

// answerSample is how many queries go by for each one counted in picks.
// Counting every query would make all cores write one cache line per answer.
const answerSample = 16

// Answers estimates how many queries had this backend as their first answer
// since the configuration was loaded. It is only kept for domains with
// affinity, where the split of the clients between backends can be uneven
// however good the hash is, and is 0 for the others.
func (b *Backend) Answers() uint64 {
	if b.picks == nil {
		return 0
	}
	return b.picks.Load() * answerSample
}

// Up reports whether the backend may be answered.
func (b *Backend) Up() bool {
	_, avail := b.Live()
	return avail > 0
}

// Live returns the backend's effective weight, and how much of it is
// available: 0 when the backend is down, else the part its reported capacity
// leaves (see Pins.Report). The weight is the configured one times the
// override's percent: 0 means the backend takes no part in answers
// (configured weight 0, weight override 0, or a drain). Only ratios of these
// numbers mean anything. The selection loops call it per backend, so the
// override and the capacity share one word and it is one atomic load.
func (b *Backend) Live() (weight, avail uint64) {
	if b.pin != nil {
		if v := b.pin.Load(); v != noOverrideCell {
			return b.liveSet(v)
		}
	}
	weight = uint64(b.Weight) * (100 * FullCapacity)
	if b.Health == nil || b.Health.Up() {
		return weight, weight
	}
	return weight, 0
}

// liveSet is Live for an address with an override or a report on it. It is
// kept apart so that the common case stays small.
func (b *Backend) liveSet(v uint32) (weight, avail uint64) {
	o := overrideOf(v)
	if o.State == PinDrain {
		return 0, 0
	}
	w := uint64(b.Weight) * uint64(o.Weight)
	switch {
	case o.State == PinUp: // the operator overrules the probe and the report
		return w * FullCapacity, w * FullCapacity
	case o.State == PinDown || b.Health != nil && !b.Health.Up():
		return w * FullCapacity, 0
	}
	return w * FullCapacity, w * uint64(capacityOf(v))
}

// Capacity is the capacity last reported for the backend's address, in
// percent: FullCapacity when nothing is reported.
func (b *Backend) Capacity() uint32 {
	if b.pin == nil {
		return FullCapacity
	}
	return capacityOf(b.pin.Load())
}

// Override returns what the operator set on the backend's address.
func (b *Backend) Override() Override {
	if b.pin == nil {
		return NoOverride
	}
	return overrideOf(b.pin.Load())
}

// Pin returns the operator's pin of the backend.
func (b *Backend) Pin() Pin { return b.Override().State }

// HasBackend reports whether any domain lists the address.
func (s *Snapshot) HasBackend(a netip.Addr) bool { return s.listed[a.Unmap()] }

// RegionName returns the name of the backend's region, or "".
func (s *Snapshot) RegionName(id uint16) string { return s.Regions[id] }

// Zone returns the closest enclosing zone of the lower-case wire-format name
// and the offset of the zone apex inside it. labels holds the offset of each
// label start in name, first label first.
func (s *Snapshot) Zone(name []byte, labels []uint8) (*Zone, int) {
	for _, off := range labels {
		if z := s.zones[string(name[off:])]; z != nil { // no allocation: map index of string(bytes)
			return z, int(off)
		}
	}
	return nil, 0
}

// Domain returns the domain registered at the lower-case wire-format name.
func (s *Snapshot) Domain(name []byte) *Domain { return s.domains[string(name)] }

// Exists reports whether name exists without being a domain.
func (s *Snapshot) Exists(name []byte) bool { return s.others[string(name)] }

// RegionOrder returns the regions to try for a client address, nearest
// first, or nil when the address is in no region. The slice is shared.
func (s *Snapshot) RegionOrder(a netip.Addr) []uint16 {
	return s.order[s.regionOf(a)]
}

func (s *Snapshot) regionOf(a netip.Addr) uint16 {
	if !a.IsValid() {
		return 0
	}
	for i := range s.topo {
		l := &s.topo[i]
		if l.v4 != a.Is4() {
			continue
		}
		if p, err := a.Prefix(l.bits); err == nil {
			if id, ok := l.m[p]; ok {
				return id
			}
		}
	}
	if s.geo != nil {
		return s.geo.Lookup(a)
	}
	return 0
}

// Client is what selection knows about the querier.
type Client struct {
	Addr    netip.Addr // EDNS Client Subnet address, else the resolver
	Regions []uint16   // see Snapshot.RegionOrder; nil if unknown
	Again   bool       // the same query as before: do not count its answer twice
}

// Select appends to dst the addresses to answer for the address family and
// returns it. It returns dst unchanged when no backend may be answered.
//
// One algorithm covers every policy. A group is the backends of one
// priority, restricted to one region when steering by geo:
//  1. with geo steering, the client's region, then its fallback regions in
//     order, then all backends;
//  2. within those, the lowest priority with enough weight up;
//  3. without affinity, MaxAnswers backends of it drawn at random in
//     proportion to weight, see pickSpread.
//  4. with affinity, the top MaxAnswers backends by weighted rendezvous
//     hashing of the client network. A client keeps its backend, and a
//     failure only moves the clients that had the failed one, see pickRank.
//
// "Enough weight up" degrades in three passes: first a group needs at least
// UpShare of its weight up (gdnsd's up_thresh), then any backend up, then,
// with FailOpen, steps 1-4 as if everything were up.
//
// It is lock-free and does not allocate. Random numbers come from the
// math/rand/v2 top-level functions, which use a per-thread generator.
func (d *Domain) Select(dst []netip.Addr, v6 bool, c Client) []netip.Addr {
	bs := d.V4
	if v6 {
		bs = d.V6
	}
	sel := selector{affinity: d.Affinity, again: c.Again, warmup: d.Warmup, rampup: d.Rampup}
	if d.Affinity {
		sel.key = addrHash(c.Addr)
	}
	if d.Rampup > 0 {
		sel.now = health.Mono() // only rampup domains pay for a clock read
	}
	n := len(dst)
	for pass := range 3 {
		switch pass {
		case 0:
			if d.UpShare == 0 {
				continue
			}
			sel.share = d.UpShare
		case 1:
			sel.share = 0
		case 2:
			if !d.FailOpen {
				return dst
			}
			sel.all = true
		}
		if d.Geo {
			for _, r := range c.Regions {
				sel.region = r
				if out := sel.pick(bs, d.MaxAnswers, dst); len(out) > n {
					return out
				}
			}
		}
		sel.region = 0
		if out := sel.pick(bs, d.MaxAnswers, dst); len(out) > n {
			return out
		}
	}
	return dst
}

type selector struct {
	all      bool    // ignore health (fail open)
	share    float64 // minimum share of a group's weight that must be up
	region   uint16  // only this region; 0: any
	affinity bool
	again    bool    // do not count this answer
	key      uint64  // client network hash, with affinity
	warmup   float64 // probability of answering from the next priority
	rampup   int64   // slow-start duration, ns
	now      int64   // health.Mono(), with rampup
}

// pickWeight is what the backend weighs in this pass: 0 when it may not be
// picked, else its available weight, shaped by slow start when some backend of
// its group is ramping. The selection loops call it per backend, so it is one
// function and not a chain of small ones.
func (s *selector) pickWeight(b *Backend, rp *ramp) uint64 {
	if s.region != 0 && b.Region != s.region {
		return 0
	}
	w, avail := b.Live()
	if s.all {
		avail = w
	}
	if rp.on && avail > 0 {
		return s.rampWeight(b, avail, rp)
	}
	return avail
}

// ramp describes how slow start shapes the weights of one priority group.
// It is only filled in when a backend of the group is ramping, otherwise
// weights are the configured ones.
//
// A backend that came up r of the way through rampup (0 < r < 1) gets the
// share r times the share it would have at full weight, s = w / W, where W is
// the configured weight of the group's backends that are up. So its share of
// the answers grows linearly in time, from 0 to s. The backends that are not
// ramping split what is left, in proportion to their own weights. Scaling the
// weight by r alone would not do this: a weight 9 backend among a weight 1
// peer would hold 47% of the answers at r = 0.1, not 9%.
//
// When every backend of the group is ramping, nobody is left to take the
// rest, so the shares follow r x weight. That is the case right after a
// start, when every backend has just come up.
type ramp struct {
	on    bool    // some backend of the group is ramping
	invUp float64 // 1 / W
	rest  float64 // share left per unit of weight for backends not ramping
}

// rampScale turns a share in 0..1 into the integer weight used for picking.
const rampScale = 1 << 40

// fraction is how far through rampup the backend is, 1 when it is not ramping.
func (s *selector) fraction(b *Backend) float64 {
	if s.rampup > 0 && b.Health != nil {
		if since := b.Health.UpSince(); since > 0 {
			if el := s.now - since; el >= 0 && el < s.rampup {
				return float64(el) / float64(s.rampup)
			}
		}
	}
	return 1
}

// rampWeight is the picking weight of a backend whose available weight is w,
// in a group where some backend is ramping, see ramp.
func (s *selector) rampWeight(b *Backend, w uint64, rp *ramp) uint64 {
	share := rp.rest
	if r := s.fraction(b); r < 1 {
		share = r * rp.invUp
	}
	return max(1, uint64(share*float64(w)*rampScale))
}

// sumWeights is the total picking weight of the eligible backends of tier,
// for a group where some backend is ramping. Otherwise the total is the
// weight that is available, see total.
func (s *selector) sumWeights(tier []Backend, rp *ramp) uint64 {
	var sum uint64
	for i := range tier {
		sum += s.pickWeight(&tier[i], rp)
	}
	return sum
}

// total is the picking weight of a tier whose available weight is up.
func (s *selector) total(tier []Backend, up uint64, rp *ramp) uint64 {
	if rp.on {
		return s.sumWeights(tier, rp)
	}
	return up
}

// group scans the priority group starting at i. It returns its end, the
// available and total effective weight (for up_threshold), and how slow start
// shapes its weights. A backend at 30% capacity counts as 30% up, so a site
// that lost most of its machines yields like one that lost most backends.
func (s *selector) group(bs []Backend, i int) (j int, up, total uint64, rp ramp) {
	var ramping float64 // sum of r x weight over the backends that are ramping
	var settled uint64  // weight of the backends that are up and not ramping
	for j = i; j < len(bs) && bs[j].Priority == bs[i].Priority; j++ {
		b := &bs[j]
		w, avail := b.Live()
		if w == 0 || (s.region != 0 && b.Region != s.region) {
			continue // drained or out of region: not part of this group
		}
		total += w
		if s.all {
			avail = w
		}
		if avail == 0 {
			continue
		}
		up += avail
		if s.rampup > 0 {
			if r := s.fraction(b); r < 1 {
				rp.on = true
				ramping += r * float64(avail)
				continue
			}
			settled += avail
		}
	}
	if rp.on {
		rp.invUp = 1 / float64(up)
		if settled > 0 {
			rp.rest = (1 - ramping*rp.invUp) / float64(settled)
		}
	}
	return j, up, total, rp
}

func (s *selector) pick(bs []Backend, k int, dst []netip.Addr) []netip.Addr {
	for i := 0; i < len(bs); {
		j, up, total, rp := s.group(bs, i)
		if up > 0 && float64(up) >= s.share*float64(total) {
			// Warmup: a small share of answers goes to the next priority so a
			// standby site is never cold when it has to take over.
			if s.warmup > 0 && rand.Float64() < s.warmup {
				for n := j; n < len(bs); {
					m, nup, _, nrp := s.group(bs, n)
					if nup > 0 {
						return s.pickTier(bs[n:m], s.total(bs[n:m], nup, &nrp), k, dst, &nrp)
					}
					n = m
				}
			}
			return s.pickTier(bs[i:j], s.total(bs[i:j], up, &rp), k, dst, &rp)
		}
		i = j
	}
	return dst
}

func (s *selector) pickTier(tier []Backend, sum uint64, k int, dst []netip.Addr, rp *ramp) []netip.Addr {
	if s.affinity {
		return s.pickRank(tier, k, dst, rp)
	}
	if sum == 0 || k <= 0 {
		return dst // nothing asked for, or everything flipped down since pick looked
	}
	r := rand.Uint64N(sum)
	if k > 1 {
		return s.pickSpread(tier, sum, k, dst, rp, r, rand.Uint64())
	}
	last := -1
	for i := range tier {
		if w := s.pickWeight(&tier[i], rp); w > 0 {
			last = i
			if r < w {
				break
			}
			r -= w
		}
	}
	if last < 0 {
		return dst // everything flipped down since pick summed the weights
	}
	return append(dst, tier[last].Addr)
}

// pickSpread appends k backends of the tier, drawn by weight. sum is the
// tier's picking weight W, r is uniform below it, v is any uniform number.
//
// The backend that r falls on is answered first, so clients that take the
// first address follow the weights: P(first = i) = w_i / W. Many resolvers
// and clients shuffle the set instead. Then a backend gets 1/k of the traffic
// of every set it is in, so its chance to be in one must follow the weights
// too: P(i in set) = k w_i / W. Systematic sampling gives both from the one
// number r: the set is what lies at r and at the k-1 points W/k, 2W/k, ...
// further on, around the end of the list. (The next ones in list order, which
// is what gslbd answered before, put a weight 1 backend listed after a weight
// 100 one in 98% of the sets, and its twin further down in 2%.)
//
// A backend of weight W/k or more would be hit more than once. An answer
// cannot repeat it, so it is in every set, and the others share the points
// that are left by the same rule.
//
// It costs O(n), or O(n min(n,k)) at worst: one pass more for each time that
// taking the heavy backends out makes another one heavy. It does not
// allocate. A tier has at most n different sets, not n choose k, so the
// signatures of a signed zone stay in the cache.
func (s *selector) pickSpread(tier []Backend, sum uint64, k int, dst []netip.Addr, rp *ramp, r, v uint64) []netip.Addr {
	// Every pass needs every weight, and reading one from memory is most of
	// its cost, so the first ones are read once and kept on the stack. In a
	// longer tier the rest is read live, and if health flips between two
	// passes one answer may be short. It never repeats an address, because a
	// single pass writes it.
	var kept [64]uint64
	for i := range min(len(tier), len(kept)) {
		kept[i] = s.pickWeight(&tier[i], rp)
	}
	weight := func(i int) uint64 {
		if i < len(kept) {
			return kept[i]
		}
		return s.pickWeight(&tier[i], rp)
	}

	first := -1
	for i := range tier {
		if w := weight(i); w > 0 {
			first = i
			if r < w {
				break
			}
			r -= w // in the end, where in first it falls
		}
	}
	if first < 0 {
		return dst // everything flipped down since pick summed the weights
	}
	full := len(dst) + k
	dst = append(dst, tier[first].Addr)

	// left points go to the light backends, which weigh rest together.
	// before is what the light ones listed ahead of first weigh, and sure
	// says that first is a heavy one.
	left, rest := uint64(k), sum //nolint:gosec // 1 <= k <= 16
	var before uint64
	var sure bool
	for heavy := uint64(0); ; {
		var n, light uint64
		before, sure = 0, false
		for i := range tier {
			switch w := weight(i); {
			case w == 0:
			case w*left >= rest:
				n++
				sure = sure || i == first
			default:
				light += w
				if i < first {
					before += w
				}
			}
		}
		if n <= heavy {
			break // no new heavy backend
		}
		heavy, left, rest = n, uint64(k)-min(n, uint64(k)), light //nolint:gosec // 1 <= k <= 16
	}

	// Positions are scaled by left, so that the points are rest apart and
	// everything stays an integer. A light backend is narrower than that, so
	// it holds one point at most.
	var point, end uint64
	switch {
	case rest == 0: // every backend is in the set
	case sure:
		point = v % rest // r said nothing about the light ones
	default:
		point = (before + r) * left % rest
	}
	for i := range tier {
		w := weight(i)
		if w == 0 {
			continue
		}
		if w*left < rest {
			if end += w * left; end <= point {
				continue
			}
			point += rest
		}
		if i != first && len(dst) < full {
			dst = append(dst, tier[i].Addr)
		}
	}
	return dst
}

// pickRank appends the k best backends of the tier for this client, best
// first, by weighted rendezvous hashing: score = w / -ln(u), u uniform in
// (0,1) from hash(client, backend). The client's whole answer set is the top
// k by score, not the winner plus its neighbours in the list, so:
//   - a failure removes one address from a client's set and adds one, and no
//     surviving address leaves it, so a resolver's cached set stays valid.
//   - the clients of a failed backend spread over all the others by weight,
//     for the first answer and for the later ones alike.
//   - the result does not depend on the order backends are listed in.
//
// It keeps the k best in a small sorted array on the stack, O(n) for k = 1
// and O(n k) at worst, with no allocation.
func (s *selector) pickRank(tier []Backend, k int, dst []netip.Addr, rp *ramp) []netip.Addr {
	var top [config.MaxAnswersLimit]scored
	k = min(k, len(top))
	if k <= 0 {
		return dst
	}
	n := 0
	for i := range tier {
		b := &tier[i]
		w := s.pickWeight(b, rp)
		if w == 0 {
			continue
		}
		c := scored{w: w, l: negLn(mix(s.key^b.hash) >> 11), b: b}
		if n == k && !c.beats(&top[k-1]) { //nolint:gosec // 1 <= k <= len(top), checked above
			continue
		}
		j := min(n, k-1)
		for ; j > 0 && c.beats(&top[j-1]); j-- {
			top[j] = top[j-1]
		}
		top[j] = c
		n = min(n+1, k)
	}
	for i := range n {
		dst = append(dst, top[i].b.Addr)
	}
	if n > 0 && top[0].b.picks != nil && !s.again && rand.Uint32()%answerSample == 0 {
		top[0].b.picks.Add(1)
	}
	return dst
}

// addrHash hashes an address. It must not depend on the process (unlike
// hash/maphash), so every gslbd instance maps a client to the same backend.
func addrHash(a netip.Addr) uint64 {
	b := a.As16()
	return mix(binary.BigEndian.Uint64(b[:8]) ^ mix(binary.BigEndian.Uint64(b[8:])))
}

// mix is the splitmix64 finalizer.
func mix(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

// Collect reports aggregate backend and domain health (fixed cardinality:
// 2 + 3 + 1 series however many domains there are).
func (s *Snapshot) Collect(add func(telemetry.Metric)) {
	var up, down int64
	var states [3]int64             // healthy, degraded, down
	var pinned [len(pinNames)]int64 // by Pin
	var reweighted int64
	var reported [2]int64 // down, reduced
	for _, d := range s.Domains {
		var du, dd int64
		for _, bs := range [2][]Backend{d.V4, d.V6} {
			for i := range bs {
				if bs[i].Up() {
					du++
				} else {
					dd++
				}
				o := bs[i].Override()
				pinned[o.State]++
				if o.Weight != NoOverride.Weight {
					reweighted++
				}
				switch c := bs[i].Capacity(); {
				case c == 0:
					reported[0]++
				case c < FullCapacity:
					reported[1]++
				}
			}
		}
		up, down = up+du, down+dd
		switch {
		case dd == 0:
			states[0]++
		case du > 0:
			states[1]++
		default:
			states[2]++
		}
	}
	attr := func(v string) []telemetry.Attr { return []telemetry.Attr{{Key: "state", Value: v}} }
	add(telemetry.Metric{Name: "gslb.backends.pinned", Unit: "{backend}", Help: "Backends an operator has pinned, by pin (up, drain, down).", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Attrs: attr("up"), Value: pinned[PinUp]}, {Attrs: attr("drain"), Value: pinned[PinDrain]}, {Attrs: attr("down"), Value: pinned[PinDown]}}})
	add(telemetry.Metric{Name: "gslb.backends.reweighted", Unit: "{backend}", Help: "Backends whose weight an operator has overridden.", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Value: reweighted}}})
	add(telemetry.Metric{Name: "gslb.backends.reported", Unit: "{backend}", Help: "Backends reported below full capacity: down (0%) or reduced.", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Attrs: attr("down"), Value: reported[0]}, {Attrs: attr("reduced"), Value: reported[1]}}})
	add(telemetry.Metric{Name: "gslb.backends", Unit: "{backend}", Help: "Backends by health state (a backend in several domains counts once per domain).", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Attrs: attr("up"), Value: up}, {Attrs: attr("down"), Value: down}}})
	add(telemetry.Metric{Name: "gslb.domains", Unit: "{domain}", Help: "Domains by state: healthy (all backends up), degraded (some down), down (none up).", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Attrs: attr("healthy"), Value: states[0]}, {Attrs: attr("degraded"), Value: states[1]}, {Attrs: attr("down"), Value: states[2]}}})
	add(telemetry.Metric{Name: "gslb.config.generation", Unit: "{generation}", Help: "Applied configuration generation.", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Value: int64(s.Generation)}}}) //nolint:gosec // small
}

// Targets returns the health targets the configuration needs.
func Targets(cfg *config.Config) []health.Target {
	var out []health.Target
	for i := range cfg.Domains {
		for j := range cfg.Domains[i].Backends {
			if t, ok := targetOf(cfg, &cfg.Domains[i], &cfg.Domains[i].Backends[j]); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

func targetOf(cfg *config.Config, d *config.Domain, b *config.Backend) (health.Target, bool) {
	if d.Check == "" {
		return health.Target{}, false
	}
	ch := cfg.Checks[d.Check]
	port := ch.Port
	if port == 0 {
		port = b.Port
	}
	return health.Target{
		Addr: netip.AddrPortFrom(b.IP, port),
		Spec: health.Spec{
			Type: ch.Type, Path: ch.Path, Host: ch.Host, Send: ch.Send, Query: ch.Query, QType: ch.QTypeCode,
			ExpectLo: ch.ExpectLo, ExpectHi: ch.ExpectHi,
			Interval: ch.Interval.D(), FastInterval: ch.FastInterval.D(), Timeout: ch.Timeout.D(), ExpectBody: ch.ExpectBody,
			Rise: ch.Rise, Fall: ch.Fall, TLSSkipVerify: ch.TLSSkipVerify,
			CusumFail: ch.Cusum.Fail, CusumSucc: ch.Cusum.Succ, CusumH: ch.Cusum.H,
		},
	}, true
}

// Build compiles cfg into a Snapshot. statuses must contain every target
// returned by Targets(cfg).
func Build(cfg *config.Config, statuses map[health.Target]*health.Status, generation uint64) (*Snapshot, error) {
	return BuildPinned(cfg, statuses, nil, generation)
}

// BuildPinned is Build with operator pins. pins may be nil.
func BuildPinned(cfg *config.Config, statuses map[health.Target]*health.Status, pins *Pins, generation uint64) (*Snapshot, error) {
	s := &Snapshot{
		Generation: generation,
		Loaded:     time.Now(),
		Regions:    []string{""},
		zones:      map[string]*Zone{},
		domains:    map[string]*Domain{},
		records:    map[string][]*Records{},
		others:     map[string]bool{},
		agents:     map[string]bool{},
		listed:     map[netip.Addr]bool{},
	}

	regionID, err := s.buildTopology(cfg)
	if err != nil {
		return nil, err
	}

	for _, zc := range cfg.Zones {
		z := buildZone(zc)
		s.zones[string(WireName(zc.Name))] = z
		s.Zones = append(s.Zones, z)
	}

	for i := range cfg.Domains {
		dc := &cfg.Domains[i]
		d := &Domain{
			Name: dc.Name, TTL: dc.TTL, MaxAnswers: dc.MaxAnswers, UpShare: *dc.UpThreshold,
			Rampup: int64(dc.Rampup), Warmup: dc.Warmup,
			FailOpen: dc.OnAllDown == "fail_open", Affinity: dc.Affinity == "client",
		}
		for j := range dc.Backends {
			bc := &dc.Backends[j]
			b := Backend{Addr: bc.IP, Weight: *bc.Weight, Priority: bc.Priority, Region: regionID[bc.Region], hash: addrHash(bc.IP)}
			if pins != nil {
				b.pin = pins.Cell(bc.IP.Unmap())
			}
			if d.Affinity {
				b.picks = new(atomic.Uint64)
			}
			if t, ok := targetOf(cfg, dc, bc); ok {
				if b.Health = statuses[t]; b.Health == nil {
					return nil, fmt.Errorf("domain %s: no health status for %s", dc.Name, t.Addr)
				}
				b.Probe = t.Addr
			}
			d.Geo = d.Geo || b.Region != 0
			s.listed[bc.IP.Unmap()] = true
			if b.Addr.Is4() {
				d.V4 = append(d.V4, b)
			} else {
				d.V6 = append(d.V6, b)
			}
		}
		byPriority := func(a, b Backend) int { return cmp.Compare(a.Priority, b.Priority) }
		slices.SortStableFunc(d.V4, byPriority)
		slices.SortStableFunc(d.V6, byPriority)
		s.domains[string(WireName(dc.Name))] = d
		s.Domains = append(s.Domains, d)
	}

	s.addRecords(cfg)

	// Every proper ancestor of a name, down to its zone apex, exists in the
	// DNS tree. Without this, a query for such a name would get NXDOMAIN and
	// a resolver honouring RFC 8020 would stop resolving the names below it.
	exists := func(name string) {
		for zone := cfg.ZoneOf(name); name != zone && name != ""; _, name, _ = strings.Cut(name, ".") {
			if key := string(WireName(name)); s.domains[key] == nil {
				s.others[key] = true
			}
		}
	}
	for _, d := range s.Domains {
		exists(d.Name)
	}
	for i := range cfg.Records {
		exists(cfg.Records[i].Name)
	}
	for _, zc := range cfg.Zones {
		if a := zc.ErrorReports; a != "" && cfg.ZoneOf(a) != "" {
			exists(a)
			s.agents[string(WireName(a))] = true
		}
	}

	slices.SortFunc(s.Zones, func(a, b *Zone) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(s.Domains, func(a, b *Domain) int { return strings.Compare(a.Name, b.Name) })
	if err := s.signZones(cfg, time.Now()); err != nil {
		return nil, err
	}
	return s, nil
}

// signZones loads the keys of every signed zone and signs it: every owner
// name (apex, domains, empty non-terminals) goes into the NSEC chain.
// Then the RFC 9615 bootstrapping signals: for a signed zone Z whose name
// server N lies in another signed zone Y served here, Y publishes Z's CDS
// and CDNSKEY at _dsboot.<Z>._signal.<N>, so a parent can bootstrap Z's
// DS from a chain of trust it already has.
func (s *Snapshot) signZones(cfg *config.Config, now time.Time) error {
	byName := map[string]*Zone{}
	for i := range cfg.Zones {
		zc := &cfg.Zones[i]
		z := s.zones[string(WireName(zc.Name))]
		byName[zc.Name] = z
		if zc.DNSSEC == nil {
			continue
		}
		var keys []*dnssec.Key
		for _, prefix := range zc.DNSSEC.Keys {
			k, err := dnssec.LoadKey(prefix, zc.Name)
			if err != nil {
				return fmt.Errorf("zone %s: %w", zc.Name, err)
			}
			keys = append(keys, k)
		}
		var names []dnssec.Name
		for _, d := range s.Domains {
			if cfg.ZoneOf(d.Name) != zc.Name {
				continue
			}
			var types []uint16
			if len(d.V4) > 0 {
				types = append(types, 1) // A
			}
			if len(d.V6) > 0 {
				types = append(types, 28) // AAAA
			}
			names = append(names, dnssec.Name{Wire: WireName(d.Name), Types: types, Sets: len(d.V4) + len(d.V6)})
		}
		for other := range s.others {
			if n := nameOf([]byte(other)); cfg.ZoneOf(n) == zc.Name {
				names = append(names, dnssec.Name{Wire: []byte(other)})
			}
		}
		for i := range cfg.Records {
			if r := &cfg.Records[i]; cfg.ZoneOf(r.Name) == zc.Name {
				names = append(names, dnssec.Name{Wire: WireName(r.Name), Types: []uint16{r.Code}})
			}
		}
		d := zc.DNSSEC
		sec, err := dnssec.NewZone(zc.Name, z.TTL, z.NegTTL, z.SOA, z.NS, names, keys, dnssec.Params{
			Validity: d.SignatureValidity.D(), Refresh: d.SignatureRefresh.D(), Inception: d.InceptionOffset.D(),
			DNSKEYTTL: d.DNSKEYTTL, RemoveDS: d.RemoveDS, CSYNC: d.CSYNC,
		}, now)
		if err != nil {
			return err
		}
		z.Sec = sec
	}
	for _, zc := range cfg.Zones {
		child := byName[zc.Name]
		if child.Sec == nil {
			continue
		}
		for _, ns := range zc.NS {
			host := byName[cfg.ZoneOf(ns)]
			// In-bailiwick name servers cannot carry the signal: their zone is
			// the one not yet trusted (RFC 9615 4.1).
			if host == nil || host == child || host.Sec == nil {
				continue
			}
			owner := append(append([]byte{7, '_', 'd', 's', 'b', 'o', 'o', 't'}, WireName(zc.Name)[:len(WireName(zc.Name))-1]...), append([]byte{7, '_', 's', 'i', 'g', 'n', 'a', 'l'}, WireName(ns)...)...)
			for _, t := range []uint16{59, 60} { // CDS, CDNSKEY
				host.Sec.AddExtra(dnssec.Extra{Owner: owner, Type: t, TTL: zc.DNSSEC.DNSKEYTTL, From: child.Sec})
			}
			child.Sec.AddDependent(host.Sec)
		}
	}
	for _, z := range s.Zones {
		if z.Sec != nil && z.Sec.HasExtra() {
			if err := z.Sec.Resign(now); err != nil {
				return err
			}
		}
	}
	return nil
}

// RefreshDNSSEC re-signs the zones that are due and returns when it must
// run next (zero: no signed zone).
func (s *Snapshot) RefreshDNSSEC(now time.Time) (time.Time, error) {
	var next time.Time
	var errs []error
	for _, z := range s.Zones {
		if z.Sec == nil {
			continue
		}
		if err := z.Sec.Refresh(now); err != nil {
			errs = append(errs, err)
		}
		if t := z.Sec.NextRefresh(); next.IsZero() || t.Before(next) {
			next = t
		}
	}
	return next, errors.Join(errs...)
}

// nameOf decodes a wire name to its canonical text form.
func nameOf(w []byte) string {
	var b strings.Builder
	for i := 0; i < len(w) && w[i] != 0; i += int(w[i]) + 1 {
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(w[i+1 : i+1+int(w[i])])
	}
	return b.String()
}

// buildTopology assigns region ids, indexes the prefixes by length, and
// loads the GeoIP database.
func (s *Snapshot) buildTopology(cfg *config.Config) (map[string]uint16, error) {
	ids := map[string]uint16{"": 0}
	names := make([]string, 0, len(cfg.Topology))
	for name := range cfg.Topology {
		names = append(names, name)
	}
	slices.Sort(names) // stable ids across reloads, for readable diffs
	for _, name := range names {
		ids[name] = uint16(len(s.Regions))
		s.Regions = append(s.Regions, name)
	}

	s.order = make([][]uint16, len(s.Regions))
	for id, name := range s.Regions {
		if id == 0 {
			continue // no region: nil order
		}
		s.order[id] = []uint16{uint16(id)}
		for _, fb := range cfg.Topology[name].Fallback {
			s.order[id] = append(s.order[id], ids[fb])
		}
	}

	levels := map[[2]int]map[netip.Prefix]uint16{}
	for p, region := range cfg.Prefixes {
		key := [2]int{p.Bits(), 0}
		if p.Addr().Is4() {
			key[1] = 1
		}
		if levels[key] == nil {
			levels[key] = map[netip.Prefix]uint16{}
		}
		levels[key][p] = ids[region]
	}
	for key, m := range levels {
		s.topo = append(s.topo, topoLevel{bits: key[0], v4: key[1] == 1, m: m})
	}
	slices.SortFunc(s.topo, func(a, b topoLevel) int { return cmp.Compare(b.bits, a.bits) })

	if db := cfg.GeoIP.Database; db != "" {
		var err error
		if s.geo, err = geoip.Load(db, geoMapping(cfg), func(r geoip.Record) uint16 {
			if id, ok := ids[r.Region]; ok && r.Region != "" {
				return id // the database names a region itself
			}
			if name, ok := cfg.Countries[r.Country]; ok {
				return ids[name]
			}
			return ids[cfg.Continents[r.Continent]] // "" is 0, no region
		}); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// geoMapping identifies what the GeoIP mapping function does for cfg, so a
// reload that changes it does not reuse a cached table: region names in id
// order, then the country and continent maps.
func geoMapping(cfg *config.Config) string {
	names := slices.Sorted(maps.Keys(cfg.Topology))
	return fmt.Sprint(names, cfg.Countries, cfg.Continents) // fmt sorts map keys
}

// Steer says which region a client address is steered to, what matched it
// ("networks" or "geoip"), and the regions tried after that one, for gslbd
// -geoip. It is the lookup of the query path: one map probe per distinct
// prefix length, then a binary search of the GeoIP table. Everything is
// empty for an address in no region, which gets every backend.
func Steer(cfg *config.Config, a netip.Addr) (region, by string, fallback []string, err error) {
	s := &Snapshot{Regions: []string{""}}
	if _, err := s.buildTopology(cfg); err != nil {
		return "", "", nil, err
	}
	a = a.Unmap()
	geo := s.geo
	s.geo = nil
	id, by := s.regionOf(a), "networks"
	if id == 0 && geo != nil {
		id, by = geo.Lookup(a), "geoip"
	}
	if id == 0 {
		return "", "", nil, nil
	}
	for _, f := range s.order[id][1:] {
		fallback = append(fallback, s.Regions[f])
	}
	return s.Regions[id], by, fallback, nil
}

// GeoIP returns the networks of the GeoIP database that map to each region,
// for gslbd -check. It is nil without a database.
func GeoIP(cfg *config.Config) (map[string]int, error) {
	s := Snapshot{Regions: []string{""}}
	if _, err := s.buildTopology(cfg); err != nil || s.geo == nil {
		return nil, err
	}
	out := map[string]int{}
	for id, name := range s.Regions {
		if id > 0 {
			out[name] = s.geo.Networks[uint16(id)] //nolint:gosec // <= 65535 regions
		}
	}
	return out, nil
}

func buildZone(zc config.Zone) *Zone {
	soa := append(WireName(zc.NS[0]), WireName(zc.Hostmaster)...)
	for _, v := range []uint32{zc.Serial, zc.Refresh, zc.Retry, zc.Expire, zc.Minimum} {
		soa = binary.BigEndian.AppendUint32(soa, v)
	}
	z := &Zone{Name: zc.Name, TTL: zc.TTL, NegTTL: min(zc.TTL, zc.Minimum), SOA: soa, Serial: zc.Serial}
	if zc.ErrorReports != "" {
		z.ErrorReports = WireName(zc.ErrorReports)
	}
	for _, ns := range zc.NS {
		z.NS = append(z.NS, WireName(ns))
	}
	return z
}

// WireName encodes a canonical (validated, lower-case, no trailing dot)
// name in DNS wire format, root label included.
func WireName(name string) []byte {
	out := make([]byte, 0, len(name)+2)
	for label := range strings.SplitSeq(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
