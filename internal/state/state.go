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
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"cng-gslb/internal/config"
	"cng-gslb/internal/dnssec"
	"cng-gslb/internal/health"
	"cng-gslb/internal/telemetry"
)

// Snapshot is an immutable view of everything the DNS server answers from.
type Snapshot struct {
	Generation uint64
	Loaded     time.Time
	Zones      []*Zone   // sorted by name, for the API
	Domains    []*Domain // sorted by name, for the API
	Regions    []string  // region id -> name; id 0 is "no region"

	zones   map[string]*Zone   // key: lower-case wire-format name
	domains map[string]*Domain // key: lower-case wire-format name
	ents    map[string]bool    // empty non-terminals: names with only descendants
	topo    []topoLevel        // longest prefix first
	order   [][]uint16         // region id -> itself, then its fallbacks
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
	NS     [][]byte // NS RDATA (target names) in wire format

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
	Weight   uint32
	Priority uint32
	Region   uint16         // 0: none
	Health   *health.Status // nil: not checked, always up
	hash     uint64         // of Addr, for rendezvous hashing
}

// Up reports whether the backend may be answered.
func (b *Backend) Up() bool { return b.Health == nil || b.Health.Up() }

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

// IsENT reports whether name is an empty non-terminal.
func (s *Snapshot) IsENT(name []byte) bool { return s.ents[string(name)] }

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
	return 0
}

// Client is what selection knows about the querier.
type Client struct {
	Addr    netip.Addr // EDNS Client Subnet address, else the resolver
	Regions []uint16   // see Snapshot.RegionOrder; nil if unknown
}

// Select appends to dst the addresses to answer for the address family and
// returns it. It returns dst unchanged when no backend may be answered.
//
// One algorithm covers every policy. A group is the backends of one
// priority, restricted to one region when steering by geo:
//  1. with geo steering, the client's region, then its fallback regions in
//     order, then all backends;
//  2. within those, the lowest priority with enough weight up;
//  3. one backend of it, chosen at random in proportion to weight, or, with
//     affinity, by weighted rendezvous hashing of the client network, so a
//     client keeps its backend and a failure only moves that backend's
//     clients;
//  4. further eligible backends of that group in ring order, up to
//     MaxAnswers.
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
	sel := selector{affinity: d.Affinity, warmup: d.Warmup, rampup: d.Rampup}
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
	key      uint64  // client network hash, with affinity
	warmup   float64 // probability of answering from the next priority
	rampup   int64   // slow-start duration, ns
	now      int64   // health.Mono(), with rampup
}

func (s *selector) eligible(b *Backend) bool {
	return b.Weight > 0 && (s.region == 0 || b.Region == s.region) && (s.all || b.Up())
}

// weight is the backend's effective weight: during rampup after it came up
// it grows linearly from 1 to its configured weight (slow start, Vinyl's
// shard-director rampup), so a recovered backend is not hit by every
// client at once.
//
// Weights are scaled by 1024 (fixed point) so even weight 1 can ramp; the
// ramp works in microseconds so the product cannot overflow (max weight
// 1e6 x 1024 x 3.6e9 us < 2^64).
func (s *selector) weight(b *Backend) uint64 {
	w := uint64(b.Weight) << 10
	if s.rampup > 0 && b.Health != nil {
		if since := b.Health.UpSince(); since > 0 {
			if el := s.now - since; el >= 0 && el < s.rampup {
				w = max(1, w*uint64(el/1000)/uint64(s.rampup/1000))
			}
		}
	}
	return w
}

// group scans the priority group starting at i. It returns its end, the
// up and total configured weight (for up_threshold), and the effective
// weight of its eligible backends (for picking).
func (s *selector) group(bs []Backend, i int) (j int, up, total, eff uint64) {
	for j = i; j < len(bs) && bs[j].Priority == bs[i].Priority; j++ {
		b := &bs[j]
		if b.Weight == 0 || (s.region != 0 && b.Region != s.region) {
			continue // drained or out of region: not part of this group
		}
		total += uint64(b.Weight)
		if s.all || b.Up() {
			up += uint64(b.Weight)
			eff += s.weight(b)
		}
	}
	return j, up, total, eff
}

func (s *selector) pick(bs []Backend, k int, dst []netip.Addr) []netip.Addr {
	for i := 0; i < len(bs); {
		j, up, total, eff := s.group(bs, i)
		if up > 0 && float64(up) >= s.share*float64(total) {
			// Warmup: a small share of answers goes to the next priority so a
			// standby site is never cold when it has to take over.
			if s.warmup > 0 && rand.Float64() < s.warmup {
				for n := j; n < len(bs); {
					m, _, _, neff := s.group(bs, n)
					if neff > 0 {
						return s.pickTier(bs[n:m], neff, k, dst)
					}
					n = m
				}
			}
			return s.pickTier(bs[i:j], eff, k, dst)
		}
		i = j
	}
	return dst
}

func (s *selector) pickTier(tier []Backend, sum uint64, k int, dst []netip.Addr) []netip.Addr {
	start := -1
	if s.affinity {
		best := -1.0
		for i := range tier {
			if b := &tier[i]; s.eligible(b) {
				// Weighted rendezvous hashing: score = w / -ln(u), u uniform
				// in (0,1) from hash(client, backend). Highest score wins.
				u := (float64(mix(s.key^b.hash)>>11) + 0.5) / (1 << 53)
				if score := float64(s.weight(b)) / -math.Log(u); score > best {
					best, start = score, i
				}
			}
		}
	} else {
		r := rand.Uint64N(sum)
		for i := range tier {
			if b := &tier[i]; s.eligible(b) {
				start = i
				w := s.weight(b)
				if r < w {
					break
				}
				r -= w
			}
		}
	}
	if start < 0 {
		return dst // everything flipped down since pick summed the weights
	}
	for n := 0; n < len(tier) && k > 0; n++ {
		if b := &tier[(start+n)%len(tier)]; s.eligible(b) {
			dst = append(dst, b.Addr)
			k--
		}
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
	var states [3]int64 // healthy, degraded, down
	for _, d := range s.Domains {
		var du, dd int64
		for _, bs := range [2][]Backend{d.V4, d.V6} {
			for i := range bs {
				if bs[i].Up() {
					du++
				} else {
					dd++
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
			Type: ch.Type, Path: ch.Path, Host: ch.Host,
			ExpectLo: ch.ExpectLo, ExpectHi: ch.ExpectHi,
			Interval: ch.Interval.D(), Timeout: ch.Timeout.D(),
			Rise: ch.Rise, Fall: ch.Fall, TLSSkipVerify: ch.TLSSkipVerify,
		},
	}, true
}

// Build compiles cfg into a Snapshot. statuses must contain every target
// returned by Targets(cfg).
func Build(cfg *config.Config, statuses map[health.Target]*health.Status, generation uint64) (*Snapshot, error) {
	s := &Snapshot{
		Generation: generation,
		Loaded:     time.Now(),
		Regions:    []string{""},
		zones:      map[string]*Zone{},
		domains:    map[string]*Domain{},
		ents:       map[string]bool{},
	}

	regionID := s.buildTopology(cfg)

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
			if t, ok := targetOf(cfg, dc, bc); ok {
				if b.Health = statuses[t]; b.Health == nil {
					return nil, fmt.Errorf("domain %s: no health status for %s", dc.Name, t.Addr)
				}
			}
			d.Geo = d.Geo || b.Region != 0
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

	// Every proper ancestor of a domain, down to its zone apex, exists in the
	// DNS tree. Without this, a query for such a name would get NXDOMAIN and
	// a resolver honouring RFC 8020 would stop resolving the domain below it.
	for _, d := range s.Domains {
		zone := cfg.ZoneOf(d.Name)
		for name := d.Name; name != zone; {
			_, parent, _ := strings.Cut(name, ".")
			if parent == zone || parent == "" {
				break
			}
			if key := string(WireName(parent)); s.domains[key] == nil {
				s.ents[key] = true
			}
			name = parent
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
			names = append(names, dnssec.Name{Wire: WireName(d.Name), Types: types})
		}
		for ent := range s.ents {
			if n := nameOf([]byte(ent)); cfg.ZoneOf(n) == zc.Name {
				names = append(names, dnssec.Name{Wire: []byte(ent)})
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

// buildTopology assigns region ids and indexes the prefixes by length.
func (s *Snapshot) buildTopology(cfg *config.Config) map[string]uint16 {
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
	return ids
}

func buildZone(zc config.Zone) *Zone {
	soa := append(WireName(zc.NS[0]), WireName(zc.Hostmaster)...)
	for _, v := range []uint32{zc.Serial, zc.Refresh, zc.Retry, zc.Expire, zc.Minimum} {
		soa = binary.BigEndian.AppendUint32(soa, v)
	}
	z := &Zone{Name: zc.Name, TTL: zc.TTL, NegTTL: min(zc.TTL, zc.Minimum), SOA: soa}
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
