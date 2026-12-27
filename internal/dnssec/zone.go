package dnssec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"math/bits"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Params are a zone's signing parameters.
type Params struct {
	Validity  time.Duration // RRSIG lifetime
	Refresh   time.Duration // re-sign when less than this validity remains
	Inception time.Duration // inception set this far back (clock skew)
	DNSKEYTTL uint32
	RemoveDS  bool // publish the RFC 8078 delete signal instead of CDS/CDNSKEY
	CSYNC     bool // publish CSYNC (RFC 7477): the parent may copy the NS set
}

// Name is an owner name in the zone with the types it has, for the NSEC
// chain. Wire is lower-case wire format.
type Name struct {
	Wire  []byte
	Types []uint16
	Sets  int // how many different address sets its answers have, one for each backend
}

// RRset is pre-encoded record data with its signatures (RRSIG RDATA).
type RRset struct {
	TTL  uint32
	RRs  [][]byte
	Sigs [][]byte
}

// NSEC is one link of the chain.
type NSEC struct {
	Owner []byte // lower-case wire name
	RData []byte
	Sigs  [][]byte
}

// Signed is a zone's signed data at one moment; replaced, never changed.
type Signed struct {
	At      time.Time
	Refresh time.Time // when it must be rebuilt (signatures or key events)
	Keys    []*Key    // published DNSKEYs
	zsk     []*Key    // keys signing everything but DNSKEY/CDS/CDNSKEY
	ksk     []*Key    // keys signing DNSKEY/CDS/CDNSKEY

	SOA, NS, DNSKEY, CDS, CDNSKEY, CSYNC RRset
	Extra                                map[string]map[uint16]*RRset // RFC 9615 signal records, by owner wire name

	chain []NSEC                   // canonical order
	index map[string]int           // owner wire -> position
	table atomic.Pointer[sigTable] // address answers signed under this key set
	many  atomic.Pointer[sigTable] // those of which clients pick one of very many
}

// Zone signs one zone. It is built with a snapshot and kept current by
// Refresh; DNS workers read it without locks.
type Zone struct {
	Apex   string // canonical, no trailing dot
	apexW  []byte
	params Params
	keys   []*Key
	ttl    uint32
	negTTL uint32
	soa    []byte
	ns     [][]byte
	names  []Name
	extra  []Extra

	cur  atomic.Pointer[Signed]
	mu   sync.Mutex // serialises signing of the zone, not of address answers
	seed maphash.Seed
	deps []*Zone // zones publishing this zone's CDS/CDNSKEY (RFC 9615)
}

// AddDependent registers a zone that copies this zone's CDS/CDNSKEY; it is
// re-signed whenever this zone is.
func (z *Zone) AddDependent(d *Zone) { z.deps = append(z.deps, d) }

// HasExtra reports whether the zone publishes records for another zone.
func (z *Zone) HasExtra() bool { return len(z.extra) > 0 }

// Resign signs now, whether due or not, then the dependent zones.
func (z *Zone) Resign(now time.Time) error {
	z.mu.Lock()
	s, err := z.sign(now)
	if err == nil {
		z.cur.Store(s)
	}
	z.mu.Unlock()
	if err != nil {
		return err
	}
	for _, d := range z.deps {
		if err := d.Resign(now); err != nil {
			return err
		}
	}
	return nil
}

// Extra is an RRset gslbd publishes in this zone on behalf of another
// (RFC 9615 _dsboot signal records): its RDATA is computed at signing time.
type Extra struct {
	Owner []byte // lower-case wire name
	Type  uint16
	TTL   uint32
	From  *Zone // the zone whose CDS/CDNSKEY is copied
}

// NewZone builds and signs a zone. names lists the owner names in the zone
// (domains, records, empty non-terminals) with their types, one that is listed
// twice has the types of both; the DNSSEC types
// (RRSIG, NSEC, DNSKEY, CDS, CDNSKEY) are added here.
func NewZone(apex string, ttl, negTTL uint32, soa []byte, ns [][]byte, names []Name, keys []*Key, p Params, now time.Time) (*Zone, error) {
	z := &Zone{Apex: apex, apexW: wire(apex), params: p, keys: keys, ttl: ttl, negTTL: negTTL, soa: soa, ns: ns, names: names, seed: maphash.MakeSeed()}
	if len(keys) == 0 {
		return nil, fmt.Errorf("zone %s: dnssec without keys", apex)
	}
	if p.Validity <= p.Refresh || p.Refresh <= 0 {
		return nil, fmt.Errorf("zone %s: signature validity %v must exceed refresh %v", apex, p.Validity, p.Refresh)
	}
	return z, z.Refresh(now)
}

// AddExtra registers signal records; call before the first lookups, then
// Refresh.
func (z *Zone) AddExtra(e Extra) { z.extra = append(z.extra, e) }

// Names returns the names with the types the NSEC chain will list.
func (z *Zone) Names() []Name { return z.names }

// Current returns the signed data in use.
func (z *Zone) Current() *Signed { return z.cur.Load() }

// Keys returns the zone's configured keys.
func (z *Zone) Keys() []*Key { return z.keys }

// Refresh re-signs if now has reached the refresh time or a key event.
func (z *Zone) Refresh(now time.Time) error {
	if s := z.cur.Load(); s != nil && now.Before(s.Refresh) {
		return nil
	}
	return z.Resign(now)
}

// NextRefresh is when Refresh must run next.
func (z *Zone) NextRefresh() time.Time { return z.cur.Load().Refresh }

func (z *Zone) sign(now time.Time) (*Signed, error) {
	s := &Signed{At: now, Refresh: now.Add(z.params.Validity - z.params.Refresh), index: map[string]int{}}
	sets := 0
	for i := range z.names {
		sets += z.names[i].Sets
	}
	s.table.Store(newSigTable(max(4096, sets)))
	s.many.Store(newSigTable(4096))
	for _, k := range z.keys {
		if k.Published(now) {
			s.Keys = append(s.Keys, k)
		}
		if k.Active(now) {
			if k.SEP {
				s.ksk = append(s.ksk, k)
			} else {
				s.zsk = append(s.zsk, k)
			}
		}
		if t := k.nextEvent(now); !t.IsZero() && t.Before(s.Refresh) {
			s.Refresh = t
		}
	}
	if len(s.ksk) == 0 {
		return nil, fmt.Errorf("zone %s: %w with the SEP flag at %s", z.Apex, ErrNoActiveKey, now.UTC().Format(time.RFC3339))
	}
	if len(s.zsk) == 0 {
		s.zsk = s.ksk // combined signing key
	}
	// RFC 6840 5.11 / RFC 4035 2.2: every RRset is signed with each algorithm
	// in the DNSKEY RRset, or validators may treat the zone as bogus.
	algs := map[uint8]bool{}
	for _, k := range s.Keys {
		algs[k.DNSKEY.Algorithm] = true
	}
	for alg := range algs {
		if !slices.ContainsFunc(s.zsk, func(k *Key) bool { return k.DNSKEY.Algorithm == alg }) ||
			!slices.ContainsFunc(s.ksk, func(k *Key) bool { return k.DNSKEY.Algorithm == alg }) {
			return nil, fmt.Errorf("zone %s: algorithm %d is published but no active key of it signs (RFC 4035 2.2)", z.Apex, alg)
		}
	}

	var err error
	if s.SOA, err = z.rrset(s.zsk, z.apexW, dns.TypeSOA, z.ttl, [][]byte{z.soa}, now); err != nil {
		return nil, err
	}
	if s.NS, err = z.rrset(s.zsk, z.apexW, dns.TypeNS, z.ttl, z.ns, now); err != nil {
		return nil, err
	}
	var keys, cds, cdnskey [][]byte
	for _, k := range s.Keys {
		keys = append(keys, rdata(k.DNSKEY))
	}
	if z.params.RemoveDS {
		// RFC 8078 4: the parent removes the DS RRset (the zone goes insecure).
		cds = [][]byte{{0, 0, 0, 0, 0}}
		cdnskey = [][]byte{{0, 0, 3, 0, 0}}
	} else {
		for _, k := range s.Keys {
			if k.Synced(now) {
				cds = append(cds, rdata(k.DNSKEY.ToDS(dns.SHA256)))
				cdnskey = append(cdnskey, rdata(k.DNSKEY))
			}
		}
	}
	if s.DNSKEY, err = z.rrset(s.ksk, z.apexW, dns.TypeDNSKEY, z.params.DNSKEYTTL, keys, now); err != nil {
		return nil, err
	}
	// RFC 7344 4.1: CDS/CDNSKEY are signed with a key in the current DS set,
	// that is a key signing key.
	if len(cds) > 0 {
		if s.CDS, err = z.rrset(s.ksk, z.apexW, dns.TypeCDS, z.params.DNSKEYTTL, cds, now); err != nil {
			return nil, err
		}
		if s.CDNSKEY, err = z.rrset(s.ksk, z.apexW, dns.TypeCDNSKEY, z.params.DNSKEYTTL, cdnskey, now); err != nil {
			return nil, err
		}
	}
	if z.params.CSYNC {
		// RFC 7477: flags immediate (1) and soaminimum (2), serial of the SOA
		// it describes; the NS RRset is the data to synchronise. Signed by the
		// zone signing keys, like any data RRset.
		serial := binary.BigEndian.Uint32(z.soa[len(z.soa)-20:])
		csync := &dns.CSYNC{Hdr: dns.RR_Header{Name: name(z.apexW), Rrtype: dns.TypeCSYNC, Class: dns.ClassINET, Ttl: z.ttl}, Serial: serial, Flags: 3, TypeBitMap: []uint16{dns.TypeNS}}
		if s.CSYNC, err = z.rrset(s.zsk, z.apexW, dns.TypeCSYNC, z.ttl, [][]byte{rdata(csync)}, now); err != nil {
			return nil, err
		}
	}
	if err := z.signExtra(s, now); err != nil {
		return nil, err
	}
	return s, z.chain(s, now, len(cds) > 0)
}

// signExtra signs the RFC 9615 signal records: copies of another zone's
// CDS and CDNSKEY under _dsboot.<zone>._signal.<ns>.
func (z *Zone) signExtra(s *Signed, now time.Time) error {
	for _, e := range z.extra {
		src := e.From.Current()
		if src == nil {
			continue
		}
		set := src.CDS
		if e.Type == dns.TypeCDNSKEY {
			set = src.CDNSKEY
		}
		if len(set.RRs) == 0 {
			continue
		}
		rs, err := z.rrset(s.zsk, e.Owner, e.Type, e.TTL, set.RRs, now)
		if err != nil {
			return err
		}
		if s.Extra == nil {
			s.Extra = map[string]map[uint16]*RRset{}
		}
		if s.Extra[string(e.Owner)] == nil {
			s.Extra[string(e.Owner)] = map[uint16]*RRset{}
		}
		s.Extra[string(e.Owner)][e.Type] = &rs
	}
	return nil
}

// chain builds and signs the NSEC chain (RFC 4034 4) over every name, in
// canonical order (RFC 4034 6.1). NSEC TTL: min(SOA TTL, SOA MINIMUM),
// RFC 9077.
func (z *Zone) chain(s *Signed, now time.Time, cds bool) error {
	types := map[string][]uint16{}
	add := func(w []byte, ts ...uint16) {
		types[string(w)] = append(types[string(w)], ts...)
	}
	add(z.apexW, dns.TypeSOA, dns.TypeNS, dns.TypeDNSKEY)
	if cds {
		add(z.apexW, dns.TypeCDS, dns.TypeCDNSKEY)
	}
	if z.params.CSYNC {
		add(z.apexW, dns.TypeCSYNC)
	}
	for _, n := range z.names {
		add(n.Wire, n.Types...)
	}
	for owner, sets := range s.Extra {
		for t := range sets {
			add([]byte(owner), t)
		}
		// Ancestors of a signal name up to the apex are empty non-terminals.
		for w := parent([]byte(owner)); w != nil && !bytes.Equal(w, z.apexW); w = parent(w) {
			add(w)
		}
	}
	owners := make([][]byte, 0, len(types))
	for w := range types {
		owners = append(owners, []byte(w))
	}
	slices.SortFunc(owners, Compare)
	s.chain = make([]NSEC, len(owners))
	for i, w := range owners {
		ts := append(types[string(w)], dns.TypeRRSIG, dns.TypeNSEC)
		slices.Sort(ts)
		ts = slices.Compact(ts)
		next := owners[(i+1)%len(owners)]
		rr := &dns.NSEC{Hdr: dns.RR_Header{Name: name(w), Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: z.negTTL}, NextDomain: name(next), TypeBitMap: ts}
		rd := rdata(rr)
		set, err := z.rrset(s.zsk, w, dns.TypeNSEC, z.negTTL, [][]byte{rd}, now)
		if err != nil {
			return err
		}
		s.chain[i] = NSEC{Owner: w, RData: rd, Sigs: set.Sigs}
		s.index[string(w)] = i
	}
	return nil
}

// Exists reports whether name (lower-case wire) owns any record or is an
// empty non-terminal in the zone.
func (s *Signed) Exists(name []byte) bool {
	_, ok := s.index[string(name)]
	return ok
}

// NoData is the NSEC at an existing name, proving which types it has
// (RFC 4035 3.1.3.1).
func (s *Signed) NoData(name []byte) *NSEC {
	if i, ok := s.index[string(name)]; ok {
		return &s.chain[i]
	}
	return nil
}

// NXDomain writes to out the NSEC records proving that name does not exist
// and that no wildcard at its closest encloser could have matched (RFC
// 4035 3.1.3.2), and returns how many (1 or 2). It does not allocate.
func (s *Signed) NXDomain(name []byte, out *[2]*NSEC) int {
	out[0] = s.covering(name)
	ce := parent(name)
	for ce != nil && !s.Exists(ce) {
		ce = parent(ce)
	}
	if ce == nil || len(ce) > 253 {
		return 1
	}
	var buf [255]byte
	buf[0], buf[1] = 1, '*'
	n := 2 + copy(buf[2:], ce)
	if wc := s.covering(buf[:n]); wc != out[0] {
		out[1] = wc
		return 2
	}
	return 1
}

// covering is the NSEC whose owner precedes name and whose next name
// follows it in canonical order (the chain wraps at the apex).
func (s *Signed) covering(name []byte) *NSEC {
	// A plain loop, not slices.BinarySearchFunc: through its callback the
	// caller's stack buffer would escape to the heap.
	i, j := 0, len(s.chain)
	for i < j {
		h := int(uint(i+j) >> 1)
		if Compare(s.chain[h].Owner, name) < 0 {
			i = h + 1
		} else {
			j = h
		}
	}
	if i == 0 {
		return &s.chain[len(s.chain)-1]
	}
	return &s.chain[i-1]
}

// rrset signs rdatas as one RRset with each key.
func (z *Zone) rrset(keys []*Key, owner []byte, typ uint16, ttl uint32, rdatas [][]byte, now time.Time) (RRset, error) {
	set := RRset{TTL: ttl, RRs: rdatas}
	if len(rdatas) == 0 {
		return set, nil // nothing to sign
	}
	rrs := make([]dns.RR, 0, len(rdatas))
	for _, rd := range rdatas {
		rr, err := unpack(owner, typ, ttl, rd)
		if err != nil {
			return set, err
		}
		rrs = append(rrs, rr)
	}
	for _, k := range keys {
		sig := &dns.RRSIG{
			Hdr:        dns.RR_Header{Ttl: ttl},
			Algorithm:  k.DNSKEY.Algorithm,
			KeyTag:     k.Tag,
			SignerName: dns.Fqdn(z.Apex),
			Inception:  uint32(now.Add(-z.params.Inception).Unix()), //nolint:gosec // RFC 1982 serial
			Expiration: uint32(now.Add(z.params.Validity).Unix()),   //nolint:gosec // RFC 1982 serial
		}
		if err := sig.Sign(k.Signer, rrs); err != nil {
			return set, fmt.Errorf("sign %s/%s with key %d: %w", name(owner), dns.TypeToString[typ], k.Tag, err)
		}
		set.Sigs = append(set.Sigs, rdata(sig))
	}
	return set, nil
}

// AddrSigs returns the RRSIG RDATAs for the address RRset {addrs} at owner
// (lower-case wire), signing it on first use. The hot path does not lock
// or allocate.
func (z *Zone) AddrSigs(owner []byte, ttl uint32, addrs []netip.Addr, now time.Time) ([][]byte, error) {
	s := z.cur.Load()
	return z.addrSigs(s, &s.table, owner, ttl, addrs, now, true)
}

// ErrNotSigned is returned by ClientSigs when it was not to sign.
var ErrNotSigned = errors.New("not signed yet")

// ClientSigs is AddrSigs for an address set that the client's network picks out
// of very many. They have a table of their own, so that whoever asks for many
// does not push out the signatures everybody uses. A set without a signature is
// only signed when sign is true, so the caller can do that when it has time.
func (z *Zone) ClientSigs(owner []byte, ttl uint32, addrs []netip.Addr, now time.Time, sign bool) ([][]byte, error) {
	s := z.cur.Load()
	return z.addrSigs(s, &s.many, owner, ttl, addrs, now, sign)
}

func (z *Zone) addrSigs(s *Signed, table *atomic.Pointer[sigTable], owner []byte, ttl uint32, addrs []netip.Addr, now time.Time, sign bool) ([][]byte, error) {
	var sorted [16]netip.Addr
	n := copy(sorted[:], addrs)
	set := sorted[:n]
	for i := 1; i < n; i++ { // insertion sort: RFC 4034 6.3 canonical RR order
		for j := i; j > 0 && set[j].Less(set[j-1]); j-- {
			set[j], set[j-1] = set[j-1], set[j]
		}
	}
	var h maphash.Hash
	h.SetSeed(z.seed)
	_, _ = h.Write(owner)
	var tb [4]byte
	binary.BigEndian.PutUint32(tb[:], ttl)
	_, _ = h.Write(tb[:])
	for _, a := range set {
		// AsSlice returns a slice of its own array and allocates unless
		// the compiler inlines it. riscv64 does not. Hash the stack copy.
		if a.Is4() {
			b := a.As4()
			_, _ = h.Write(b[:])
		} else {
			b := a.As16()
			_, _ = h.Write(b[:])
		}
	}
	key := h.Sum64()
	unix := now.Unix()
	if e := table.Load().get(key, owner, ttl, set); e != nil && unix < e.refresh {
		return e.sigs, nil
	}
	if !sign {
		return nil, ErrNotSigned
	}
	return z.signAddrs(s, table, key, owner, ttl, set, now)
}

// Set is an RRset of ordinary data, of which an answer may carry a part: the
// records that lead somewhere healthy.
type Set struct {
	Owner []byte // lower-case wire name
	Type  uint16
	TTL   uint32
	RRs   [][]byte // RDATA, at most 64
	last  atomic.Pointer[setSigs]
}

// setSigs are the signatures over one part of a Set.
type setSigs struct {
	at   time.Time // Signed.At of the keys that made them
	part uint64
	sigs [][]byte
}

// SetSigs returns the RRSIG RDATAs for the records of set selected by part,
// record i by bit i. What is healthy is the same for every client, so all
// queries ask for the same part and keeping the last one is enough: a new
// signature is made when health changes, when the zone is signed again, and
// for the first query.
func (z *Zone) SetSigs(set *Set, part uint64, now time.Time) ([][]byte, error) {
	s := z.cur.Load()
	if e := set.last.Load(); e != nil && e.part == part && e.at.Equal(s.At) {
		return e.sigs, nil
	}
	rrs := make([][]byte, 0, len(set.RRs))
	for i, rd := range set.RRs {
		if part>>i&1 == 1 {
			rrs = append(rrs, rd)
		}
	}
	rs, err := z.rrset(s.zsk, set.Owner, set.Type, set.TTL, rrs, now)
	if err != nil {
		return nil, err
	}
	set.last.Store(&setSigs{at: s.At, part: part, sigs: rs.Sigs})
	return rs.Sigs, nil
}

// signAddrs takes no lock. With affinity and several answers the client's
// network picks the set, so the sets are as many as the ways to choose the
// answers, and a lock here would hold every reader to one core's signing
// rate. Two cores that miss the same set both sign it, once.
func (z *Zone) signAddrs(s *Signed, table *atomic.Pointer[sigTable], key uint64, owner []byte, ttl uint32, set []netip.Addr, now time.Time) ([][]byte, error) {
	typ := dns.TypeA
	if set[0].Is6() {
		typ = dns.TypeAAAA
	}
	rdatas := make([][]byte, len(set))
	for i, a := range set {
		rdatas[i] = a.AsSlice()
	}
	rs, err := z.rrset(s.zsk, owner, typ, ttl, rdatas, now)
	if err != nil {
		return nil, err
	}
	// The table ends with the key set, when the zone is signed again. If that
	// fails, these signatures stay in use for as long as they may.
	refresh := now.Add(z.params.Validity - z.params.Refresh)
	// owner is the caller's query buffer, reused for the next query: keep a copy.
	cache(table, &sigEntry{hash: key, owner: slices.Clone(owner), ttl: ttl, addrs: slices.Clone(set), sigs: rs.Sigs, refresh: refresh.Unix()})
	return rs.Sigs, nil
}

// sigTable is a lock-free hash table of signed address RRsets: chains of
// immutable entries, prepended with compare-and-swap. Readers never lock.
type sigTable struct {
	slots []atomic.Pointer[sigEntry]
	n     atomic.Int64
}

type sigEntry struct {
	hash    uint64
	owner   []byte
	ttl     uint32
	addrs   []netip.Addr
	sigs    [][]byte
	refresh int64 // Unix seconds
	next    *sigEntry
}

// sigsPerSlot bounds the table, and with it the walk of a lookup.
const sigsPerSlot = 4

// newSigTable makes a table of at least size slots, a power of two.
func newSigTable(size int) *sigTable {
	return &sigTable{slots: make([]atomic.Pointer[sigEntry], 1<<bits.Len(uint(size-1)))} //nolint:gosec // size > 0
}

// cache keeps e. A full table is replaced by an empty one, so the sets in use
// come back at one signature each, and sets nobody asks for again do not stay.
func cache(table *atomic.Pointer[sigTable], e *sigEntry) {
	t := table.Load()
	if t.n.Add(1) > int64(sigsPerSlot*len(t.slots)) {
		table.CompareAndSwap(t, newSigTable(len(t.slots)))
		t = table.Load()
		t.n.Add(1)
	}
	t.put(e)
}

func (t *sigTable) get(hash uint64, owner []byte, ttl uint32, addrs []netip.Addr) *sigEntry {
	for e := t.slots[hash&uint64(len(t.slots)-1)].Load(); e != nil; e = e.next {
		if e.hash == hash && e.ttl == ttl && bytes.Equal(e.owner, owner) && slices.Equal(e.addrs, addrs) {
			return e
		}
	}
	return nil
}

func (t *sigTable) put(e *sigEntry) {
	slot := &t.slots[e.hash&uint64(len(t.slots)-1)]
	for {
		e.next = slot.Load()
		if slot.CompareAndSwap(e.next, e) {
			return
		}
	}
}

// Compare orders lower-case wire names canonically (RFC 4034 6.1): label
// by label from the right, each label as an octet string. It does not
// allocate: label offsets go to stack arrays (a name has at most 127).
func Compare(a, b []byte) int {
	var oa, ob [128]uint8
	na, nb := offsets(a, &oa), offsets(b, &ob)
	for i, j := na-1, nb-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		la := a[int(oa[i])+1 : int(oa[i])+1+int(a[oa[i]])]
		lb := b[int(ob[j])+1 : int(ob[j])+1+int(b[ob[j]])]
		if c := bytes.Compare(la, lb); c != 0 {
			return c
		}
	}
	return na - nb
}

// offsets records where each label of a wire name starts.
func offsets(w []byte, out *[128]uint8) int {
	n := 0
	for i := 0; i < len(w) && w[i] != 0 && n < len(out); i += int(w[i]) + 1 {
		out[n] = uint8(i) //nolint:gosec // i < 255 in a valid name
		n++
	}
	return n
}

// parent strips the first label; nil at the root.
func parent(w []byte) []byte {
	if len(w) == 0 || w[0] == 0 {
		return nil
	}
	return w[int(w[0])+1:]
}

func wire(n string) []byte {
	b := make([]byte, 255)
	off, err := dns.PackDomainName(dns.Fqdn(n), b, 0, nil, false)
	if err != nil {
		return []byte{0}
	}
	return b[:off]
}

func name(w []byte) string {
	n, _, err := dns.UnpackDomainName(w, 0)
	if err != nil {
		return "."
	}
	return n
}

// rdata packs rr and returns its RDATA (names uncompressed).
func rdata(rr dns.RR) []byte {
	buf := make([]byte, 4096)
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	n := len(wire(rr.Header().Name))
	return slices.Clone(buf[n+10 : off])
}

func unpack(owner []byte, typ uint16, ttl uint32, rd []byte) (dns.RR, error) {
	msg := append([]byte(nil), owner...)
	msg = binary.BigEndian.AppendUint16(msg, typ)
	msg = binary.BigEndian.AppendUint16(msg, dns.ClassINET)
	msg = binary.BigEndian.AppendUint32(msg, ttl)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rd))) //nolint:gosec // RDATA < 64 KiB
	msg = append(msg, rd...)
	rr, _, err := dns.UnpackRR(msg, 0)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("record %s/%d", name(owner), typ), err)
	}
	return rr, nil
}

// DS returns the DS record (SHA-256, RFC 8624) of a key, for -check.
func DS(k *Key) string { return k.DNSKEY.ToDS(dns.SHA256).String() }
