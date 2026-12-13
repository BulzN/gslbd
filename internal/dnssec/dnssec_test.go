package dnssec

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func params() Params {
	return Params{Validity: 14 * 24 * time.Hour, Refresh: 7 * 24 * time.Hour, Inception: time.Hour, DNSKEYTTL: 3600}
}

func genKey(t *testing.T, dir, zone string, alg uint8, ksk bool, timing Key) *Key {
	t.Helper()
	prefix, err := Generate(dir, zone, alg, ksk, timing)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadKey(prefix, zone)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// testZone: apex example.test, domains app, a.b (b is an empty
// non-terminal), x.y.z.
func testZone(t *testing.T, keys []*Key) *Zone {
	t.Helper()
	soa := append(wire("ns1.example.test"), wire("hostmaster.example.test")...)
	soa = append(soa, 0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0x03, 0x84, 0, 0x09, 0x3a, 0x80, 0, 0, 0, 60)
	names := []Name{
		{Wire: wire("app.example.test"), Types: []uint16{dns.TypeA, dns.TypeAAAA}},
		{Wire: wire("a.b.example.test"), Types: []uint16{dns.TypeA}},
		{Wire: wire("b.example.test")},
		{Wire: wire("x.y.z.example.test"), Types: []uint16{dns.TypeAAAA}},
		{Wire: wire("y.z.example.test")},
		{Wire: wire("z.example.test")},
	}
	z, err := NewZone("example.test", 3600, 60, soa, [][]byte{wire("ns1.example.test"), wire("ns2.example.test")}, names, keys, params(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

// verify checks every signature of an RRset with miekg/dns, an independent
// implementation of RFC 4034/4035 verification.
func verify(t *testing.T, s *Signed, owner []byte, typ uint16, ttl uint32, rrs, sigs [][]byte, at time.Time) {
	t.Helper()
	if len(sigs) == 0 {
		t.Fatalf("%s/%s: unsigned", name(owner), dns.TypeToString[typ])
	}
	var set []dns.RR
	for _, rd := range rrs {
		rr, err := unpack(owner, typ, ttl, rd)
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, rr)
	}
	for _, sd := range sigs {
		rr, err := unpack(owner, dns.TypeRRSIG, ttl, sd)
		if err != nil {
			t.Fatal(err)
		}
		sig := rr.(*dns.RRSIG)
		var key *dns.DNSKEY
		for _, k := range s.Keys {
			if k.Tag == sig.KeyTag {
				key = k.DNSKEY
			}
		}
		if key == nil {
			t.Fatalf("%s/%s: signed by key %d, not in the DNSKEY RRset", name(owner), dns.TypeToString[typ], sig.KeyTag)
		}
		if err := sig.Verify(key, set); err != nil {
			t.Fatalf("%s/%s by %d: %v", name(owner), dns.TypeToString[typ], sig.KeyTag, err)
		}
		if !sig.ValidityPeriod(at) {
			t.Fatalf("%s/%s: signature not valid at %v", name(owner), dns.TypeToString[typ], at)
		}
	}
}

func TestSignedZoneVerifies(t *testing.T) {
	for _, alg := range []uint8{dns.ECDSAP256SHA256, dns.ED25519, dns.ECDSAP384SHA384} {
		t.Run(dns.AlgorithmToString[alg], func(t *testing.T) {
			dir := t.TempDir()
			ksk := genKey(t, dir, "example.test", alg, true, Key{})
			zsk := genKey(t, dir, "example.test", alg, false, Key{})
			z := testZone(t, []*Key{ksk, zsk})
			s := z.Current()
			apex := wire("example.test")
			verify(t, s, apex, dns.TypeSOA, s.SOA.TTL, s.SOA.RRs, s.SOA.Sigs, t0)
			verify(t, s, apex, dns.TypeNS, s.NS.TTL, s.NS.RRs, s.NS.Sigs, t0)
			verify(t, s, apex, dns.TypeDNSKEY, s.DNSKEY.TTL, s.DNSKEY.RRs, s.DNSKEY.Sigs, t0)
			verify(t, s, apex, dns.TypeCDS, s.CDS.TTL, s.CDS.RRs, s.CDS.Sigs, t0)
			verify(t, s, apex, dns.TypeCDNSKEY, s.CDNSKEY.TTL, s.CDNSKEY.RRs, s.CDNSKEY.Sigs, t0)
			// Roles: DNSKEY/CDS/CDNSKEY by the KSK only, the rest by the ZSK.
			if tags := sigTags(t, s.DNSKEY.Sigs); !slices.Equal(tags, []uint16{ksk.Tag}) {
				t.Fatalf("DNSKEY signed by %v, want the KSK %d", tags, ksk.Tag)
			}
			if tags := sigTags(t, s.SOA.Sigs); !slices.Equal(tags, []uint16{zsk.Tag}) {
				t.Fatalf("SOA signed by %v, want the ZSK %d", tags, zsk.Tag)
			}
			if len(s.CDS.RRs) != 1 {
				t.Fatalf("%d CDS records, want one for the KSK", len(s.CDS.RRs))
			}
			for _, n := range s.chain {
				verify(t, s, n.Owner, dns.TypeNSEC, 60, [][]byte{n.RData}, n.Sigs, t0)
			}
			owner := wire("app.example.test")
			addrs := []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")}
			sigs, err := z.AddrSigs(owner, 30, addrs, t0)
			if err != nil {
				t.Fatal(err)
			}
			verify(t, s, owner, dns.TypeA, 30, [][]byte{{192, 0, 2, 1}, {192, 0, 2, 2}}, sigs, t0)
			// The other order is the same RRset: same cached signatures.
			again, _ := z.AddrSigs(owner, 30, []netip.Addr{addrs[1], addrs[0]}, t0)
			if &again[0][0] != &sigs[0][0] {
				t.Fatal("a reordered RRset was signed again instead of served from the cache")
			}
		})
	}
}

func sigTags(t *testing.T, sigs [][]byte) []uint16 {
	t.Helper()
	var out []uint16
	for _, sd := range sigs {
		rr, err := unpack(wire("example.test"), dns.TypeRRSIG, 1, sd)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rr.(*dns.RRSIG).KeyTag)
	}
	return out
}

func TestCanonicalOrder(t *testing.T) {
	// RFC 4034 6.1, the example list, in canonical order.
	want := []string{"example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example", "\\001.z.example", "*.z.example", "\\200.z.example"}
	var ws [][]byte
	for _, n := range want {
		w := make([]byte, 255)
		off, err := dns.PackDomainName(dns.Fqdn(strings.ToLower(n)), w, 0, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, w[:off])
	}
	got := slices.Clone(ws)
	rand.Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
	slices.SortFunc(got, Compare)
	for i := range ws {
		if Compare(got[i], ws[i]) != 0 {
			t.Fatalf("position %d: %s, want %s", i, name(got[i]), want[i])
		}
	}
}

// TestDenialProofs checks, for random zones and random query names, that
// the proofs gslbd returns are exactly what RFC 4035 3.1.3 requires: an
// NSEC at the name (NODATA) or NSECs covering the name and the wildcard
// at its closest encloser (NXDOMAIN).
func TestDenialProofs(t *testing.T) {
	dir := t.TempDir()
	key := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, true, Key{})
	r := rand.New(rand.NewPCG(1, 2))
	labelSet := []string{"a", "b", "c", "x", "www", "api", "-", "0", "zz"}
	for round := range 30 {
		existing := map[string]bool{}
		var names []Name
		for range 1 + r.IntN(12) {
			n := ""
			for range 1 + r.IntN(3) {
				n += labelSet[r.IntN(len(labelSet))] + "."
			}
			n += "example.test"
			if existing[n] {
				continue
			}
			existing[n] = true
			names = append(names, Name{Wire: wire(n), Types: []uint16{dns.TypeA}})
		}
		// Ancestors are empty non-terminals, as state.Build adds them.
		for n := range existing {
			for p := n; ; {
				_, p, _ = strings.Cut(p, ".")
				if p == "example.test" {
					break
				}
				if !existing[p] {
					existing[p] = true
					names = append(names, Name{Wire: wire(p)})
				}
			}
		}
		soa := append(wire("ns1.example.test"), wire("h.example.test")...)
		soa = append(soa, make([]byte, 20)...)
		z, err := NewZone("example.test", 3600, 60, soa, [][]byte{wire("ns1.example.test")}, names, []*Key{key}, params(), t0)
		if err != nil {
			t.Fatal(err)
		}
		s := z.Current()
		for range 40 {
			q := ""
			for range 1 + r.IntN(4) {
				q += labelSet[r.IntN(len(labelSet))] + "."
			}
			q += "example.test"
			qw := wire(q)
			if existing[q] {
				if s.NoData(qw) == nil || !s.Exists(qw) {
					t.Fatalf("round %d: %s exists but has no NSEC", round, q)
				}
				continue
			}
			var arr [2]*NSEC
			proofs := arr[:s.NXDomain(qw, &arr)]
			if !covers(proofs, qw) {
				t.Fatalf("round %d: no NSEC covers %s", round, q)
			}
			ce := closestEncloser(existing, q)
			if !covers(proofs, wire("*."+ce)) {
				t.Fatalf("round %d: no NSEC covers the wildcard *.%s for %s", round, ce, q)
			}
		}
	}
}

func closestEncloser(existing map[string]bool, q string) string {
	for {
		_, q, _ = strings.Cut(q, ".")
		if q == "example.test" || existing[q] {
			return q
		}
	}
}

// covers: owner < n < next, canonically, with the chain wrapping.
func covers(proofs []*NSEC, n []byte) bool {
	for _, p := range proofs {
		rr, err := unpack(p.Owner, dns.TypeNSEC, 60, p.RData)
		if err != nil {
			return false
		}
		next := wire(rr.(*dns.NSEC).NextDomain)
		o := p.Owner
		if Compare(o, next) < 0 {
			if Compare(o, n) < 0 && Compare(n, next) < 0 {
				return true
			}
		} else if Compare(o, n) < 0 || Compare(n, next) < 0 { // last link wraps to the apex
			return true
		}
	}
	return false
}

// TestRollover walks a ZSK pre-publish rollover and a KSK double-DS
// rollover through time and checks, at each phase, which keys are
// published, which sign, and which have CDS records.
func TestRollover(t *testing.T) {
	dir := t.TempDir()
	h := time.Hour
	oldKSK := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, true, Key{Publish: t0.Add(-100 * h), Activate: t0.Add(-100 * h), Inactive: t0.Add(30 * h), Delete: t0.Add(40 * h), SyncPublish: t0.Add(-100 * h), SyncDelete: t0.Add(20 * h)})
	newKSK := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, true, Key{Publish: t0.Add(5 * h), Activate: t0.Add(30 * h), SyncPublish: t0.Add(10 * h)})
	oldZSK := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, false, Key{Publish: t0.Add(-100 * h), Activate: t0.Add(-100 * h), Inactive: t0.Add(2 * h), Delete: t0.Add(4 * h)})
	newZSK := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, false, Key{Publish: t0.Add(-1 * h), Activate: t0.Add(2 * h)})
	keys := []*Key{oldKSK, newKSK, oldZSK, newZSK}
	z := testZone(t, keys)
	for _, ph := range []struct {
		at        time.Duration
		published []*Key
		zsk, ksk  []*Key
		cds       int
	}{
		{0, []*Key{oldKSK, oldZSK, newZSK}, []*Key{oldZSK}, []*Key{oldKSK}, 1},      // new ZSK pre-published
		{3 * h, []*Key{oldKSK, oldZSK, newZSK}, []*Key{newZSK}, []*Key{oldKSK}, 1},  // new ZSK signs, old one retired but published
		{5 * h, []*Key{oldKSK, newKSK, newZSK}, []*Key{newZSK}, []*Key{oldKSK}, 1},  // old ZSK removed, new KSK published
		{12 * h, []*Key{oldKSK, newKSK, newZSK}, []*Key{newZSK}, []*Key{oldKSK}, 2}, // both CDS: parent adds the new DS
		{25 * h, []*Key{oldKSK, newKSK, newZSK}, []*Key{newZSK}, []*Key{oldKSK}, 1}, // old CDS withdrawn
		{35 * h, []*Key{oldKSK, newKSK, newZSK}, []*Key{newZSK}, []*Key{newKSK}, 1}, // new KSK signs DNSKEY
		{45 * h, []*Key{newKSK, newZSK}, []*Key{newZSK}, []*Key{newKSK}, 1},         // old KSK gone
	} {
		at := t0.Add(ph.at)
		if err := z.Refresh(at); err != nil {
			t.Fatalf("+%v: %v", ph.at, err)
		}
		s := z.Current()
		if !sameKeys(s.Keys, ph.published) || !sameKeys(s.zsk, ph.zsk) || !sameKeys(s.ksk, ph.ksk) || len(s.CDS.RRs) != ph.cds {
			t.Fatalf("+%v: published %v zsk %v ksk %v cds %d; want %v %v %v %d", ph.at, tags(s.Keys), tags(s.zsk), tags(s.ksk), len(s.CDS.RRs), tags(ph.published), tags(ph.zsk), tags(ph.ksk), ph.cds)
		}
		verify(t, s, wire("example.test"), dns.TypeDNSKEY, s.DNSKEY.TTL, s.DNSKEY.RRs, s.DNSKEY.Sigs, at)
		verify(t, s, wire("example.test"), dns.TypeSOA, s.SOA.TTL, s.SOA.RRs, s.SOA.Sigs, at)
		if !s.Refresh.After(at) || s.Refresh.After(at.Add(7*24*h)) {
			t.Fatalf("+%v: next refresh %v", ph.at, s.Refresh)
		}
	}
}

func tags(ks []*Key) []uint16 {
	var out []uint16
	for _, k := range ks {
		out = append(out, k.Tag)
	}
	slices.Sort(out)
	return out
}

func sameKeys(a, b []*Key) bool { return slices.Equal(tags(a), tags(b)) }

func TestRefuseUnsafeKeySets(t *testing.T) {
	dir := t.TempDir()
	zskOnly := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, false, Key{})
	soa := append(wire("ns1.example.test"), wire("h.example.test")...)
	soa = append(soa, make([]byte, 20)...)
	if _, err := NewZone("example.test", 3600, 60, soa, nil, nil, []*Key{zskOnly}, params(), t0); err == nil {
		t.Fatal("a zone without an active key signing key was accepted")
	}
	ksk13 := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, true, Key{})
	ksk15pub := genKey(t, dir, "example.test", dns.ED25519, true, Key{Publish: t0.Add(-time.Hour), Activate: t0.Add(time.Hour)})
	if _, err := NewZone("example.test", 3600, 60, soa, nil, nil, []*Key{ksk13, ksk15pub}, params(), t0); err == nil {
		t.Fatal("an algorithm published without signatures was accepted (RFC 4035 2.2)")
	}
	if _, err := LoadKey(ksk13.File, "other.test"); err == nil {
		t.Fatal("a key for another zone was accepted")
	}
}

func TestRemoveDS(t *testing.T) {
	dir := t.TempDir()
	k := genKey(t, dir, "example.test", dns.ECDSAP256SHA256, true, Key{})
	p := params()
	p.RemoveDS = true
	soa := append(wire("ns1.example.test"), wire("h.example.test")...)
	soa = append(soa, make([]byte, 20)...)
	z, err := NewZone("example.test", 3600, 60, soa, nil, nil, []*Key{k}, p, t0)
	if err != nil {
		t.Fatal(err)
	}
	s := z.Current()
	rr, _ := unpack(wire("example.test"), dns.TypeCDS, 60, s.CDS.RRs[0])
	rr2, _ := unpack(wire("example.test"), dns.TypeCDNSKEY, 60, s.CDNSKEY.RRs[0])
	if got := fmt.Sprint(rr.(*dns.CDS).DigestType, rr.(*dns.CDS).Algorithm, rr2.(*dns.CDNSKEY).Algorithm); got != "0 0 0" {
		t.Fatalf("RFC 8078 delete: CDS %v, CDNSKEY %v", rr, rr2)
	}
	verify(t, s, wire("example.test"), dns.TypeCDS, s.CDS.TTL, s.CDS.RRs, s.CDS.Sigs, t0)
}

func BenchmarkAddrSigsHit(b *testing.B) {
	dir := b.TempDir()
	prefix, _ := Generate(dir, "example.test", dns.ECDSAP256SHA256, true, Key{})
	k, _ := LoadKey(prefix, "example.test")
	soa := append(wire("ns1.example.test"), wire("h.example.test")...)
	soa = append(soa, make([]byte, 20)...)
	z, _ := NewZone("example.test", 3600, 60, soa, nil, nil, []*Key{k}, params(), t0)
	owner := wire("app.example.test")
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	_, _ = z.AddrSigs(owner, 30, addrs, t0)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = z.AddrSigs(owner, 30, addrs, t0)
	}
}
