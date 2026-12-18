package dnsserver

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/dnssec"
)

// signedFixture serves example.com signed by one CSK.
func signedFixture(t testing.TB) *fixture {
	t.Helper()
	prefix, err := dnssec.Generate(t.TempDir(), "example.com", dns.ECDSAP256SHA256, true, dnssec.Key{})
	if err != nil {
		t.Fatal(err)
	}
	return newFixture(t, fmt.Sprintf(`
zones: [{name: example.com, ns: [ns1.example.net], dnssec: {keys: [%q]}}]
domains:
  - {name: app.example.com, max_answers: 2, backends: [{addr: 10.0.0.1}, {addr: 10.0.0.2}, {addr: 10.0.0.3}]}
  - {name: x.deep.example.com, backends: [{addr: "2001:db8::1"}]}
`, prefix))
}

func doReq(t testing.TB, name string, qtype uint16) []byte {
	t.Helper()
	q := newQuery(name, qtype)
	q.SetEdns0(1232, true)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exchange(t *testing.T, f *fixture, name string, qtype uint16) *dns.Msg {
	t.Helper()
	out := f.w.handle(doReq(t, name, qtype), resolver, false)
	m := new(dns.Msg)
	if err := m.Unpack(out); err != nil {
		t.Fatalf("%s %s: unpack: %v", name, dns.TypeToString[qtype], err)
	}
	return m
}

// verifySection checks every RRSIG in rrs against the RRset it covers.
func verifySection(t *testing.T, key *dns.DNSKEY, rrs []dns.RR) int {
	t.Helper()
	sets := map[string][]dns.RR{}
	var sigs []*dns.RRSIG
	for _, rr := range rrs {
		if s, ok := rr.(*dns.RRSIG); ok {
			sigs = append(sigs, s)
			continue
		}
		k := dns.CanonicalName(rr.Header().Name) + "/" + dns.TypeToString[rr.Header().Rrtype]
		sets[k] = append(sets[k], rr)
	}
	for _, s := range sigs {
		set := sets[dns.CanonicalName(s.Hdr.Name)+"/"+dns.TypeToString[s.TypeCovered]]
		if len(set) == 0 {
			t.Fatalf("RRSIG for %s/%s without its RRset", s.Hdr.Name, dns.TypeToString[s.TypeCovered])
		}
		if err := s.Verify(key, set); err != nil {
			t.Fatalf("%s/%s: %v", s.Hdr.Name, dns.TypeToString[s.TypeCovered], err)
		}
	}
	for k := range sets {
		found := false
		for _, s := range sigs {
			if dns.CanonicalName(s.Hdr.Name)+"/"+dns.TypeToString[s.TypeCovered] == k {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s is not signed", k)
		}
	}
	return len(sigs)
}

func TestDNSSECResponses(t *testing.T) {
	f := signedFixture(t)
	keys := exchange(t, f, "example.com.", dns.TypeDNSKEY)
	if len(keys.Answer) != 2 {
		t.Fatalf("DNSKEY answer: %v", keys.Answer)
	}
	key := keys.Answer[0].(*dns.DNSKEY)
	verifySection(t, key, keys.Answer)
	for _, tc := range []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{"app.example.com.", dns.TypeA, dns.RcodeSuccess},
		{"APP.Example.COM.", dns.TypeA, dns.RcodeSuccess}, // 0x20 case: signatures are over the canonical name
		{"x.deep.example.com.", dns.TypeAAAA, dns.RcodeSuccess},
		{"example.com.", dns.TypeSOA, dns.RcodeSuccess},
		{"example.com.", dns.TypeNS, dns.RcodeSuccess},
		{"example.com.", dns.TypeCDS, dns.RcodeSuccess},
		{"app.example.com.", dns.TypeMX, dns.RcodeSuccess},       // NODATA
		{"deep.example.com.", dns.TypeA, dns.RcodeSuccess},       // empty non-terminal
		{"example.com.", dns.TypeDS, dns.RcodeSuccess},           // DS belongs to the parent
		{"nope.example.com.", dns.TypeA, dns.RcodeNameError},     // NXDOMAIN
		{"a.b.nope.example.com.", dns.TypeA, dns.RcodeNameError}, // closest encloser is the apex
	} {
		m := exchange(t, f, tc.name, tc.qtype)
		if m.Rcode != tc.rcode || !m.Authoritative || m.IsEdns0() == nil || !m.IsEdns0().Do() {
			t.Fatalf("%s %s: rcode %d AA %v DO echoed %v", tc.name, dns.TypeToString[tc.qtype], m.Rcode, m.Authoritative, m.IsEdns0() != nil && m.IsEdns0().Do())
		}
		if n := verifySection(t, key, append(m.Answer, m.Ns...)); n == 0 {
			t.Fatalf("%s %s: no signatures", tc.name, dns.TypeToString[tc.qtype])
		}
		nsec := 0
		for _, rr := range m.Ns {
			if rr.Header().Rrtype == dns.TypeNSEC {
				nsec++
			}
		}
		if len(m.Answer) == 0 && nsec == 0 {
			t.Fatalf("%s %s: negative answer without NSEC proof", tc.name, dns.TypeToString[tc.qtype])
		}
	}
	// Without DO: no DNSSEC records (RFC 4035 3.2.1).
	q := newQuery("nope.example.com.", dns.TypeA)
	q.SetEdns0(1232, false)
	raw, _ := q.Pack()
	m := new(dns.Msg)
	if err := m.Unpack(f.w.handle(raw, resolver, false)); err != nil || len(m.Ns) != 1 {
		t.Fatalf("without DO: %v %v", err, m.Ns)
	}
}

// The DO path allocates nothing once an answer set has been signed.
func TestDNSSECNoAlloc(t *testing.T) {
	f := signedFixture(t)
	for _, req := range [][]byte{doReq(t, "app.example.com.", dns.TypeA), doReq(t, "nope.example.com.", dns.TypeA), doReq(t, "app.example.com.", dns.TypeMX)} {
		for range 50 { // sign every answer set the selector can produce
			f.w.handle(req, resolver, false)
		}
		if n := testing.AllocsPerRun(1000, func() { f.w.handle(req, resolver, false) }); n != 0 {
			t.Fatalf("%v allocations per signed response", n)
		}
	}
}

func BenchmarkHandleDNSSEC(b *testing.B) {
	f := signedFixture(b)
	for _, tc := range []struct{ name, qname string }{{"answer", "app.example.com."}, {"nxdomain", "nope.example.com."}} {
		req := doReq(b, tc.qname, dns.TypeA)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				f.w.handle(req, resolver, false)
			}
		})
	}
}
