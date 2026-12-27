package dnsserver

import (
	"fmt"
	"hash/maphash"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/dnssec"
	"github.com/BulzN/gslbd/internal/rrl"
)

const recordsConfig = `
checks: {web: {type: tcp, interval: 1s, timeout: 500ms}}
domains:
  - {name: a.example.com, check: web, backends: [{addr: 10.0.0.1, port: 80}]}
  - {name: b.example.com, check: web, backends: [{addr: 10.0.0.2, port: 80}, {addr: "2001:db8::2", port: 80}]}
records:
  - {name: a.example.com, type: HTTPS, data: ['1 . alpn="h2,h3"']}
  - {name: _s._tcp.example.com, type: SRV, data: ["1 1 80 a.example.com.", "2 1 80 b.example.com."]}
  - {name: node.example.com, type: NAPTR, data: ['1 1 "s" "x-3gpp-pgw:x-s8-gtp" "" _s._tcp.example.com.', '2 1 "a" "x-3gpp-pgw:x-s5-gtp" "" b.example.com.']}
  - {name: mixed.example.com, type: SRV, data: ["1 1 80 a.example.com.", "2 1 80 host.example.net."]}
  - {name: note.deep.example.com, type: TXT, data: ["one", "two"]}
  - {name: note.deep.example.com, type: CAA, data: ['0 issue ";"']}
  - {name: example.com, type: CAA, data: ['0 issue "ca.example.net"']}
`

func text(rrs []dns.RR, typ uint16) string {
	var out []string
	for _, rr := range rrs {
		if rr.Header().Rrtype == typ {
			out = append(out, strings.TrimPrefix(rr.String(), rr.Header().String()))
		}
	}
	return strings.Join(out, " | ")
}

func TestRecordAnswers(t *testing.T) {
	prefix, err := dnssec.Generate(t.TempDir(), "example.com", dns.ECDSAP256SHA256, true, dnssec.Key{})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, fmt.Sprintf("zones: [{name: example.com, ns: [ns1.example.net], dnssec: {keys: [%q]}}]", prefix)+recordsConfig)
	key := exchange(t, f, "example.com.", dns.TypeDNSKEY).Answer[0].(*dns.DNSKEY)
	const srvA, srvB = "1 1 80 a.example.com.", "2 1 80 b.example.com."
	check := func(name string, qtype uint16, want string) {
		t.Helper()
		m := exchange(t, f, name, qtype)
		if m.Rcode != dns.RcodeSuccess || !m.Authoritative || len(m.Extra) != 1 {
			t.Fatalf("%s %s: rcode %d, authoritative %v, additional %v", name, dns.TypeToString[qtype], m.Rcode, m.Authoritative, m.Extra)
		}
		if got := text(m.Answer, qtype); got != want {
			t.Fatalf("%s %s: %q, want %q", name, dns.TypeToString[qtype], got, want)
		}
		if verifySection(t, key, append(m.Answer, m.Ns...)) == 0 {
			t.Fatalf("%s %s: not signed", name, dns.TypeToString[qtype])
		}
	}
	a, b1, b2 := f.health["10.0.0.1"], f.health["10.0.0.2"], f.health["2001:db8::2"]
	check("a.example.com.", dns.TypeHTTPS, `1 . alpn="h2,h3"`)
	check("_S._TCP.Example.com.", dns.TypeSRV, srvA+" | "+srvB)
	check("note.deep.example.com.", dns.TypeTXT, `"one" | "two"`)
	check("example.com.", dns.TypeCAA, `0 issue "ca.example.net"`)
	// Names that exist, asked for a type they do not have: NODATA, whose NSEC
	// record has to list the types they do have.
	check("note.deep.example.com.", dns.TypeA, "")
	check("deep.example.com.", dns.TypeTXT, "")
	check("_tcp.example.com.", dns.TypeSRV, "")
	nsec := exchange(t, f, "a.example.com.", dns.TypeMX).Ns
	i := slices.IndexFunc(nsec, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeNSEC })
	if got := text(nsec[i:i+1], dns.TypeNSEC); !strings.HasSuffix(got, "A RRSIG NSEC HTTPS") {
		t.Fatalf("types at a.example.com: %s", got)
	}

	// The records follow the health of the domain they lead to.
	a.Force(false)
	check("_s._tcp.example.com.", dns.TypeSRV, srvB)
	check("node.example.com.", dns.TypeNAPTR, `1 1 "s" "x-3gpp-pgw:x-s8-gtp" "" _s._tcp.example.com. | 2 1 "a" "x-3gpp-pgw:x-s5-gtp" "" b.example.com.`)
	check("mixed.example.com.", dns.TypeSRV, "2 1 80 host.example.net.")
	check("a.example.com.", dns.TypeHTTPS, `1 . alpn="h2,h3"`) // the only one stays
	b1.Force(false)
	check("_s._tcp.example.com.", dns.TypeSRV, srvB) // b still has its IPv6 backend
	b2.Force(false)
	check("_s._tcp.example.com.", dns.TypeSRV, srvA+" | "+srvB) // nothing is healthy: all of them
	a.Force(true)
	check("_s._tcp.example.com.", dns.TypeSRV, srvA)
	check("node.example.com.", dns.TypeNAPTR, `1 1 "s" "x-3gpp-pgw:x-s8-gtp" "" _s._tcp.example.com.`)

	for _, req := range [][]byte{doReq(t, "_s._tcp.example.com.", dns.TypeSRV), doReq(t, "a.example.com.", dns.TypeHTTPS)} {
		f.w.handle(req, resolver, false)
		if n := testing.AllocsPerRun(1000, func() { f.w.handle(req, resolver, false) }); n != 0 {
			t.Fatalf("%v allocations per signed record answer", n)
		}
	}
}

// A response longer than the worker's buffer still comes out whole.
func TestLargeRecordAnswer(t *testing.T) {
	var data []string
	for i := range 7 {
		data = append(data, fmt.Sprintf("%q", strings.Repeat(string(rune('a'+i)), 250)))
	}
	f := newFixture(t, "zones: [{name: example.com, ns: [ns1.example.net]}]\nrecords: [{name: big.example.com, type: TXT, data: ['"+strings.Join(data, "', '")+"']}]")
	if m := f.exchange(t, newQuery("big.example.com.", dns.TypeTXT), true); len(m.Answer) != 7 {
		t.Fatalf("TCP: %d records", len(m.Answer))
	}
	if m := f.exchange(t, newQuery("big.example.com.", dns.TypeTXT), false); !m.Truncated || len(m.Answer) != 0 {
		t.Fatalf("UDP: truncated %v with %d records", m.Truncated, len(m.Answer))
	}
	out := f.w.handleInto(make([]byte, 0, 600), mustPack(t, newQuery("big.example.com.", dns.TypeTXT)), resolver, true)
	if m := new(dns.Msg); m.Unpack(out) != nil || len(m.Answer) != 7 {
		t.Fatal("a response that outgrew its buffer is damaged")
	}
}

func mustPack(t testing.TB, m *dns.Msg) []byte {
	t.Helper()
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseReport(t *testing.T) {
	wire := func(labels ...string) (b []byte) {
		for _, l := range labels {
			b = append(append(b, byte(len(l))), l...)
		}
		return b
	}
	qtype, about, ede, ok := parseReport(wire("_er", "1", "broken", "test", "7", "_er"))
	if !ok || qtype != 1 || ede != 7 || string(about) != string(wire("broken", "test")) {
		t.Fatalf("the example of RFC 9567 4.2: %d %q %d %v", qtype, about, ede, ok)
	}
	if qtype, _, _, ok = parseReport(wire("_er", "1-28", "broken", "test", "7", "_er")); !ok || qtype != 1 {
		t.Fatalf("several types: %d %v", qtype, ok)
	}
	for _, labels := range [][]string{
		{}, {"_er"}, {"7", "_er"}, {"test", "7", "_er"}, {"broken", "test", "7", "_er"}, // name minimisation on the way
		{"_er", "x", "broken", "test", "7", "_er"}, {"_er", "1", "broken", "test", "65536", "_er"}, {"_er", "-1", "broken", "test", "7", "_er"},
	} {
		if _, _, _, ok := parseReport(wire(labels...)); ok {
			t.Errorf("%v taken for a report", labels)
		}
	}
}

// TestAnomalousMessages goes through the parser mistakes that RFC 9267
// collects from real DNS implementations. Each message is refused, and none
// reads outside the packet or loops.
func TestAnomalousMessages(t *testing.T) {
	f := newFixture(t, "zones: [{name: example.com, ns: [ns1.example.net]}]\n")
	header := func(qd, an, ns, ar byte) []byte {
		return []byte{0x12, 0x34, 0, 0, 0, qd, 0, an, 0, ns, 0, ar}
	}
	msg := func(parts ...[]byte) (m []byte) {
		for _, p := range parts {
			m = append(m, p...)
		}
		return m
	}
	name := []byte("\x07example\x03com\x00")
	question := msg(name, []byte{0, 1, 0, 1})
	opt := func(rdlen byte, rdata ...byte) []byte {
		return msg([]byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, rdlen}, rdata)
	}
	long := []byte{}
	for range 4 {
		long = append(append(long, 63), make([]byte, 63)...)
	}
	for _, tc := range []struct {
		name string
		req  []byte
	}{
		{"2: a pointer in the question", msg(header(1, 0, 0, 0), []byte{0xC0, 12, 0, 1, 0, 1})},
		{"2: a pointer past the end", msg(header(1, 0, 0, 0), []byte{0xFF, 0xFF, 0, 1, 0, 1})},
		{"2: half a pointer", msg(header(1, 0, 0, 1), question, []byte{0xC0})},
		{"2: the reserved label types", msg(header(1, 0, 0, 0), []byte{0x80, 1, 0, 0, 1, 0, 1})},
		{"3: a label longer than the message", msg(header(1, 0, 0, 0), []byte{63, 'a'})},
		{"3: a name longer than 255 octets", msg(header(1, 0, 0, 0), long, []byte{0, 0, 1, 0, 1})},
		{"4: a name without its end", msg(header(1, 0, 0, 0), name[:len(name)-1])},
		{"4: a question cut after the name", msg(header(1, 0, 0, 0), name, []byte{0, 1})},
		{"5: record data longer than the message", msg(header(1, 0, 0, 1), question, opt(200, 0, 3, 0, 0))},
		{"5: an option longer than its record", msg(header(1, 0, 0, 1), question, opt(4, 0, 3, 0, 9))},
		{"6: a question that is not there", header(1, 0, 0, 0)},
		{"6: more records than there are", msg(header(1, 0, 0, 2), question, opt(0))},
		{"6: 255 answers that are not there", msg(header(1, 255, 0, 0), question)},
	} {
		for _, tcp := range []bool{false, true} {
			// At the very end of its allocation, so that a read past it panics.
			out := f.w.handle(append(make([]byte, 0, len(tc.req)), tc.req...), resolver, tcp)
			m := new(dns.Msg)
			if err := m.Unpack(out); err != nil || m.Rcode != dns.RcodeFormatError || len(m.Answer)+len(m.Ns) != 0 {
				t.Errorf("%s: %v %v", tc.name, err, m)
			}
		}
	}
	// A pointer that points at itself, in a record of the query. It is skipped,
	// not followed, so there is no loop.
	loop := msg(header(1, 0, 0, 1), question, []byte{0xC0, byte(12 + len(question)), 0, 1, 0, 1, 0, 0, 0, 0, 0, 0})
	if m := new(dns.Msg); m.Unpack(f.w.handle(loop, resolver, false)) != nil || m.Rcode != dns.RcodeSuccess {
		t.Errorf("a pointer loop in a record that is ignored: %v", m)
	}
}

// TestReportsAreRateLimited: a report from an address that may be forged gets a
// response for each query, so RRL counts them, and for the zone: a new name in
// every query is not a new budget.
func TestReportsAreRateLimited(t *testing.T) {
	f := newFixture(t, `
zones:
  - {name: example.com, ns: [ns1.example.net], error_reports: er.example.org}
  - {name: example.org, ns: [ns1.example.net]}
`)
	f.w.srv.rrl = rrl.New(rrl.Config{PerSecond: 5, Window: 2 * time.Second, V4Bits: 24, V6Bits: 56, Entries: 256, Seed: maphash.MakeSeed()})
	answered := 0
	for i := range 200 {
		raw := mustPack(t, newQuery(fmt.Sprintf("_er.1.n%d.example.com.7._er.er.example.org.", i), dns.TypeTXT))
		if resp := f.w.handle(raw, resolver, false); resp != nil {
			var r dns.Msg
			if err := r.Unpack(resp); err != nil || !r.Truncated || len(r.Answer) != 0 {
				t.Fatalf("%v: %v", err, &r)
			}
			answered++
		}
	}
	if answered < 5 || answered > 7 {
		t.Fatalf("%d of 200 answered at 5 a second", answered)
	}
	if r := f.exchange(t, newQuery("_er.1.a.example.com.7._er.er.example.org.", dns.TypeTXT), true); len(r.Answer) != 1 {
		t.Fatalf("over TCP: %v", r)
	}
}
