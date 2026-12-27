package dnsserver

import (
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/querylog"
	"github.com/BulzN/gslbd/internal/rrl"
	"github.com/BulzN/gslbd/internal/state"
)

// testSecret is the RFC 9018 cookie secret of test servers.
var testSecret = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// resolver is the source address of test queries.
var resolver = netip.MustParseAddr("198.51.100.7")

// The responder is verified against miekg/dns, an independent and widely
// used implementation: queries are built with it and responses parsed by it.

const testConfig = `
zones:
  - name: gslb.example.com
    ttl: 3600
    minimum: 60
    ns: [ns1.example.net, ns2.example.net]
checks:
  web: {type: tcp, interval: 1s, timeout: 500ms}
domains:
  - name: app.gslb.example.com
    ttl: 30
    backends:
      - {addr: 10.0.0.1, weight: 3}
      - {addr: 10.0.0.2, weight: 1}
      - {addr: "2001:db8::1"}
  - name: v6only.gslb.example.com
    backends: [{addr: "2001:db8::2"}]
  - name: deep.a.b.gslb.example.com
    backends: [{addr: 10.0.9.9}]
  - name: failover.gslb.example.com
    check: web
    backends:
      - {addr: 10.1.0.1, port: 80, priority: 0}
      - {addr: 10.1.0.2, port: 80, priority: 0}
      - {addr: 10.2.0.1, port: 80, priority: 1}
  - name: strict.gslb.example.com
    check: web
    on_all_down: servfail
    backends: [{addr: 10.3.0.1, port: 80}]
  - name: drained.gslb.example.com
    backends:
      - {addr: 10.4.0.1, weight: 0}
      - {addr: 10.4.0.2}
  - name: multi.gslb.example.com
    max_answers: 2
    backends: [{addr: 10.5.0.1}, {addr: 10.5.0.2}, {addr: 10.5.0.3}]
  - name: geo.gslb.example.com
    check: web
    backends:
      - {addr: 10.6.0.1, port: 80, region: eu}
      - {addr: 10.6.0.2, port: 80, region: eu}
      - {addr: 10.7.0.1, port: 80, region: us}
      - {addr: 10.8.0.1, port: 80}
  - name: sticky.gslb.example.com
    check: web
    affinity: client
    backends:
      - {addr: 10.9.0.1, port: 80}
      - {addr: 10.9.0.2, port: 80}
      - {addr: 10.9.0.3, port: 80}
      - {addr: 10.9.0.4, port: 80}
  - name: thresh.gslb.example.com
    check: web
    backends:
      - {addr: 10.10.0.1, port: 80, priority: 0}
      - {addr: 10.10.0.2, port: 80, priority: 0}
      - {addr: 10.10.0.3, port: 80, priority: 0}
      - {addr: 10.10.1.1, port: 80, priority: 1}
  - name: nothresh.gslb.example.com
    check: web
    up_threshold: 0
    backends:
      - {addr: 10.10.0.1, port: 80, priority: 0}
      - {addr: 10.10.0.2, port: 80, priority: 0}
      - {addr: 10.10.0.3, port: 80, priority: 0}
      - {addr: 10.10.1.1, port: 80, priority: 1}
topology:
  eu: {networks: [192.0.2.0/24, "2001:db8:e::/48"], fallback: [us]}
  us: {networks: [198.51.100.0/24]}
`

type fixture struct {
	w      *worker
	health map[string]*health.Status // by backend address
}

func newFixture(t testing.TB, yaml string) *fixture {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{health: map[string]*health.Status{}}
	statuses := map[health.Target]*health.Status{}
	for _, tg := range state.Targets(cfg) {
		st := &health.Status{}
		st.Force(true)
		statuses[tg] = st
		f.health[tg.Addr.Addr().String()] = st
	}
	snap, err := state.Build(cfg, statuses, 1)
	if err != nil {
		t.Fatal(err)
	}
	var p atomic.Pointer[state.Snapshot]
	p.Store(snap)
	srv := New(&p, Options{MaxUDPSize: cfg.DNS.MaxUDPSize, MaxUDPNoCookie: cfg.DNS.MaxUDPNoCookie, MaxTCPConns: 8, TCPIdle: time.Second, NSID: []byte(cfg.DNS.NSID), CookieSecret: testSecret},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.w = newWorker(srv, srv.shards[0])
	return f
}

func (f *fixture) exchange(t testing.TB, q *dns.Msg, tcp bool) *dns.Msg {
	t.Helper()
	req, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	raw := f.w.handle(req, resolver, tcp)
	if raw == nil {
		t.Fatal("no response")
	}
	r := new(dns.Msg)
	if err := r.Unpack(raw); err != nil {
		t.Fatalf("response does not parse: %v", err)
	}
	if r.Id != q.Id || !r.Response {
		t.Fatalf("bad header: id %d want %d, qr %v", r.Id, q.Id, r.Response)
	}
	return r
}

func newQuery(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false
	return m
}

func zoneVersion(t *testing.T, r *dns.Msg) []byte {
	t.Helper()
	opt := r.IsEdns0()
	if opt == nil {
		t.Fatal("no OPT")
	}
	var got []byte
	for _, o := range opt.Option {
		switch l := o.(type) {
		case *dns.EDNS0_ZONEVERSION:
			if got != nil {
				t.Fatal("two ZONEVERSION options")
			}
			got = append([]byte{l.LabelCount, l.Type}, l.Version...)
		case *dns.EDNS0_LOCAL:
			if l.Code != dns.EDNS0ZONEVERSION {
				continue
			}
			if got != nil {
				t.Fatal("two ZONEVERSION options")
			}
			got = append([]byte(nil), l.Data...)
		}
	}
	return got
}

func TestZoneVersion(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "ttl: 3600", "ttl: 3600\n    serial: 2023073001", 1))
	ask := func(name string, data []byte, n int) *dns.Msg {
		t.Helper()
		q := newQuery(name, dns.TypeA)
		q.SetEdns0(1232, false)
		for range n {
			q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: 19, Data: data})
		}
		return f.exchange(t, q, false)
	}
	r := ask("app.gslb.example.com.", nil, 1)
	wantRcode(t, r, dns.RcodeSuccess, true)
	if got := hex.EncodeToString(zoneVersion(t, r)); got != "03007895a4e9" {
		t.Fatalf("ZONEVERSION %s, want 03007895a4e9 (3 labels, SOA-SERIAL 2023073001)", got)
	}
	r = ask("missing.gslb.example.com.", nil, 1)
	wantRcode(t, r, dns.RcodeNameError, true)
	if got := hex.EncodeToString(zoneVersion(t, r)); got != "03007895a4e9" {
		t.Fatalf("NXDOMAIN ZONEVERSION %s", got)
	}
	r = ask("app.gslb.example.com.", nil, 0)
	if zoneVersion(t, r) != nil {
		t.Fatal("ZONEVERSION sent to a client that did not ask")
	}
	r = ask("other.example.", nil, 1)
	wantRcode(t, r, dns.RcodeRefused, false)
	if zoneVersion(t, r) != nil {
		t.Fatal("ZONEVERSION on a name outside the zones")
	}
	if r := ask("app.gslb.example.com.", []byte{1}, 1); r.Rcode != dns.RcodeFormatError {
		t.Fatalf("non-empty ZONEVERSION: %s", dns.RcodeToString[r.Rcode])
	}
	if r := ask("app.gslb.example.com.", nil, 2); r.Rcode != dns.RcodeFormatError {
		t.Fatalf("two ZONEVERSION options: %s", dns.RcodeToString[r.Rcode])
	}
}

func wantRcode(t *testing.T, r *dns.Msg, rcode int, aa bool) {
	t.Helper()
	if r.Rcode != rcode || r.Authoritative != aa {
		t.Fatalf("rcode %s aa %v, want %s aa %v\n%v", dns.RcodeToString[r.Rcode], r.Authoritative, dns.RcodeToString[rcode], aa, r)
	}
}

func wantNegativeSOA(t *testing.T, r *dns.Msg) {
	t.Helper()
	if len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Fatalf("want empty answer and one SOA in authority, got\n%v", r)
	}
	soa, ok := r.Ns[0].(*dns.SOA)
	if !ok || !strings.EqualFold(soa.Hdr.Name, "gslb.example.com.") || soa.Hdr.Ttl != 60 || soa.Ns != "ns1.example.net." || soa.Minttl != 60 {
		t.Fatalf("bad negative SOA: %v", r.Ns[0])
	}
}

func TestAddressAnswerEchoesCase(t *testing.T) {
	f := newFixture(t, testConfig)
	r := f.exchange(t, newQuery("ApP.GsLb.ExAmPlE.CoM.", dns.TypeA), false)
	wantRcode(t, r, dns.RcodeSuccess, true)
	if len(r.Answer) != 1 {
		t.Fatalf("want 1 answer, got %v", r.Answer)
	}
	a := r.Answer[0].(*dns.A)
	if a.Hdr.Name != "ApP.GsLb.ExAmPlE.CoM." || a.Hdr.Ttl != 30 {
		t.Fatalf("owner/ttl: %v", a)
	}
	if ip := a.A.String(); ip != "10.0.0.1" && ip != "10.0.0.2" {
		t.Fatalf("unexpected address %s", ip)
	}
	if r.Question[0].Name != "ApP.GsLb.ExAmPlE.CoM." {
		t.Fatalf("question not echoed verbatim: %v", r.Question)
	}

	r = f.exchange(t, newQuery("app.gslb.example.com.", dns.TypeAAAA), false)
	if len(r.Answer) != 1 || r.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::1" {
		t.Fatalf("AAAA: %v", r)
	}
}

func TestNegativeAnswers(t *testing.T) {
	f := newFixture(t, testConfig)
	for _, tc := range []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{"v6only.gslb.example.com.", dns.TypeA, dns.RcodeSuccess},       // name exists, no A
		{"app.gslb.example.com.", dns.TypeTXT, dns.RcodeSuccess},        // unsupported type
		{"b.gslb.example.com.", dns.TypeA, dns.RcodeSuccess},            // empty non-terminal
		{"a.b.gslb.example.com.", dns.TypeA, dns.RcodeSuccess},          // empty non-terminal
		{"gslb.example.com.", dns.TypeA, dns.RcodeSuccess},              // apex without domain
		{"nope.gslb.example.com.", dns.TypeA, dns.RcodeNameError},       // nothing there
		{"x.deep.a.b.gslb.example.com.", dns.TypeA, dns.RcodeNameError}, // below a leaf
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.exchange(t, newQuery(tc.name, tc.qtype), false)
			wantRcode(t, r, tc.rcode, true)
			wantNegativeSOA(t, r)
		})
	}
}

func TestApexRecords(t *testing.T) {
	f := newFixture(t, testConfig)
	r := f.exchange(t, newQuery("GSLB.example.com.", dns.TypeSOA), false)
	wantRcode(t, r, dns.RcodeSuccess, true)
	if soa, ok := r.Answer[0].(*dns.SOA); !ok || soa.Hdr.Ttl != 3600 || soa.Mbox != "hostmaster.gslb.example.com." {
		t.Fatalf("SOA: %v", r)
	}
	r = f.exchange(t, newQuery("gslb.example.com.", dns.TypeNS), false)
	if len(r.Answer) != 2 || r.Answer[1].(*dns.NS).Ns != "ns2.example.net." {
		t.Fatalf("NS: %v", r)
	}
}

func TestRefusedAndErrors(t *testing.T) {
	f := newFixture(t, testConfig)

	r := f.exchange(t, newQuery("example.org.", dns.TypeA), false)
	wantRcode(t, r, dns.RcodeRefused, false)

	r = f.exchange(t, newQuery("gslb.example.com.", dns.TypeAXFR), true)
	wantRcode(t, r, dns.RcodeRefused, false)

	q := newQuery("app.gslb.example.com.", dns.TypeA)
	q.Question[0].Qclass = dns.ClassCHAOS
	wantRcode(t, f.exchange(t, q, false), dns.RcodeRefused, false)

	q = newQuery("app.gslb.example.com.", dns.TypeA)
	q.Opcode = dns.OpcodeNotify
	r = f.exchange(t, q, false)
	wantRcode(t, r, dns.RcodeNotImplemented, false)
	if len(r.Question) != 1 {
		t.Fatal("question not echoed on NOTIMP")
	}

	q = newQuery("app.gslb.example.com.", dns.TypeA)
	q.Question = append(q.Question, q.Question[0])
	wantRcode(t, f.exchange(t, q, false), dns.RcodeFormatError, false)

	q = newQuery("app.gslb.example.com.", dns.TypeA)
	q.SetEdns0(1232, false)
	q.IsEdns0().SetVersion(1)
	r = f.exchange(t, q, false)
	if r.Rcode != dns.RcodeBadVers || r.IsEdns0() == nil || r.IsEdns0().Version() != 0 {
		t.Fatalf("want BADVERS with OPT version 0, got %v", r)
	}

	// A response must never be answered.
	resp := newQuery("app.gslb.example.com.", dns.TypeA)
	resp.Response = true
	raw, _ := resp.Pack()
	if f.w.handle(raw, resolver, false) != nil {
		t.Fatal("answered a response")
	}
	if f.w.handle(raw[:5], resolver, false) != nil {
		t.Fatal("answered a runt")
	}
}

func TestEDNS(t *testing.T) {
	f := newFixture(t, testConfig)
	q := newQuery("app.gslb.example.com.", dns.TypeA)
	q.SetEdns0(4096, true)
	r := f.exchange(t, q, false)
	opt := r.IsEdns0()
	if opt == nil || !opt.Do() || opt.UDPSize() != 1232 {
		t.Fatalf("OPT: %v", opt)
	}
	if r := f.exchange(t, newQuery("app.gslb.example.com.", dns.TypeA), false); r.IsEdns0() != nil {
		t.Fatal("OPT in response to a query without one")
	}
}

func TestTruncation(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".gslb.example.com"
	var b strings.Builder
	b.WriteString("zones: [{name: gslb.example.com, ns: [ns1.example.net]}]\ndomains:\n  - name: " + long + "\n    max_answers: 16\n    backends:\n")
	for i := range 16 {
		fmt.Fprintf(&b, "      - {addr: \"2001:db8::%x\"}\n", i+1)
	}
	f := newFixture(t, b.String())

	r := f.exchange(t, newQuery(long+".", dns.TypeAAAA), false)
	if !r.Truncated || len(r.Answer) != 0 {
		t.Fatalf("want TC and no answers over plain UDP, got tc=%v answers=%d", r.Truncated, len(r.Answer))
	}
	r = f.exchange(t, newQuery(long+".", dns.TypeAAAA), true)
	if r.Truncated || len(r.Answer) != 16 {
		t.Fatalf("want 16 answers over TCP, got tc=%v answers=%d", r.Truncated, len(r.Answer))
	}
	q := newQuery(long+".", dns.TypeAAAA)
	q.SetEdns0(1232, false)
	if r = f.exchange(t, q, false); r.Truncated || len(r.Answer) != 16 {
		t.Fatalf("want 16 answers with EDNS 1232, got tc=%v answers=%d", r.Truncated, len(r.Answer))
	}
}

func answerSet(t *testing.T, f *fixture, name string) map[string]int {
	t.Helper()
	seen := map[string]int{}
	for range 400 {
		r := f.exchange(t, newQuery(name, dns.TypeA), false)
		for _, rr := range r.Answer {
			seen[rr.(*dns.A).A.String()]++
		}
	}
	return seen
}

func TestFailoverAndFailOpen(t *testing.T) {
	f := newFixture(t, testConfig)
	name := "failover.gslb.example.com."

	if s := answerSet(t, f, name); len(s) != 2 || s["10.2.0.1"] != 0 {
		t.Fatalf("all up: want only priority 0 backends, got %v", s)
	}
	f.health["10.1.0.1"].Force(false)
	if s := answerSet(t, f, name); len(s) != 1 || s["10.1.0.2"] == 0 {
		t.Fatalf("one primary down: got %v", s)
	}
	f.health["10.1.0.2"].Force(false)
	if s := answerSet(t, f, name); len(s) != 1 || s["10.2.0.1"] == 0 {
		t.Fatalf("primaries down: want standby, got %v", s)
	}
	f.health["10.2.0.1"].Force(false)
	if s := answerSet(t, f, name); len(s) != 2 || s["10.2.0.1"] != 0 {
		t.Fatalf("all down, fail_open: want priority 0 backends, got %v", s)
	}

	f.health["10.3.0.1"].Force(false)
	r := f.exchange(t, newQuery("strict.gslb.example.com.", dns.TypeA), false)
	wantRcode(t, r, dns.RcodeServerFailure, false)
}

func TestWeightsDrainAndMaxAnswers(t *testing.T) {
	f := newFixture(t, testConfig)

	s := answerSet(t, f, "app.gslb.example.com.")
	if ratio := float64(s["10.0.0.1"]) / float64(s["10.0.0.2"]); ratio < 2 || ratio > 4.5 {
		t.Fatalf("weights 3:1, got %v (ratio %.2f)", s, ratio)
	}
	if s := answerSet(t, f, "drained.gslb.example.com."); s["10.4.0.1"] != 0 {
		t.Fatalf("drained backend answered: %v", s)
	}
	for range 50 {
		r := f.exchange(t, newQuery("multi.gslb.example.com.", dns.TypeA), false)
		if len(r.Answer) != 2 || r.Answer[0].(*dns.A).A.Equal(r.Answer[1].(*dns.A).A) {
			t.Fatalf("want 2 distinct answers, got %v", r.Answer)
		}
	}
}

// ecsQuery is an A query carrying an EDNS Client Subnet option.
func ecsQuery(name, cidr string) *dns.Msg {
	p := netip.MustParsePrefix(cidr)
	q := newQuery(name, dns.TypeA)
	q.SetEdns0(1232, false)
	family := uint16(1)
	if p.Addr().Is6() {
		family = 2
	}
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: uint8(p.Bits()), Address: net.IP(p.Addr().AsSlice()),
	})
	return q
}

func ecsOf(t *testing.T, r *dns.Msg) *dns.EDNS0_SUBNET {
	t.Helper()
	if opt := r.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_SUBNET); ok {
				return e
			}
		}
	}
	t.Fatalf("no ECS option in response\n%v", r)
	return nil
}

func TestECSScope(t *testing.T) {
	f := newFixture(t, testConfig)
	// Not client-aware: echoed with scope 0, cacheable for every client.
	e := ecsOf(t, f.exchange(t, ecsQuery("app.gslb.example.com.", "192.0.2.0/24"), false))
	if e.SourceNetmask != 24 || e.SourceScope != 0 || e.Address.String() != "192.0.2.0" {
		t.Fatalf("echo: %+v", e)
	}
	// Client-aware: scope equals the source prefix.
	e = ecsOf(t, f.exchange(t, ecsQuery("geo.gslb.example.com.", "192.0.2.0/24"), false))
	if e.SourceScope != 24 {
		t.Fatalf("scope %d, want 24", e.SourceScope)
	}
	// Address bits beyond the source prefix are a format error. miekg/dns
	// masks on pack, so patch the wire: the packet ends with the ECS option
	// data "source scope c0 00 02"; /22 leaves bit 0x02 set beyond the prefix.
	raw, _ := ecsQuery("app.gslb.example.com.", "192.0.2.0/24").Pack()
	raw[len(raw)-5] = 22
	var r dns.Msg
	// RFC 6891 7: FORMERR keeps the OPT record, but echoes no option.
	if err := r.Unpack(f.w.handle(raw, resolver, false)); err != nil || r.Rcode != dns.RcodeFormatError || r.IsEdns0() == nil || len(r.IsEdns0().Option) != 0 {
		t.Fatalf("want FORMERR with a bare OPT, got err=%v\n%v", err, &r)
	}
}

func TestGeoSteering(t *testing.T) {
	f := newFixture(t, testConfig)
	answers := func(cidr string) map[string]int {
		seen := map[string]int{}
		for range 200 {
			r := f.exchange(t, ecsQuery("geo.gslb.example.com.", cidr), false)
			seen[r.Answer[0].(*dns.A).A.String()]++
		}
		return seen
	}
	if s := answers("192.0.2.0/24"); len(s) != 2 || s["10.6.0.1"] == 0 || s["10.6.0.2"] == 0 {
		t.Fatalf("eu client: want both eu backends, got %v", s)
	}
	if s := answers("198.51.100.0/24"); len(s) != 1 || s["10.7.0.1"] == 0 {
		t.Fatalf("us client: got %v", s)
	}
	if s := answers("203.0.113.0/24"); len(s) != 4 {
		t.Fatalf("unknown region: want every backend, got %v", s)
	}
	// Without ECS the resolver address decides: 198.51.100.7 is in us.
	if r := f.exchange(t, newQuery("geo.gslb.example.com.", dns.TypeA), false); r.Answer[0].(*dns.A).A.String() != "10.7.0.1" {
		t.Fatalf("resolver in us: got %v", r.Answer)
	}
	f.health["10.6.0.1"].Force(false)
	f.health["10.6.0.2"].Force(false)
	if s := answers("192.0.2.0/24"); len(s) != 1 || s["10.7.0.1"] == 0 {
		t.Fatalf("eu down: want its fallback region us only, got %v", s)
	}
	f.health["10.7.0.1"].Force(false)
	if s := answers("192.0.2.0/24"); len(s) != 1 || s["10.8.0.1"] == 0 {
		t.Fatalf("eu and us down: want the remaining backend, got %v", s)
	}
}

func TestUpThreshold(t *testing.T) {
	f := newFixture(t, testConfig)
	f.health["10.10.0.1"].Force(false)
	if s := answerSet(t, f, "thresh.gslb.example.com."); s["10.10.1.1"] != 0 {
		t.Fatalf("2 of 3 up (67%%) passes 0.5: want priority 0 only, got %v", s)
	}
	f.health["10.10.0.2"].Force(false)
	if s := answerSet(t, f, "thresh.gslb.example.com."); len(s) != 1 || s["10.10.1.1"] == 0 {
		t.Fatalf("1 of 3 up (33%%): want the healthier priority 1, got %v", s)
	}
	if s := answerSet(t, f, "nothresh.gslb.example.com."); len(s) != 1 || s["10.10.0.3"] == 0 {
		t.Fatalf("up_threshold 0: want the last priority 0 survivor, got %v", s)
	}
	f.health["10.10.1.1"].Force(false)
	if s := answerSet(t, f, "thresh.gslb.example.com."); len(s) != 1 || s["10.10.0.3"] == 0 {
		t.Fatalf("nothing passes the threshold: want any survivor, got %v", s)
	}
}

func TestAffinity(t *testing.T) {
	f := newFixture(t, testConfig)
	owner := func(cidr string) string {
		first := ""
		for range 20 {
			r := f.exchange(t, ecsQuery("sticky.gslb.example.com.", cidr), false)
			got := r.Answer[0].(*dns.A).A.String()
			if first != "" && got != first {
				t.Fatalf("%s moved from %s to %s with nothing changed", cidr, first, got)
			}
			first = got
		}
		return first
	}
	before := map[string]string{}
	spread := map[string]int{}
	for i := range 256 {
		cidr := fmt.Sprintf("10.%d.%d.0/24", i/16, i%16)
		before[cidr] = owner(cidr)
		spread[before[cidr]]++
	}
	if len(spread) != 4 {
		t.Fatalf("256 networks should spread over 4 backends: %v", spread)
	}
	f.health["10.9.0.1"].Force(false)
	for cidr, was := range before {
		now := owner(cidr)
		if was != "10.9.0.1" && now != was {
			t.Fatalf("%s moved from healthy %s to %s", cidr, was, now)
		}
		if now == "10.9.0.1" {
			t.Fatalf("%s still on the down backend", cidr)
		}
	}
}

func FuzzHandle(f *testing.F) {
	fx := newFixture(f, strings.Replace(testConfig, "    ns: [ns1.example.net, ns2.example.net]\n", `    ns: [ns1.example.net, ns2.example.net]
    error_reports: er.example.net
  - {name: example.net, ns: [ns1.example.net]}
records:
  - {name: _s._tcp.gslb.example.com, type: SRV, data: ["1 1 80 app.gslb.example.com.", "2 1 80 failover.gslb.example.com."]}
  - {name: big.gslb.example.com, type: TXT, data: ["`+strings.Repeat("x", 1900)+`"]}
`, 1))
	for _, q := range []*dns.Msg{
		newQuery("_s._tcp.gslb.example.com.", dns.TypeSRV),
		newQuery("big.gslb.example.com.", dns.TypeTXT),
		newQuery("_er.1.app.gslb.example.com.7._er.er.example.net.", dns.TypeTXT),
		newQuery("app.gslb.example.com.", dns.TypeA),
		newQuery("nope.gslb.example.com.", dns.TypeAAAA),
		newQuery("gslb.example.com.", dns.TypeSOA),
	} {
		q.SetEdns0(1232, true)
		raw, _ := q.Pack()
		f.Add(raw)
	}
	raw, _ := ecsQuery("geo.gslb.example.com.", "2001:db8:e::/48").Pack()
	f.Add(raw)
	raw, _ = withCookie(newQuery("app.gslb.example.com.", dns.TypeA), "0102030405060708").Pack()
	f.Add(raw)
	empty := new(dns.Msg)
	raw, _ = withCookie(empty, "01020304050607080100000000000000aabbccddeeff0011").Pack()
	f.Add(raw)
	f.Fuzz(func(t *testing.T, req []byte) {
		for _, tcp := range []bool{false, true} {
			raw := fx.w.handle(req, resolver, tcp)
			if raw == nil {
				continue
			}
			var r dns.Msg
			if err := r.Unpack(raw); err != nil {
				t.Fatalf("unparsable response %x to %x: %v", raw, req, err)
			}
			if !tcp && len(raw) > 1232 {
				t.Fatalf("UDP response of %d bytes", len(raw))
			}
		}
	})
}

// benchQuery is the OpenGSLB comparison scenario: four weighted IPv4
// backends behind live health statuses, EDNS query. Unlike the OpenGSLB
// measurement, this includes parsing the request and encoding the response.
func benchFixture(b *testing.B) (*fixture, []byte) {
	f := newFixture(b, `
zones: [{name: example.com, ns: [ns1.example.net]}]
checks: {web: {type: tcp, interval: 1s, timeout: 500ms}}
domains:
  - name: app.example.com
    check: web
    backends:
      - {addr: 10.0.0.1, port: 80, weight: 100}
      - {addr: 10.0.0.2, port: 80, weight: 100}
      - {addr: 10.0.0.3, port: 80, weight: 100}
      - {addr: 10.0.0.4, port: 80, weight: 100}
`)
	q := newQuery("app.example.com.", dns.TypeA)
	q.SetEdns0(1232, false)
	raw, _ := q.Pack()
	return f, raw
}

func BenchmarkHandle(b *testing.B) {
	f, req := benchFixture(b)
	b.ReportAllocs()
	for b.Loop() {
		if f.w.handle(req, resolver, false) == nil {
			b.Fatal("no response")
		}
	}
}

func BenchmarkHandleParallel(b *testing.B) {
	f, req := benchFixture(b)
	srv := f.w.srv
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		w := newWorker(srv, srv.newShard()) // one worker per goroutine, as in serveUDP
		for pb.Next() {
			if w.handle(req, resolver, false) == nil {
				b.Fatal("no response")
			}
		}
	})
}

// BenchmarkHandleECSAffinity is the most expensive path: EDNS Client Subnet
// parsing, topology lookup and weighted rendezvous hashing.
func BenchmarkHandleECSAffinity(b *testing.B) {
	f := newFixture(b, testConfig)
	raw, _ := ecsQuery("sticky.gslb.example.com.", "192.0.2.0/24").Pack()
	geo, _ := ecsQuery("geo.gslb.example.com.", "192.0.2.0/24").Pack()
	b.ReportAllocs()
	for b.Loop() {
		if f.w.handle(raw, resolver, false) == nil || f.w.handle(geo, resolver, false) == nil {
			b.Fatal("no response")
		}
	}
}

// BenchmarkHandleQueryLogActive is BenchmarkHandle while a query log reader
// is attached (its filter matches nothing, so the cost measured is the
// recording on the query path, flushed once per 64-query batch as in
// serveUDP).
func BenchmarkHandleQueryLogActive(b *testing.B) {
	f, req := benchFixture(b)
	q, _ := querylog.Parse("rcode == REFUSED")
	sub := f.w.srv.qlog.Subscribe(q, 1)
	defer f.w.srv.qlog.Unsubscribe(sub)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if f.w.handle(req, resolver, false) == nil {
			b.Fatal("no response")
		}
		if i++; i%64 == 0 {
			f.w.flushLog()
		}
	}
}

func cookieOf(r *dns.Msg) string {
	if opt := r.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if c, ok := o.(*dns.EDNS0_COOKIE); ok {
				return c.Cookie
			}
		}
	}
	return ""
}

func withCookie(m *dns.Msg, cookie string) *dns.Msg {
	if m.IsEdns0() == nil {
		m.SetEdns0(1232, false)
	}
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cookie})
	return m
}

// TestCookies follows RFC 7873 section 5.2 and 5.4 with RFC 9018 cookies.
func TestCookies(t *testing.T) {
	f := newFixture(t, testConfig)
	const client = "0102030405060708"

	r := f.exchange(t, withCookie(newQuery("app.gslb.example.com.", dns.TypeA), client), false)
	got := cookieOf(r)
	if len(got) != 48 || got[:16] != client {
		t.Fatalf("client-only cookie: want client + 16-byte server cookie, got %q", got)
	}
	raw, _ := hex.DecodeString(got)
	if ok, _ := validCookie(&testSecret, raw[:8], raw[8:], resolver, uint32(time.Now().Unix())); !ok {
		t.Fatal("issued server cookie does not validate")
	}
	r = f.exchange(t, withCookie(newQuery("app.gslb.example.com.", dns.TypeA), got), false)
	if cookieOf(r) != got || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("valid fresh cookie must be echoed: %q", cookieOf(r))
	}

	bogus := client + "01000000" + "00000000" + "1122334455667788"
	r = f.exchange(t, withCookie(newQuery("app.gslb.example.com.", dns.TypeA), bogus), false)
	if r.Rcode != dns.RcodeSuccess || cookieOf(r) == bogus || len(cookieOf(r)) != 48 {
		t.Fatalf("invalid server cookie: answer normally with a fresh cookie (5.2.4), got %s %q", dns.RcodeToString[r.Rcode], cookieOf(r))
	}

	r = f.exchange(t, withCookie(newQuery("app.gslb.example.com.", dns.TypeA), client+"aa"), false)
	if r.Rcode != dns.RcodeFormatError || r.IsEdns0() == nil || cookieOf(r) != "" {
		t.Fatalf("9-byte COOKIE: want FORMERR with a bare OPT (5.2.2), got %v", r)
	}

	empty := new(dns.Msg)
	empty.Id = 4242
	r = f.exchange(t, withCookie(empty, client), false)
	if r.Rcode != dns.RcodeSuccess || len(r.Question) != 0 || len(cookieOf(r)) != 48 {
		t.Fatalf("QDCOUNT=0 cookie query: want NOERROR, no question, a cookie (5.4), got %v", r)
	}
	empty = new(dns.Msg)
	empty.Id = 4243
	r = f.exchange(t, withCookie(empty, bogus), false)
	if r.Rcode != dns.RcodeBadCookie || len(cookieOf(r)) != 48 {
		t.Fatalf("QDCOUNT=0 with an invalid server cookie: want BADCOOKIE (5.4), got %v", r)
	}
}

func optionOf[T dns.EDNS0](r *dns.Msg) (T, bool) {
	var zero T
	if opt := r.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if v, ok := o.(T); ok {
				return v, true
			}
		}
	}
	return zero, false
}

// TestEDE checks RFC 8914 info-codes on the responses that get one.
func TestEDE(t *testing.T) {
	f := newFixture(t, testConfig)
	f.health["10.3.0.1"].Force(false)
	edns := func(m *dns.Msg) *dns.Msg { m.SetEdns0(1232, false); return m }
	chaos := edns(newQuery("app.gslb.example.com.", dns.TypeTXT))
	chaos.Question[0].Qclass = dns.ClassCHAOS
	notify := edns(newQuery("gslb.example.com.", dns.TypeSOA))
	notify.Opcode = dns.OpcodeNotify
	for _, tc := range []struct {
		name  string
		q     *dns.Msg
		rcode int
		code  uint16
		text  string
	}{
		{"outside zones", edns(newQuery("example.org.", dns.TypeA)), dns.RcodeRefused, 20, ""},
		{"zone transfer", edns(newQuery("gslb.example.com.", dns.TypeAXFR)), dns.RcodeRefused, 21, ""},
		{"CHAOS class", chaos, dns.RcodeRefused, 21, ""},
		{"NOTIFY opcode", notify, dns.RcodeNotImplemented, 21, ""},
		{"no healthy backend", edns(newQuery("strict.gslb.example.com.", dns.TypeA)), dns.RcodeServerFailure, 0, "no healthy backend"},
		{"NXNAME meta-type (RFC 9824)", edns(newQuery("app.gslb.example.com.", 128)), dns.RcodeFormatError, 30, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.exchange(t, tc.q, true)
			e, ok := optionOf[*dns.EDNS0_EDE](r)
			if r.Rcode != tc.rcode || !ok || e.InfoCode != tc.code || e.ExtraText != tc.text {
				t.Fatalf("want %s with EDE %d %q, got %s %+v", dns.RcodeToString[tc.rcode], tc.code, tc.text, dns.RcodeToString[r.Rcode], e)
			}
		})
	}
	if _, ok := optionOf[*dns.EDNS0_EDE](f.exchange(t, newQuery("example.org.", dns.TypeA), false)); ok {
		t.Fatal("EDE without EDNS in the query")
	}
}

// TestNSIDAndKeepalive: NSID only when asked (RFC 5001 2.2); the TCP idle
// timeout signalled over TCP only (RFC 7828 3.3).
func TestNSIDAndKeepalive(t *testing.T) {
	f := newFixture(t, "dns: {nsid: pop-ams-1}\n"+testConfig)
	q := newQuery("app.gslb.example.com.", dns.TypeA)
	q.SetEdns0(1232, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID}, &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE})
	r := f.exchange(t, q, true)
	n, ok := optionOf[*dns.EDNS0_NSID](r)
	k, kok := optionOf[*dns.EDNS0_TCP_KEEPALIVE](r)
	if !ok || n.Nsid != hex.EncodeToString([]byte("pop-ams-1")) || !kok || k.Timeout != 10 {
		t.Fatalf("NSID %+v keepalive %+v", n, k)
	}
	r = f.exchange(t, q, false)
	if _, kok := optionOf[*dns.EDNS0_TCP_KEEPALIVE](r); kok {
		t.Fatal("edns-tcp-keepalive over UDP")
	}
	if _, ok := optionOf[*dns.EDNS0_NSID](f.exchange(t, withCookie(newQuery("app.gslb.example.com.", dns.TypeA), "0102030405060708"), false)); ok {
		t.Fatal("NSID sent without being asked")
	}
}

// TestRateLimitInResponder: RRL drops and slips spoofable UDP responses;
// TCP and clients with a valid cookie are exempt; a client-cookie-only
// client is slipped with BADCOOKIE so it can earn exemption.
func TestRateLimitInResponder(t *testing.T) {
	f := newFixture(t, testConfig)
	f.w.srv.rrl = rrl.New(rrl.Config{PerSecond: 5, Window: 2 * time.Second, Slip: 2, V4Bits: 24, V6Bits: 56, Entries: 256, Seed: maphash.MakeSeed()})
	raw, _ := newQuery("app.gslb.example.com.", dns.TypeA).Pack()
	var ok, tc, dropped int
	for range 100 {
		resp := f.w.handle(raw, resolver, false)
		if resp == nil {
			dropped++
			continue
		}
		var r dns.Msg
		if err := r.Unpack(resp); err != nil {
			t.Fatal(err)
		}
		if r.Truncated {
			if len(r.Answer) != 0 || len(r.Question) != 1 {
				t.Fatalf("slip must be a bare truncated response: %v", &r)
			}
			tc++
		} else {
			ok++
		}
	}
	if ok < 5 || ok > 7 || tc == 0 || dropped == 0 {
		t.Fatalf("100 identical queries at 5/s: ok=%d tc=%d dropped=%d", ok, tc, dropped)
	}
	if r := f.exchange(t, newQuery("app.gslb.example.com.", dns.TypeA), true); r.Truncated || len(r.Answer) != 1 {
		t.Fatalf("TCP must never be limited: %v", r)
	}
	// A valid server cookie proves the source address: never limited.
	first := f.exchange(t, withCookie(newQuery("other.gslb.example.com.", dns.TypeA), "0102030405060708"), true)
	cookie := cookieOf(first)
	for range 50 {
		if r := f.exchange(t, withCookie(newQuery("app.gslb.example.com.", dns.TypeA), cookie), false); r.Truncated || len(r.Answer) != 1 {
			t.Fatalf("valid cookie limited: %v", r)
		}
	}
	// Client cookie only: the slip is BADCOOKIE with a fresh cookie.
	var badcookie int
	cq, _ := withCookie(newQuery("app.gslb.example.com.", dns.TypeA), "1111111111111111").Pack()
	for range 50 {
		if resp := f.w.handle(cq, resolver, false); resp != nil {
			var r dns.Msg
			_ = r.Unpack(resp)
			if r.Rcode == dns.RcodeBadCookie && len(cookieOf(&r)) == 48 {
				badcookie++
			}
		}
	}
	if badcookie == 0 {
		t.Fatal("client-cookie-only slips should be BADCOOKIE with a server cookie")
	}
}
