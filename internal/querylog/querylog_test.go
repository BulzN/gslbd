package querylog

import (
	"net/netip"
	"strings"
	"testing"
)

func sample() Record {
	return Record{
		Time: 1700000000123456789, TCP: false, Rcode: 3, Qtype: 28, EDNS: true, Cookie: true, Answers: 0,
		Client: netip.MustParseAddr("192.0.2.7"), ECS: netip.MustParsePrefix("10.1.2.0/24"),
		QnameWire: []byte("\x03api\x04gslb\x04test\x00"),
	}
}

func TestRoundTrip(t *testing.T) {
	in := sample()
	in.Answer, in.Answers, in.Rcode = netip.MustParseAddr("2001:db8::1"), 1, 0
	buf := Append(nil, &in)
	var out Record
	if n := decode(buf, &out); n != len(buf) {
		t.Fatalf("decoded %d of %d bytes", n, len(buf))
	}
	if out.Time != in.Time || out.Client != in.Client || out.ECS != in.ECS || out.Answer != in.Answer ||
		out.Qtype != 28 || !out.EDNS || !out.Cookie || out.TCP || out.Qname() != "api.gslb.test." {
		t.Fatalf("round trip: %+v", out)
	}
	if !strings.Contains(string(out.JSON()), `"qname":"api.gslb.test.","qtype":"AAAA","rcode":"NOERROR","answers":1,"answer":"2001:db8::1","ecs":"10.1.2.0/24"`) {
		t.Fatalf("json: %s", out.JSON())
	}
	dst := make([]byte, 0, BatchCap)
	if a := testing.AllocsPerRun(100, func() { dst = Append(dst[:0], &in) }); a != 0 {
		t.Fatalf("Append allocates %v times", a)
	}
}

// Raw messages ride after the name, and a record without them decodes with
// none, so two records in one batch never bleed into each other.
func TestRoundTripRaw(t *testing.T) {
	a, b := sample(), sample()
	a.Query, a.Response, a.ClientPort = []byte("query bytes"), []byte("a longer response"), 53124
	buf := Append(nil, &a)
	buf = Append(buf, &b)
	big := sample()
	big.Query, big.Response = make([]byte, MaxMessage+1), []byte("r")
	buf = Append(buf, &big)
	var out Record
	n := decode(buf, &out)
	if n != Size(&a) || string(out.Query) != "query bytes" || string(out.Response) != "a longer response" || out.ClientPort != 53124 || out.Qname() != "api.gslb.test." {
		t.Fatalf("raw record: n=%d %q %q %s", n, out.Query, out.Response, out.Qname())
	}
	buf = buf[n:]
	n = decode(buf, &out)
	if out.Query != nil || out.Response != nil || out.Qname() != "api.gslb.test." {
		t.Fatalf("plain record after a raw one: %q %q", out.Query, out.Response)
	}
	if decode(buf[n:], &out); out.Query != nil || out.Qname() != "api.gslb.test." {
		t.Fatal("an oversized message was kept, or broke the record")
	}
	if MaxRawRecord > BatchCap {
		t.Fatal("the largest raw record does not fit an empty batch")
	}
}

func TestQueries(t *testing.T) {
	r := sample()
	for _, tc := range []struct {
		q    string
		want bool
	}{
		{"", true},
		{"rcode == NXDOMAIN", true},
		{"rcode == 3", true},
		{"rcode != NXDOMAIN", false},
		{"qtype == AAAA and transport eq udp", true},
		{"qname ~ \"^api\\.\" and not tc", true},
		{"qname eq api.gslb.test", true},
		{"qname ne 'api.gslb.test.'", false},
		{"client in 192.0.2.0/24", true},
		{"client == 192.0.2.8", false},
		{"ecs in 10.0.0.0/8", true},
		{"ecs in 10.1.2.0/25", false}, // the client network is wider than the filter
		{"answer", false},
		{"edns and cookie and answers == 0", true},
		{"answers > 0 or (rcode >= 3 and qtype == 28)", true},
		{"not (ecs or answer)", false},
		{"transport ~ tcp", false},
	} {
		q, err := Parse(tc.q)
		if err != nil {
			t.Fatalf("%q: %v", tc.q, err)
		}
		if got := q.Match(&r); got != tc.want {
			t.Errorf("%q = %v, want %v", tc.q, got, tc.want)
		}
	}
	for _, tc := range []struct{ q, want string }{
		{"bogus == 1", `column 1: unknown field "bogus"`},
		{"rcode == NOPE", "not a number or a known name"},
		{"rcode ==", "expected an operand"},
		{"qname", "needs an operator"},
		{"(rcode == 0", "missing )"},
		{"client ~ x", "applies to qname and transport only"},
		{"qname ~ '('", "regexp"},
		{"rcode == 0 junk", `column 12: unexpected "junk"`},
	} {
		if _, err := Parse(tc.q); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.q, err, tc.want)
		}
	}
}

func TestHubFanOutAndBackpressure(t *testing.T) {
	h := NewHub()
	defer h.Close()
	if h.Active() {
		t.Fatal("active without readers")
	}
	q, _ := Parse("rcode == NXDOMAIN")
	s := h.Subscribe(q, 1)
	if !h.Active() {
		t.Fatal("inactive with a reader")
	}
	b := h.Buffer()
	r := sample()
	for range 10 {
		*b = Append(*b, &r)
	}
	r.Rcode = 0
	*b = Append(*b, &r)
	h.Submit(b)
	line := <-s.Lines()
	if !strings.Contains(string(line), `"rcode":"NXDOMAIN"`) {
		t.Fatalf("line: %s", line)
	}
	h.Unsubscribe(s)
	if h.Active() {
		t.Fatal("still active after the last reader left")
	}
}
