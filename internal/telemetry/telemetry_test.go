package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// referenceIndex is the spec's logarithm method, valid away from bucket
// boundaries: ceil(log2(v) * 2^scale) - 1.
func referenceIndex(v float64) int {
	return int(math.Ceil(math.Log2(v)*(1<<Scale))) - 1
}

func TestBucketIndex(t *testing.T) {
	// Exact powers of two are upper-inclusive boundaries.
	for _, tc := range []struct {
		v    float64
		want int
	}{{1, -1}, {2, 7}, {0.5, -9}, {1024, 79}} {
		if got := bucketIndex(tc.v); got != tc.want {
			t.Errorf("bucketIndex(%v) = %d, want %d", tc.v, got, tc.want)
		}
	}
	// Sub-boundaries: 2^(j/8) is the upper edge of bucket j-1.
	for j := 1; j < 8; j++ {
		if got := bucketIndex(math.Exp2(float64(j) / 8)); got != j-1 {
			t.Errorf("bucketIndex(2^(%d/8)) = %d, want %d", j, got, j-1)
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 200000 {
		v := math.Exp2(r.Float64()*60 - 30)
		x := math.Log2(v) * (1 << Scale)
		if math.Abs(x-math.Round(x)) < 1e-9 {
			continue // on a boundary, where float logs are not exact
		}
		if got, want := bucketIndex(v), referenceIndex(v); got != want {
			t.Fatalf("bucketIndex(%v) = %d, reference %d", v, got, want)
		}
	}
}

func TestHistogramRecordAndQuantile(t *testing.T) {
	var h Histogram
	s1, s2 := h.Shard(), h.Shard()
	for i := 1; i <= 1000; i++ {
		s := s1
		if i%2 == 0 {
			s = s2
		}
		s.Record(time.Duration(i) * time.Millisecond)
	}
	s1.Record(0)
	p := h.Point()
	var inBuckets uint64
	for _, c := range p.Buckets {
		inBuckets += c
	}
	if p.Count != 1001 || p.Zero != 1 || inBuckets != 1000 {
		t.Fatalf("count %d zero %d buckets %d", p.Count, p.Zero, inBuckets)
	}
	if math.Abs(p.Sum-500.5) > 1e-6 {
		t.Fatalf("sum %v, want 500.5", p.Sum)
	}
	for _, tc := range []struct{ q, want float64 }{{0.5, 0.5}, {0.99, 0.99}} {
		if got := p.Quantile(tc.q); math.Abs(got-tc.want)/tc.want > 0.1 {
			t.Errorf("p%v = %v, want %v within one bucket (~9%%)", tc.q*100, got, tc.want)
		}
	}
	if a := testing.AllocsPerRun(1000, func() { s1.Record(1234 * time.Microsecond) }); a != 0 {
		t.Fatalf("Record allocates %v times", a)
	}
}

func BenchmarkHistogramRecord(b *testing.B) {
	var h Histogram
	s := h.Shard()
	d := 1234 * time.Microsecond
	b.ReportAllocs()
	for b.Loop() {
		s.Record(d)
	}
}

func sampleMetrics() []Metric {
	var h Histogram
	sh := h.Shard()
	for i := 1; i < 100; i++ {
		sh.Record(time.Duration(i) * time.Microsecond)
	}
	return []Metric{
		{Name: "gslb.dns.queries", Unit: "{query}", Help: "Queries.", Kind: Sum, Points: []Point{
			{Attrs: []Attr{{"dns.rcode", "NOERROR"}, {"network.transport", "udp"}}, Value: 1 << 40},
		}},
		{Name: "gslb.backends", Unit: "{backend}", Kind: Gauge, Points: []Point{{Attrs: []Attr{{"state", "up"}}, Value: 3}}},
		{Name: "gslb.health.check.duration", Unit: "s", Kind: ExpHistogram, Points: []Point{{Hist: h.Point()}}},
	}
}

// TestOTLPEncodingIsValid decodes our JSON with the official OTLP protobuf
// definitions in strict mode: an unknown field, a wrong type or a bad enum
// fails the test.
func TestOTLPEncodingIsValid(t *testing.T) {
	body, err := EncodeOTLP(sampleMetrics(), []Attr{{"service.name", "gslbd"}}, time.Unix(100, 0), time.Unix(200, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateOTLP(body); err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
}

func TestPrometheusNames(t *testing.T) {
	var b bytes.Buffer
	WritePrometheus(&b, sampleMetrics())
	out := b.String()
	for _, want := range []string{
		`gslb_dns_queries_total{dns_rcode="NOERROR",network_transport="udp"} 1099511627776`,
		`gslb_backends{state="up"} 3`,
		"gslb_health_check_duration_seconds_count 99",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// What OpenMetrics 1.0 has and the older format does not: the family name of a
// counter, units, escaped help texts and the end mark.
func TestOpenMetrics(t *testing.T) {
	ms := sampleMetrics()
	ms[0].Help = "a \"quoted\" text"
	var b bytes.Buffer
	WriteOpenMetrics(&b, ms)
	out := b.String()
	for _, want := range []string{
		"# TYPE gslb_dns_queries counter\n",
		"# HELP gslb_dns_queries a \\\"quoted\\\" text\n",
		`gslb_dns_queries_total{dns_rcode="NOERROR",network_transport="udp"} 1099511627776`,
		"# TYPE gslb_health_check_duration_seconds summary\n# UNIT gslb_health_check_duration_seconds seconds\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "\n# EOF\n") {
		t.Errorf("no end mark:\n%s", out)
	}
}

func TestLogHandler(t *testing.T) {
	var b bytes.Buffer
	log := slog.New(NewLogHandler(&b, slog.LevelInfo, []Attr{{"service.name", "gslbd"}}))
	log.With("component", "health").WithGroup("target").Warn("health \"changed\"\n",
		"addr", "192.0.2.1:80", "up", false, "latency", 1500*time.Microsecond, "err", errors.New("boom"))
	log.Debug("hidden")
	var rec map[string]any
	if err := json.Unmarshal(b.Bytes(), &rec); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, b.String())
	}
	attrs, _ := rec["Attributes"].(map[string]any)
	res, _ := rec["Resource"].(map[string]any)
	if rec["SeverityText"] != "WARN" || rec["SeverityNumber"] != 13.0 || rec["Body"] != "health \"changed\"\n" ||
		res["service.name"] != "gslbd" || attrs["component"] != "health" || attrs["target.addr"] != "192.0.2.1:80" ||
		attrs["target.up"] != false || attrs["target.err"] != "boom" || attrs["target.latency"] != "1.5ms" {
		t.Fatalf("record: %v", rec)
	}
	if _, err := time.Parse(time.RFC3339, "2006-01-02T15:04:05Z"); err != nil || rec["Timestamp"] == "" {
		t.Fatal("no timestamp")
	}
}
