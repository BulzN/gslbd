package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	colmetricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricpb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// otlpReceiver is a minimal OTLP/HTTP collector: it strictly decodes every
// metrics request with the official protobuf definitions.
type otlpReceiver struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []*colmetricpb.ExportMetricsServiceRequest
	errs []string
}

func newOTLPReceiver(t *testing.T) *otlpReceiver {
	r := &otlpReceiver{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var m colmetricpb.ExportMetricsServiceRequest
		err := protojson.Unmarshal(body, &m)
		r.mu.Lock()
		defer r.mu.Unlock()
		if req.URL.Path != "/v1/metrics" || req.Header.Get("Content-Type") != "application/json" || err != nil {
			r.errs = append(r.errs, fmt.Sprintf("%s %s: %v", req.URL.Path, req.Header.Get("Content-Type"), err))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.reqs = append(r.reqs, &m)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *otlpReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func (r *otlpReceiver) last() *colmetricpb.ExportMetricsServiceRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reqs[len(r.reqs)-1]
}

// metricsByName indexes one export.
func metricsByName(req *colmetricpb.ExportMetricsServiceRequest) (map[string]*metricpb.Metric, int) {
	out := map[string]*metricpb.Metric{}
	series := 0
	for _, m := range req.GetResourceMetrics()[0].GetScopeMetrics()[0].GetMetrics() {
		out[m.GetName()] = m
		series += len(m.GetSum().GetDataPoints()) + len(m.GetGauge().GetDataPoints()) + len(m.GetExponentialHistogram().GetDataPoints())
	}
	return out, series
}

func sumOf(m *metricpb.Metric) int64 {
	var n int64
	for _, p := range m.GetSum().GetDataPoints() {
		n += p.GetAsInt()
	}
	return n
}

// TestTelemetry checks OTLP export against the official protobufs, fixed
// cardinality with 300 domains, the final flush on shutdown, and that every
// log line is an OpenTelemetry log record.
func TestTelemetry(t *testing.T) {
	rcv := newOTLPReceiver(t)
	b := newBackend(t, "127.0.0.71")
	var cfg strings.Builder
	cfg.WriteString(zone + fastCheck)
	fmt.Fprintf(&cfg, "telemetry: {otlp_endpoint: %q, export_interval: 1s}\ndomains:\n", rcv.srv.URL)
	fmt.Fprintf(&cfg, "  - name: app.gslb.test\n    check: web\n    backends: [%s]\n", b.yaml(""))
	for i := range 300 {
		fmt.Fprintf(&cfg, "  - name: d%d.gslb.test\n    backends: [{addr: 192.0.2.1}, {addr: 192.0.2.2}]\n", i)
	}
	d := startDaemon(t, cfg.String())

	sent := 0
	for i := range 50 {
		d.query("udp", q(fmt.Sprintf("d%d.gslb.test", i), dns.TypeA))
		d.query("tcp", q("nope.gslb.test", dns.TypeA))
		sent += 2
	}
	eventually(t, 10*time.Second, "two OTLP exports", func() error {
		if n := rcv.count(); n < 2 {
			return fmt.Errorf("%d exports", n)
		}
		return nil
	})
	ms, series := metricsByName(rcv.last())
	for _, name := range []string{
		"gslb.dns.queries", "gslb.dns.dropped", "gslb.dns.truncated", "gslb.dns.no_backend",
		"gslb.health.checks", "gslb.health.check.duration", "gslb.health.targets",
		"gslb.backends", "gslb.domains", "gslb.config.generation", "gslb.config.reloads", "gslb.config.info",
		"go.memory.used", "go.goroutine.count", "go.memory.allocations",
	} {
		if ms[name] == nil {
			t.Errorf("metric %s missing", name)
		}
	}
	if series > 80 {
		t.Fatalf("%d series with 301 domains: cardinality must not grow with configuration", series)
	}
	if got := sumOf(ms["gslb.dns.queries"]); got < int64(sent) {
		t.Fatalf("gslb.dns.queries = %d, sent %d", got, sent)
	}
	if h := ms["gslb.health.check.duration"].GetExponentialHistogram().GetDataPoints()[0]; h.GetCount() == 0 || h.GetScale() != 3 {
		t.Fatalf("health check duration histogram: %v", h)
	}
	res := rcv.last().GetResourceMetrics()[0].GetResource().GetAttributes()
	if len(res) == 0 || res[0].GetKey() != "service.name" || res[0].GetValue().GetStringValue() != "gslbd" {
		t.Fatalf("resource: %v", res)
	}
	resp, err := http.Get("http://" + d.Admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	prom, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	promSeries := 0
	for _, l := range strings.Split(string(prom), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			promSeries++
		}
	}
	if promSeries > 80 {
		t.Fatalf("%d Prometheus series with 301 domains", promSeries)
	}
	t.Logf("with 301 domains: %d OTLP series, %d Prometheus samples", series, promSeries)

	before := rcv.count()
	d.stop(5 * time.Second)
	if rcv.count() <= before {
		t.Fatal("no final OTLP flush on shutdown")
	}
	rcv.mu.Lock()
	if len(rcv.errs) > 0 {
		t.Fatalf("invalid OTLP requests: %v", rcv.errs)
	}
	rcv.mu.Unlock()

	f, err := os.Open(d.logs.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lines := 0
	for sc.Scan() {
		var rec struct {
			Timestamp      string
			SeverityText   string
			SeverityNumber int
			Body           string
			Resource       map[string]string
			Attributes     map[string]any
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil || rec.Timestamp == "" || rec.Body == "" ||
			rec.SeverityNumber < 1 || rec.Resource["service.name"] != "gslbd" || rec.Attributes == nil {
			t.Fatalf("log line is not an OpenTelemetry record (%v): %s", err, sc.Text())
		}
		lines++
	}
	if lines < 3 {
		t.Fatalf("only %d log lines", lines)
	}
}

// TestLiveness: /healthz answers through the DNS data path (it sends a real
// query to every bound address), not just from the HTTP server.
func TestLiveness(t *testing.T) {
	d := startDaemon(t, staticConfig())
	before := d.metric(`gslb_dns_queries_total{dns_rcode="NOERROR",network_transport="udp"}`)
	resp, err := http.Get("http://" + d.Admin + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz %d", resp.StatusCode)
	}
	if after := d.metric(`gslb_dns_queries_total{dns_rcode="NOERROR",network_transport="udp"}`); after != before+1 {
		t.Fatalf("/healthz did not query the DNS server: %v -> %v", before, after)
	}
	d.stop(5 * time.Second)
}

// TestOpenMetrics: a scraper that asks for OpenMetrics gets it, others get the
// Prometheus text format, with the same samples.
func TestOpenMetrics(t *testing.T) {
	d := startDaemon(t, zone+"domains: [{name: a.gslb.test, backends: [{addr: 192.0.2.1}]}]\n")
	get := func(accept string) (ctype, body string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+d.Admin+"/metrics", nil)
		req.Header.Set("Accept", accept)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.Header.Get("Content-Type"), string(raw)
	}
	names := func(body string) (out []string) {
		for line := range strings.SplitSeq(body, "\n") {
			if line != "" && line[0] != '#' {
				out = append(out, line[:strings.LastIndexByte(line, ' ')])
			}
		}
		return out
	}
	// What Prometheus 3 sends.
	ctype, open := get("application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.6,application/openmetrics-text;version=0.0.1;q=0.5,text/plain;version=0.0.4;q=0.3,*/*;q=0.2")
	if !strings.HasPrefix(ctype, "application/openmetrics-text; version=1.0.0") || !strings.HasSuffix(open, "\n# EOF\n") {
		t.Fatalf("%s:\n%s", ctype, open)
	}
	ctype, classic := get("*/*")
	if !strings.HasPrefix(ctype, "text/plain; version=0.0.4") || strings.Contains(classic, "# EOF") {
		t.Fatalf("%s:\n%s", ctype, classic)
	}
	if a, b := names(open), names(classic); len(a) < 40 || !slices.Equal(a, b) {
		t.Fatalf("the formats carry different samples:\n%v\n%v", a, b)
	}
	if out := os.Getenv("GSLBD_OPENMETRICS_OUT"); out != "" { // for a check with another parser
		if err := os.WriteFile(out, []byte(open), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckMath: gslbd -check states what a health check means in time and
// in false alarms.
func TestCheckMath(t *testing.T) {
	cfg := t.TempDir() + "/c.yaml"
	if err := os.WriteFile(cfg, []byte(zone+"checks: {web: {type: tcp, interval: 1s, timeout: 500ms, rise: 2, fall: 3}}\ndomains: [{name: a.gslb.test, ttl: 20, rampup: 30s, check: web, backends: [{addr: 192.0.2.1, port: 80}]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(gslbdBin, "-check", "-config", cfg).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	// T_D = 3 x (1.1 s + 0.5 s); recovery 0.5 s + 2 x (1.1 s + 0.5 s); 0.01^3
	// per probe; (0.01^-3 - 1)/0.99 + (0.99^-2 - 1)/0.01 = 1010103 probes
	// between false downs, of 1 s and, for the 1% that are lost, 0.5 s more.
	// Clients: 4.8 s + ttl 20 s = 24.8 s until a dead backend is out of every
	// cache, and 3.7 s + rampup 30 s + ttl 20 s = 53.7 s until a recovered one
	// has its full share. The ramp is under three TTLs, so it is a warning.
	for _, want := range []string{"check web:", "down within 4.8s", "up within 3.7s", "p=1e-06 per probe", "once every 281h59m",
		"a dead backend for up to 24.8s", "full share after up to 53.7s",
		"in bursts, a pause or a route flap that outlasts one probe", "(consecutive detector): a backend that is neither healthy nor dead", "is served 9", "WARNING: domain a.gslb.test: rampup 30s is under three TTLs (20s)", "configuration ok"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// TestRampupAndWarmup: a recovered backend's share of the answers grows
// linearly over rampup instead of jumping to full, whatever its weight
// (weight 9 against weight 1 here, where scaling the weight by the elapsed
// fraction would give it 78% a third of the way in, not 30%). Warmup sends
// its share of answers to the standby priority.
func TestRampupAndWarmup(t *testing.T) {
	a, bk := newBackend(t, "127.0.0.81"), newBackend(t, "127.0.0.82")
	p, s := newBackend(t, "127.0.0.83"), newBackend(t, "127.0.0.84")
	d := startDaemon(t, zone+fastCheck+fmt.Sprintf(`domains:
  - name: ramp.gslb.test
    check: web
    rampup: 3s
    backends: [%s, %s]
  - name: warm.gslb.test
    check: web
    warmup: 0.2
    backends: [%s, %s]
`, a.yaml("weight: 1"), bk.yaml("weight: 9"), p.yaml("priority: 0"), s.yaml("priority: 1")))

	born := time.Now()
	warm := d.answerSet(2000, func() *dns.Msg { return q("warm.gslb.test", dns.TypeA) })
	if share := float64(warm[s.IP]) / 2000; share < 0.15 || share > 0.25 {
		t.Fatalf("warmup 0.2: standby share %.3f (%v)", share, warm)
	}

	ramp := func() *dns.Msg { return q("ramp.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, ramp, a.IP, bk.IP)
	// Every backend ramps after a start. Let the first one settle, so the
	// recovering one below is the only one ramping.
	time.Sleep(max(0, 3300*time.Millisecond-time.Since(born)))
	bk.setStatus(http.StatusServiceUnavailable)
	d.waitAnswers(5*time.Second, ramp, a.IP)
	bk.setStatus(http.StatusOK)
	d.waitUp(5*time.Second, true, bk.IP) // rampup starts now
	start := time.Now()
	early := d.answerSet(400, ramp)[bk.IP]
	time.Sleep(max(0, 1200*time.Millisecond-time.Since(start)))
	mid := d.answerSet(300, ramp)[bk.IP]                        // about 40 to 60% of the way through rampup
	time.Sleep(max(0, 3300*time.Millisecond-time.Since(start))) // past rampup
	late := d.answerSet(400, ramp)[bk.IP]
	t.Logf("weight 9 of 10, share of answers: first ~0.3s of rampup %.1f%%, middle %.1f%%, after rampup %.1f%%", float64(early)/4, float64(mid)/3, float64(late)/4)
	if early > 100 {
		t.Fatalf("rampup: early %d/400, want a small share", early)
	}
	if share := float64(mid) / 300; share < 0.2 || share > 0.65 {
		t.Fatalf("rampup: middle share %.2f, want about 0.9 x 0.5 = 0.45 (0.78+ if only the weight were scaled)", share)
	}
	if late < 320 || late > 395 {
		t.Fatalf("rampup: late %d/400, want about 360", late)
	}
	d.stop(5 * time.Second)
}
