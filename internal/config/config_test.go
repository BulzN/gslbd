package config

import (
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

const minimal = `
zones: [{name: Example.COM., ns: [ns1.example.net]}]
domains:
  - name: App.Example.com
    backends: [{addr: 192.0.2.1}]
`

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	d := c.Domains[0]
	if d.Name != "app.example.com" || d.TTL != 30 || d.MaxAnswers != 1 || d.OnAllDown != "fail_open" || *d.Backends[0].Weight != 1 || *d.UpThreshold != 0.5 {
		t.Fatalf("domain defaults: %+v", d)
	}
	z := c.Zones[0]
	if z.Name != "example.com" || z.Hostmaster != "hostmaster.example.com" || z.Minimum != 60 {
		t.Fatalf("zone defaults: %+v", z)
	}
	if c.DNS.MaxUDPSize != 1232 || c.Health.StartupWait.D() != 5*time.Second || c.Listen.DNS[0] != ":53" {
		t.Fatalf("global defaults: %+v %+v %+v", c.DNS, c.Health, c.Listen)
	}
}

func TestValidation(t *testing.T) {
	for _, tc := range []struct{ name, doc, want string }{
		{"unknown key", minimal + "dsn: {}\n", "dsn: field not allowed"},
		{"outside zone", strings.Replace(minimal, "App.Example.com", "app.example.org", 1), "not inside any configured zone"},
		{"bad ip", strings.Replace(minimal, "192.0.2.1", "192.0.2.300", 1), "does not satisfy net.IP"},
		{"ttl msb set (RFC 2181 8)", strings.Replace(minimal, "    backends:", "    ttl: 2147483648\n    backends:", 1), "ttl: invalid value 2147483648"},
		{"bad cidr", minimal + "topology: {eu: {networks: [192.0.2.0/33]}}\n", "does not satisfy net.IPCIDR"},
		{"bad duration", minimal + "checks: {web: {type: tcp, interval: 5 seconds}}\n", "interval: invalid value"},
		{"unknown check", strings.Replace(minimal, "    backends:", "    check: web\n    backends:", 1), `check "web": not defined`},
		{"port needed", strings.Replace(minimal, "    backends:", "    check: web\n    backends:", 1) + "checks: {web: {type: tcp}}\n", "port is required"},
		{"timeout >= interval", minimal + "checks: {web: {type: tcp, interval: 1s, timeout: 1s}}\n", "timeout"},
		{"unknown region", strings.Replace(minimal, "{addr: 192.0.2.1}", "{addr: 192.0.2.1, region: mars}", 1), `region "mars" is not in topology`},
		{"host bits", minimal + "topology: {eu: {networks: [192.0.2.1/24]}}\n", "host bits set"},
		{"overlap", minimal + "topology: {eu: {networks: [192.0.2.0/24]}, us: {networks: [192.0.2.0/24]}}\n", "is in both"},
		{"bad fallback", minimal + "topology: {eu: {networks: [192.0.2.0/24], fallback: [mars]}}\n", `fallback "mars" is not a region`},
		{"self fallback", minimal + "topology: {eu: {networks: [192.0.2.0/24], fallback: [eu]}}\n", "listed twice or is the region itself"},
		{"threshold range", strings.Replace(minimal, "    backends:", "    up_threshold: 1.5\n    backends:", 1), "up_threshold"},
		{"cookie secret", minimal + "dns: {cookie_secret: abc}\n", "cookie_secret"},
		{"previous cookie without current", minimal + "dns: {cookie_secret_previous: 00112233445566778899aabbccddeeff}\n", "cookie_secret_previous"},
		{"peer url", minimal + "health: {peers: [\"10.0.0.2:9353\"]}\n", "peers"},
		{"udp size above RFC 9715", minimal + "dns: {max_udp_size: 1500}\n", "max_udp_size"},
		{"udp size without cookie too small", minimal + "dns: {max_udp_size_without_cookie: 64}\n", "max_udp_size_without_cookie"},
		{"udp size without cookie above max_udp_size", minimal + "dns: {max_udp_size_without_cookie: 1300}\n", "128 to max_udp_size, 1232"},
		{"udp size without cookie off", minimal + "dns: {max_udp_size_without_cookie: 0}\n", ""},
		{"udp size without cookie is fine", minimal + "dns: {max_udp_size_without_cookie: 256}\n", ""},
		{"empty cookie secret is fine", minimal + "dns: {cookie_secret: \"\"}\n", ""},
		{"fast_interval above interval", minimal + "checks: {web: {type: tcp, port: 80, interval: 1s, timeout: 500ms, fast_interval: 2s}}\n", "fast_interval"},
		{"fast_interval is fine", minimal + "checks: {web: {type: tcp, port: 80, interval: 5s, timeout: 1s, fast_interval: 1s}}\n", ""},
		{"expect_body on tcp is a banner check", minimal + "checks: {web: {type: tcp, port: 25, expect_body: \"220 \"}}\n", ""},
		{"udp send and expect", minimal + "checks: {web: {type: udp, port: 1812, send: ping, expect_body: pong}}\n", ""},
		{"send on http", minimal + "checks: {web: {type: http, port: 80, send: ping}}\n", "send"},
		{"dns check", minimal + "checks: {web: {type: dns, query: health.example.com, qtype: aaaa, expect_body: \"2001:db8::1\"}}\n", ""},
		{"dns without query", minimal + "checks: {web: {type: dns}}\n", "query"},
		{"query on tcp", minimal + "checks: {web: {type: tcp, port: 80, query: health.example.com}}\n", "query"},
		{"unknown qtype", minimal + "checks: {web: {type: dns, query: health.example.com, qtype: NOPE}}\n", "qtype"},
		{"bad query name", minimal + "checks: {web: {type: dns, query: \"a..b\"}}\n", "query"},
		{"empty expect_body", minimal + "checks: {web: {type: http, port: 80, expect_body: \"\"}}\n", "expect_body"},
		{"expect_body on http is fine", minimal + "checks: {web: {type: http, port: 80, expect_body: ready}}\n", ""},
		{"unknown detector", minimal + "checks: {web: {type: tcp, port: 80, detector: ewma}}\n", "detector"},
		{"cusum with fall", minimal + "checks: {web: {type: tcp, port: 80, detector: cusum, fall: 3}}\n", "fall belongs"},
		{"loss fields without cusum", minimal + "checks: {web: {type: tcp, port: 80, failed_loss: 0.3}}\n", "belong to detector: cusum"},
		{"healthy loss above failed loss", minimal + "checks: {web: {type: tcp, port: 80, detector: cusum, healthy_loss: 0.3, failed_loss: 0.2}}\n", "healthy_loss"},
		{"false downs asked too often", minimal + "checks: {web: {type: tcp, port: 80, interval: 5s, detector: cusum, false_down_every: 20s}}\n", "false_down_every"},
		{"cusum is fine", minimal + "checks: {web: {type: tcp, port: 80, detector: cusum}}\n", ""},
		{"duplicate backend", strings.Replace(minimal, "[{addr: 192.0.2.1}]", "[{addr: 192.0.2.1}, {addr: 192.0.2.1}]", 1), "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// A CUE configuration can generate many similar domains from data.
const cueConfig = `
_pops: [{name: "eu", ip: "192.0.2.10"}, {name: "us", ip: "198.51.100.10"}]
zones: [{name: "gslb.example.com", ns: ["ns1.example.net", "ns2.example.net"]}]
checks: web: {type: "http", path: "/healthz", interval: "2s", timeout: "1s"}
domains: [for app in ["api", "www", "img"] {
	name:  "\(app).gslb.example.com"
	check: "web"
	backends: [for p in _pops {addr: p.ip, port: 443, region: p.name}]
}]
topology: {
	eu: networks: ["10.10.0.0/16"]
	us: networks: ["10.20.0.0/16"]
}
`

func TestLoadCUE(t *testing.T) {
	path := t.TempDir() + "/gslb.cue"
	if err := os.WriteFile(path, []byte(cueConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Domains) != 3 || c.Domains[1].Name != "www.gslb.example.com" || c.Domains[2].Backends[1].Region != "us" || c.Domains[0].MaxAnswers != 1 {
		t.Fatalf("CUE config: %+v", c.Domains)
	}
	bad := strings.Replace(cueConfig, `port: 443`, `port: 70000`, 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "port") || !strings.Contains(err.Error(), "gslb.cue:") {
		t.Fatalf("want a schema error with position, got %v", err)
	}
}

// TestExamples keeps the shipped examples valid: both go through the
// embedded schema and the Go checks, as gslbd -check would.
func TestExamples(t *testing.T) {
	for _, p := range []string{"../../examples/gslb.yaml", "../../examples/gslb.cue"} {
		c, err := Load(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if len(c.Domains) == 0 {
			t.Fatalf("%s: no domains", p)
		}
		if adv := c.Advice(); len(adv) > 0 {
			t.Errorf("%s: the example gets advice: %q", p, adv)
		}
	}
}

// With fast_interval the worst case from failure to a verdict is one normal
// gap, then fall-1 fast ones. Without it nothing changes.
func TestCheckMathFastInterval(t *testing.T) {
	base := Check{Interval: Duration(5 * time.Second), Timeout: Duration(time.Second), Rise: 2, Fall: 3}
	slow := base.Math(0.01)
	fast := base
	fast.FastInterval = Duration(time.Second)
	f := fast.Math(0.01)

	iv, fiv, to := 5500*time.Millisecond, 1100*time.Millisecond, time.Second
	if want := iv + to + 2*(fiv+to); f.DetectWorst != want {
		t.Errorf("fast detect = %v, want %v", f.DetectWorst, want)
	}
	if want := to + iv + fiv + 2*to; f.RecoverWorst != want {
		t.Errorf("fast recover = %v, want %v", f.RecoverWorst, want)
	}
	if want := 3 * (iv + to); slow.DetectWorst != want {
		t.Errorf("normal detect = %v, want %v", slow.DetectWorst, want)
	}
	if f.DetectWorst >= slow.DetectWorst || f.RecoverWorst >= slow.RecoverWorst {
		t.Errorf("fast_interval did not shorten detection: %+v vs %+v", f, slow)
	}
	if f.FalseDownProb != slow.FalseDownProb {
		t.Errorf("fast_interval changed the false-down probability: %v vs %v", f.FalseDownProb, slow.FalseDownProb)
	}
}

func TestNameServerAdvice(t *testing.T) {
	c, err := Parse([]byte(`
zones:
  - {name: example.com, ns: [ns1.example.com, ns2.example.com, ns3.example.com, ns.example.net]}
domains:
  - {name: ns1.example.com, backends: [{addr: 192.0.2.1}, {addr: "2001:db8::1"}]}
  - {name: ns2.example.com, backends: [{addr: 192.0.2.2}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	adv := c.Advice()
	if len(adv) != 2 || !strings.Contains(adv[0], "ns2.example.com has addresses of one family") || !strings.Contains(adv[1], "ns3.example.com lies in a zone served here") {
		t.Fatalf("advice: %q", adv)
	}
}

// Nodes that answer the same have the same digest, whatever else differs.
func TestDigest(t *testing.T) {
	digest := func(doc string) string {
		c, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return c.Digest()
	}
	base := minimal + "topology: {eu: {networks: [192.0.2.0/24]}, us: {networks: [198.51.100.0/24]}}\n"
	want := digest(base)
	for name, doc := range map[string]string{
		"listen": base + "listen: {admin: \"127.0.0.1:1\"}\n", "peers": base + "health: {peers: [\"http://192.0.2.9:1\"]}\n",
	} {
		if got := digest(doc); got != want {
			t.Errorf("%s changes the digest", name)
		}
	}
	for name, doc := range map[string]string{
		"backend": strings.Replace(base, "192.0.2.1}", "192.0.2.7}", 1),
		"region":  strings.Replace(base, "198.51.100.0/24", "203.0.113.0/24", 1),
		"record":  base + "records: [{name: x.gslb.example.com, type: TXT, data: [x]}]\n",
	} {
		if doc == base || digest(doc) == want {
			t.Errorf("%s does not change the digest", name)
		}
	}
}

func TestClientVisibleAndAdvice(t *testing.T) {
	c, err := Parse([]byte(`
zones: [{name: example.com, ns: [ns1.example.net]}]
checks: {web: {type: tcp, port: 80, interval: 5s, timeout: 1s, rise: 2, fall: 3}}
domains:
  - {name: a.example.com, ttl: 30, check: web, rampup: 120s, backends: [{addr: 192.0.2.1}]}
  - {name: b.example.com, ttl: 30, check: web, rampup: 45s, backends: [{addr: 192.0.2.2}]}
  - {name: c.example.com, ttl: 30, backends: [{addr: 192.0.2.3}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	m := c.Checks["web"].Math(0.01)
	gone, back, ok := c.ClientVisible(&c.Domains[0], 0.01)
	if !ok || gone != m.DetectWorst+30*time.Second || back != m.RecoverWorst+120*time.Second+30*time.Second {
		t.Errorf("a: gone %v back %v ok %v", gone, back, ok)
	}
	if _, _, ok := c.ClientVisible(&c.Domains[2], 0.01); ok {
		t.Error("a domain without a check has no failure time")
	}
	adv := c.Advice()
	if len(adv) != 1 || !strings.Contains(adv[0], "b.example.com") || !strings.Contains(adv[0], "1m30s") {
		t.Errorf("advice = %q, want one warning, for b (45s is under three 30s TTLs)", adv)
	}
}

func TestCusumDefaultsAndMath(t *testing.T) {
	c, err := Parse([]byte(minimal + "checks: {gray: {type: tcp, port: 80, interval: 2s, timeout: 1s, detector: cusum}, plain: {type: tcp, port: 80, interval: 2s, timeout: 1s}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	g, p := c.Checks["gray"], c.Checks["plain"]
	if g.HealthyLoss != 0.01 || g.FailedLoss != 0.25 || g.FalseDownEvery.D() != 24*time.Hour {
		t.Errorf("cusum defaults: %+v", g)
	}
	// Nine lucky probes in a row, 0.75^9 = 7.5%, the first count under one in ten.
	if g.Rise != 9 || p.Rise != 2 || p.Detector != "consecutive" {
		t.Errorf("rise: gray %d plain %d, detector %q", g.Rise, p.Rise, p.Detector)
	}
	if g.Cusum.Succ != 4 || g.Cusum.H < 100 || g.Cusum.Fail < 40 {
		t.Errorf("cusum %+v", g.Cusum)
	}

	// Independent loss: the consecutive detector keeps the closed form.
	m := p.Math(0.01)
	if want := (p.Interval.D().Seconds() + 0.01*p.Timeout.D().Seconds()) * ((1e6-1)/0.99 + (math.Pow(0.99, -2)-1)/0.01); math.Abs(m.FalseDownMTBF.Seconds()-want) > 1 {
		t.Errorf("consecutive T_MR %v, closed form %.0f s", m.FalseDownMTBF, want)
	}
	// Bursts of 3 keep a healthy backend down for 4.02 probes, 2.01 of them
	// lost, and each lost one takes its timeout.
	if r := p.Bursts(0.01, 3)[1]; math.Abs(r.Lasts.Seconds()-10.04) > 0.01 {
		t.Errorf("bursts of 3: down for %v, want 10.04s", r.Lasts)
	}
	// Bursts: the first row is the independent one, the rest are far worse.
	rows := p.Bursts(0.01, 3, 10)
	if len(rows) != 3 || rows[0].Between != m.FalseDownMTBF {
		t.Fatalf("rows %+v, T_MR %v", rows, m.FalseDownMTBF)
	}
	for _, r := range rows[1:] {
		if r.Between > m.FalseDownMTBF/100 {
			t.Errorf("burst %v: %v between false downs is not far below the independent %v", r.Burst, r.Between, m.FalseDownMTBF)
		}
	}
	// Partial failure: the cusum finds it and stops serving it, the counter does not.
	gc, gp := g.Gray(0.25)[0], p.Gray(0.25)[0]
	if gc.Served > 0.5 || gp.Served < 0.9 {
		t.Errorf("served at 25%% loss: cusum %.2f, consecutive %.2f", gc.Served, gp.Served)
	}
	// A dead backend takes about as many probes under both.
	if d := g.Math(0.01).DetectWorst; d > 2*p.Math(0.01).DetectWorst {
		t.Errorf("cusum dead detection %v against %v", d, p.Math(0.01).DetectWorst)
	}
}
