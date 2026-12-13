package config

import (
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
		{"udp size above RFC 9715", minimal + "dns: {max_udp_size: 1500}\n", "max_udp_size"},
		{"empty cookie secret is fine", minimal + "dns: {cookie_secret: \"\"}\n", ""},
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
	}
}
