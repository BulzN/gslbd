package e2e

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/geoip/geoiptest"
)

// TestSteeringGeoIP steers by a GeoIP database written with MaxMind's own
// writer: countries and continents in MaxMind's record shape, a network
// whose record names a region itself (what a database built from RTT
// measurements would hold), configured prefixes winning over the database,
// unknown networks getting every backend, a database update applied on
// SIGHUP, gslbd -check reporting coverage and a country code the database
// does not use, and gslbd -geoip naming the region of one address.
func TestSteeringGeoIP(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "geo.mmdb")
	maxmind := func(country, continent string) map[string]any {
		return map[string]any{"country": map[string]any{"iso_code": country}, "continent": map[string]any{"code": continent}}
	}
	write := func(recs map[string]map[string]any) {
		if err := geoiptest.Write(db, recs); err != nil {
			t.Fatal(err)
		}
	}
	write(map[string]map[string]any{
		"192.0.2.0/24":    maxmind("DE", "EU"),
		"198.51.100.0/24": maxmind("CA", "NA"),
		"203.0.113.0/24":  {"region": "us"}, // from measurements, say
		"100.64.0.0/10":   maxmind("JP", "AS"),
	})
	eu, us, other := newBackend(t, "127.0.0.91"), newBackend(t, "127.0.0.92"), newBackend(t, "127.0.0.93")
	cfg := zone + fastCheck + fmt.Sprintf(`geoip: {database: %q}
topology:
  eu: {countries: [de, FR], fallback: [us]}
  us: {continents: [NA], networks: [192.0.2.128/25]}
  uk: {countries: [UK]}
domains:
  - name: geo.gslb.test
    check: web
    backends: [%s, %s, %s]
`, db, eu.yaml("region: eu"), us.yaml("region: us"), other.yaml(""))

	// -check loads the database as a reload would.
	path := filepath.Join(dir, "check.yaml")
	writeFile(t, path, listenSection("127.0.0.1:0", "127.0.0.1:0")+cfg)
	out, err := exec.Command(gslbdBin, "-check", "-config", path).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "1 networks in region eu") || !strings.Contains(string(out), "2 networks in region us") ||
		!strings.Contains(string(out), "warning: geoip "+db+": no network of region uk") {
		t.Fatalf("-check: %v\n%s", err, out)
	}

	// -geoip gives, per address, the region the queries below are steered to.
	for addr, want := range map[string]string{
		"192.0.2.1":          "192.0.2.1: region eu (matched by geoip), then us, every backend\n",
		"192.0.2.129":        "192.0.2.129: region us (matched by networks), then every backend\n",
		"::ffff:203.0.113.9": "::ffff:203.0.113.9: region us (matched by geoip), then every backend\n",
		"100.64.1.1":         "100.64.1.1: no region, every backend\n",
		"2001:db8::1":        "2001:db8::1: no region, every backend\n",
	} {
		if out, err := exec.Command(gslbdBin, "-geoip", addr, "-config", path).Output(); err != nil || string(out) != want {
			t.Errorf("-geoip %s: %v %q, want %q", addr, err, out, want)
		}
	}
	if out, err := exec.Command(gslbdBin, "-geoip", "eu", "-config", path).CombinedOutput(); err == nil {
		t.Errorf("-geoip eu was accepted: %s", out)
	}

	d := startDaemon(t, cfg)
	geo := func(cidr string) func() *dns.Msg {
		return func() *dns.Msg { return withECS(q("geo.gslb.test", dns.TypeA), cidr) }
	}
	d.waitAnswers(5*time.Second, geo("192.0.2.0/25"), eu.IP)                                                     // DE, by country
	d.waitAnswers(time.Second, geo("192.0.2.128/25"), us.IP)                                                     // a configured prefix wins over DE
	d.waitAnswers(time.Second, geo("198.51.100.0/24"), us.IP)                                                    // CA, by continent NA
	d.waitAnswers(time.Second, geo("203.0.113.0/24"), us.IP)                                                     // the record names the region
	d.waitAnswers(time.Second, geo("100.64.1.0/24"), eu.IP, us.IP, other.IP)                                     // JP: no region, every backend
	d.waitAnswers(time.Second, geo("2001:db8::/56"), eu.IP, us.IP, other.IP)                                     // not in the database
	d.waitAnswers(time.Second, func() *dns.Msg { return q("geo.gslb.test", dns.TypeA) }, eu.IP, us.IP, other.IP) // the resolver, 127.0.0.1

	// The database changes: 198.51.100.0/24 moves to FR. A SIGHUP with the
	// same configuration file picks it up.
	write(map[string]map[string]any{
		"192.0.2.0/24":    maxmind("DE", "EU"),
		"198.51.100.0/24": maxmind("FR", "EU"),
	})
	d.signal(syscall.SIGHUP)
	d.waitAnswers(5*time.Second, geo("198.51.100.0/24"), eu.IP)
	d.waitAnswers(time.Second, geo("203.0.113.0/24"), eu.IP, us.IP, other.IP)
}
