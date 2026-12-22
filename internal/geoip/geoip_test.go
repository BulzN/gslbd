package geoip

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/BulzN/gslbd/internal/geoip/geoiptest"
)

func maxmind(country, continent string) map[string]any {
	return map[string]any{"country": map[string]any{"iso_code": country}, "continent": map[string]any{"code": continent}}
}

func TestLoadAndLookup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "test.mmdb")
	err := geoiptest.Write(file, map[string]map[string]any{
		"192.0.2.0/25":    maxmind("DE", "EU"),
		"192.0.2.128/25":  maxmind("FR", "EU"), // adjacent, same region: merges
		"198.51.100.0/24": {"registered_country": map[string]any{"iso_code": "US"}, "continent": map[string]any{"code": "NA"}},
		"203.0.113.0/24":  {"country_code": "jp", "continent_code": "AS"}, // IPinfo Lite, lower case
		"2001:db8::/32":   {"country": "BR", "continent": "SA"},           // IPinfo country database
		"2001:db9::/32":   {"region": "measured"},                         // an operator's own database
		"10.0.0.0/8":      maxmind("AQ", "AN"),                            // mapped nowhere
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]uint16{"eu": 1, "us": 2, "asia": 3, "latam": 4, "measured": 5}
	var seen []Record
	tbl, err := Load(file, "v1", func(r Record) uint16 {
		seen = append(seen, r)
		if id, ok := ids[r.Region]; ok {
			return id
		}
		switch {
		case r.Country == "US":
			return ids["us"]
		case r.Continent == "EU":
			return ids["eu"]
		case r.Country == "JP":
			return ids["asia"]
		case r.Continent == "SA":
			return ids["latam"]
		}
		return 0
	})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]uint16{
		"192.0.2.0": 1, "192.0.2.200": 1, "192.0.2.255": 1,
		"198.51.100.7": 2, "203.0.113.1": 3,
		"2001:db8::1": 4, "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff": 4, "2001:db9::53": 5,
		"192.0.1.255": 0, "192.0.3.0": 0, "10.1.2.3": 0, "255.255.255.255": 0, "0.0.0.0": 0,
		"2001:dba::": 0, "::1": 0, "ffff::1": 0,
	} {
		if got := tbl.Lookup(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: region %d, want %d", addr, got, want)
		}
	}
	if tbl.Networks[1] != 2 || tbl.Networks[5] != 1 || len(tbl.v4) != 6 { // eu, gap, us, gap, asia, end
		t.Errorf("networks %d, v4 ranges %+v", tbl.Networks, tbl.v4)
	}
	// Each distinct record is decoded once, however many networks share it.
	if len(seen) > 7 {
		t.Errorf("%d records decoded for 7 distinct ones", len(seen))
	}
	// Same file and mapping: the cached table.
	again, err := Load(file, "v1", func(Record) uint16 { t.Fatal("decoded again"); return 0 })
	if err != nil || again != tbl {
		t.Fatalf("cache missed: %v", err)
	}
	if other, _ := Load(file, "v2", func(Record) uint16 { return 0 }); other == tbl || other.Lookup(netip.MustParseAddr("192.0.2.1")) != 0 {
		t.Fatal("another mapping got the cached table")
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.mmdb"), "", func(Record) uint16 { return 1 }); err == nil {
		t.Fatal("missing file accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad.mmdb")
	if err := geoiptest.Write(bad, nil); err != nil {
		t.Fatal(err)
	}
	// An empty database is valid and maps nothing.
	tbl, err := Load(bad, "", func(Record) uint16 { return 1 })
	if err != nil || tbl.Lookup(netip.MustParseAddr("192.0.2.1")) != 0 {
		t.Fatalf("empty database: %v", err)
	}
}

func BenchmarkLookup(b *testing.B) {
	file := filepath.Join(b.TempDir(), "bench.mmdb")
	recs := map[string]map[string]any{}
	countries := []string{"DE", "FR", "US", "JP", "BR"}
	for i := range 1 << 16 { // 65536 /24s with alternating countries
		recs[netip.AddrFrom4([4]byte{byte(1 + i>>8), byte(i), 0, 0}).String()+"/24"] = maxmind(countries[i%len(countries)], "EU")
	}
	if err := geoiptest.Write(file, recs); err != nil {
		b.Fatal(err)
	}
	tbl, err := Load(file, "bench", func(r Record) uint16 { return uint16(r.Country[0]) })
	if err != nil {
		b.Fatal(err)
	}
	a := netip.MustParseAddr("100.200.0.1")
	b.ReportAllocs()
	for b.Loop() {
		tbl.Lookup(a)
	}
}
