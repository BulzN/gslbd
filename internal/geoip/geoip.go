// Package geoip turns an MMDB database (MaxMind GeoIP2/GeoLite2, IPinfo, or
// one an operator builds from their own measurements) into a range table
// from address to region, built once per load and looked up with a binary
// search on the query path.
//
// Three record shapes are read, whichever the database has:
//   - MaxMind: country.iso_code (else registered_country.iso_code) and
//     continent.code;
//   - IPinfo: country_code or a two-letter country, continent_code or a
//     two-letter continent;
//   - your own: region, the name of a topology region, for example from
//     RTT measurements per resolver network written with mmdbwriter.
package geoip

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Record is what a database says about one network.
type Record struct {
	Region    string // a topology region named by the database itself
	Country   string // ISO 3166-1 alpha-2, upper case
	Continent string // AF, AN, AS, EU, NA, OC, SA
}

// Table maps addresses to region ids. The zero Table maps nothing.
type Table struct {
	v4 []range4 // sorted by start; region 0 is a gap
	v6 []range6
	// Networks is how many networks of the database mapped to a region, by
	// region id, and Ranges how many ranges they all merged into.
	Networks map[uint16]int
	Ranges   int
}

type range4 struct {
	start  uint32
	region uint16
}

type range6 struct {
	hi, lo uint64
	region uint16
}

// Lookup returns the region id of a, 0 when the database maps it nowhere.
func (t *Table) Lookup(a netip.Addr) uint16 {
	if a.Is4() {
		k := binary.BigEndian.Uint32(a.AsSlice())
		i, found := slices.BinarySearchFunc(t.v4, k, func(r range4, k uint32) int { return cmp.Compare(r.start, k) })
		if !found {
			i--
		}
		if i < 0 {
			return 0
		}
		return t.v4[i].region
	}
	b := a.As16()
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	i, found := slices.BinarySearchFunc(t.v6, [2]uint64{hi, lo}, func(r range6, k [2]uint64) int {
		if c := cmp.Compare(r.hi, k[0]); c != 0 {
			return c
		}
		return cmp.Compare(r.lo, k[1])
	})
	if !found {
		i--
	}
	if i < 0 {
		return 0
	}
	return t.v6[i].region
}

// cache keeps the last table, so a configuration reload with the same
// database and mapping does not read the file again, and retained
// generations share one table.
var cache struct {
	sync.Mutex
	file    string
	size    int64
	mtime   time.Time
	mapping string
	t       *Table
}

// Load reads file and maps each network with region, which returns 0 for
// networks of no interest. mapping identifies region's behaviour for the
// cache: two calls with the same file (same size and modification time) and
// mapping share a table.
func Load(file, mapping string, region func(Record) uint16) (*Table, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	cache.Lock()
	defer cache.Unlock()
	if cache.t != nil && cache.file == file && cache.size == st.Size() && cache.mtime.Equal(st.ModTime()) && cache.mapping == mapping {
		return cache.t, nil
	}
	t, err := load(file, region)
	if err != nil {
		return nil, err
	}
	cache.file, cache.size, cache.mtime, cache.mapping, cache.t = file, st.Size(), st.ModTime(), mapping, t
	return t, nil
}

type span struct {
	start, end netip.Addr
	region     uint16
}

func load(file string, region func(Record) uint16) (*Table, error) {
	db, err := maxminddb.Open(file)
	if err != nil {
		return nil, fmt.Errorf("geoip %s: %w", file, err)
	}
	defer func() { _ = db.Close() }()
	byOffset := map[uintptr]uint16{} // records are shared by many networks: decode each once
	var v4, v6 []span
	t := &Table{Networks: map[uint16]int{}}
	for res := range db.Networks() {
		if err := res.Err(); err != nil {
			return nil, fmt.Errorf("geoip %s: %w", file, err)
		}
		id, ok := byOffset[res.Offset()]
		if !ok {
			var raw map[string]any
			if err := res.Decode(&raw); err != nil {
				return nil, fmt.Errorf("geoip %s: %s: %w", file, res.Prefix(), err)
			}
			id = region(recordOf(raw))
			byOffset[res.Offset()] = id
		}
		if id == 0 {
			continue
		}
		t.Networks[id]++
		p := res.Prefix().Masked()
		s := span{start: p.Addr(), end: lastAddr(p), region: id}
		if p.Addr().Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	for _, s := range merge(v4) {
		t.v4 = append(t.v4, range4{start: binary.BigEndian.Uint32(s.start.AsSlice()), region: s.region})
	}
	for _, s := range merge(v6) {
		b := s.start.As16()
		t.v6 = append(t.v6, range6{hi: binary.BigEndian.Uint64(b[:8]), lo: binary.BigEndian.Uint64(b[8:]), region: s.region})
	}
	t.Ranges = len(t.v4) + len(t.v6)
	return t, nil
}

// merge sorts spans and returns them as a gapless run of starts: adjacent
// spans of one region become one, and a gap becomes a span of region 0.
// MMDB networks never overlap, so sorting by start is enough.
func merge(spans []span) []span {
	slices.SortFunc(spans, func(a, b span) int { return a.start.Compare(b.start) })
	var out []span
	for _, s := range spans {
		if n := len(out); n > 0 {
			last := &out[n-1]
			if next := last.end.Next(); next == s.start {
				if last.region == s.region {
					last.end = s.end
					continue
				}
			} else if next.IsValid() && next.Less(s.start) {
				out = append(out, span{start: next, end: s.start.Prev(), region: 0})
			}
		}
		out = append(out, s)
	}
	// After the last span: nothing.
	if n := len(out); n > 0 {
		if next := out[n-1].end.Next(); next.IsValid() {
			out = append(out, span{start: next, end: next, region: 0})
		}
	}
	return out
}

// lastAddr is the highest address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// recordOf reads the three record shapes described in the package comment.
func recordOf(raw map[string]any) Record {
	var r Record
	r.Region, _ = raw["region"].(string)
	r.Country = code(raw, "country", "iso_code", "country_code")
	if r.Country == "" {
		r.Country = code(raw, "registered_country", "iso_code", "")
	}
	r.Continent = code(raw, "continent", "code", "continent_code")
	r.Country, r.Continent = strings.ToUpper(r.Country), strings.ToUpper(r.Continent)
	return r
}

// code returns raw[key][sub] for a MaxMind record, raw[key] when that is a
// two-letter string (IPinfo's free databases), else raw[flat] (IPinfo Lite).
func code(raw map[string]any, key, sub, flat string) string {
	switch v := raw[key].(type) {
	case map[string]any:
		if s, ok := v[sub].(string); ok {
			return s
		}
	case string:
		if len(v) == 2 {
			return v
		}
	}
	s, _ := raw[flat].(string)
	return s
}
