package config

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Record is one RRset of ordinary DNS data: what clients of a steered name
// look up besides its addresses. SRV and NAPTR find a service (RFC 2782, RFC
// 3403, and with them the node selection of 3GPP TS 29.303), HTTPS and SVCB
// say how to connect (RFC 9460), CAA says who may issue certificates.
//
// A record that points at a steered domain follows its health: it is left
// out of the answer while that domain has no backend that is up, unless that
// would leave nothing to answer.
type Record struct {
	Name string   `yaml:"name"`
	Type string   `yaml:"type"` // a mnemonic, or TYPE123 (RFC 3597)
	TTL  uint32   `yaml:"ttl"`  // default 30, as for domains
	Data []string `yaml:"data"` // zone file format, names in full, one entry a record

	Code    uint16   `yaml:"-"` // parsed from Type
	RData   [][]byte `yaml:"-"` // Data in wire format, names uncompressed (RFC 3597 4)
	Targets []string `yaml:"-"` // the host each entry points at, "" for none
}

// maxRRset bounds the records of one RRset in the answer: the RDATA and 12
// octets of header each. With the question, three signatures and every EDNS
// option it stays inside the server's response buffer.
const maxRRset = 2048

// MaxRecords is the most entries one RRset may have: the server keeps which
// of them to answer with in 64 bits.
const MaxRecords = 64

// elsewhere names the types that records cannot carry, and what to use.
var elsewhere = map[uint16]string{
	dns.TypeA: "use a domain", dns.TypeAAAA: "use a domain",
	dns.TypeNS: "set zones.ns, delegations are not supported", dns.TypeSOA: "set it on the zone",
	dns.TypeCNAME: "not supported, use a domain, or HTTPS in alias mode", dns.TypeDNAME: "not supported",
	dns.TypeDS:    "delegations are not supported",
	dns.TypeRRSIG: "gslbd signs the zone", dns.TypeSIG: "gslbd signs the zone",
	dns.TypeNSEC: "gslbd signs the zone", dns.TypeNXT: "gslbd signs the zone",
	dns.TypeNSEC3: "gslbd signs with NSEC", dns.TypeNSEC3PARAM: "gslbd signs with NSEC",
	dns.TypeDNSKEY: "set zones.dnssec.keys", dns.TypeCDS: "set zones.dnssec.keys", dns.TypeCDNSKEY: "set zones.dnssec.keys",
	dns.TypeCSYNC: "set zones.dnssec.csync", dns.TypeZONEMD: "gslbd does not transfer zones",
	dns.TypeOPT: "not zone data", dns.TypeNone: "not zone data", dns.TypeReserved: "not zone data",
}

func (r *Record) parse() error {
	name := strings.ToUpper(r.Type)
	code, ok := dns.StringToType[name]
	if !ok {
		n, err := strconv.ParseUint(strings.TrimPrefix(name, "TYPE"), 10, 16)
		if err != nil || !strings.HasPrefix(name, "TYPE") {
			return fmt.Errorf("type %q: not a DNS record type (write TYPE and its number for one gslbd does not know)", r.Type)
		}
		code = uint16(n)
	}
	if why, no := elsewhere[code]; no {
		return fmt.Errorf("type %s: %s", name, why)
	}
	if code >= 128 && code <= 255 {
		return fmt.Errorf("type %s: a query type, not data (RFC 6895 3.1)", name)
	}
	r.Code = code
	if len(r.Data) == 0 || len(r.Data) > MaxRecords {
		return fmt.Errorf("data: %d entries, need 1..%d", len(r.Data), MaxRecords)
	}
	size := 0
	for _, text := range r.Data {
		rd, target, err := r.entry(name, text)
		if err != nil {
			return fmt.Errorf("data %q: %w", text, err)
		}
		if slices.ContainsFunc(r.RData, func(b []byte) bool { return bytes.Equal(b, rd) }) {
			return fmt.Errorf("data %q: the same record twice (RFC 2181 5)", text)
		}
		r.RData, r.Targets = append(r.RData, rd), append(r.Targets, target)
		size += 12 + len(rd)
	}
	if size > maxRRset {
		return fmt.Errorf("data: %d octets in the answer, at most %d", size, maxRRset)
	}
	return nil
}

// entry encodes one record and names the host it points at.
func (r *Record) entry(typ, text string) (rd []byte, target string, err error) {
	if strings.ContainsAny(text, "\r\n") {
		return nil, "", errors.New("one record an entry")
	}
	rr, err := dns.NewRR(fmt.Sprintf("%s. %d IN %s %s", r.Name, r.TTL, typ, text))
	if err != nil {
		return nil, "", err
	}
	if rr == nil || rr.Header().Rrtype != r.Code {
		return nil, "", errors.New("no record data")
	}
	switch x := rr.(type) {
	case *dns.SRV:
		target = x.Target
	case *dns.MX:
		target = x.Mx
	case *dns.NAPTR:
		if x.Regexp != "" && x.Replacement != "." {
			return nil, "", errors.New("has a regexp and a replacement, only one of them may be set (RFC 3403 4.1)")
		}
		target = x.Replacement
	case *dns.SVCB:
		target, err = r.service(x)
	case *dns.HTTPS:
		target, err = r.service(&x.SVCB)
	}
	if err != nil {
		return nil, "", err
	}
	buf := make([]byte, 1<<16)
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return nil, "", err
	}
	return bytes.Clone(buf[len(r.Name)+2+10 : off]), canonical(target), nil
}

// service checks what RFC 9460 asks of whoever publishes an SVCB or HTTPS
// record and a zone file parser does not look at.
func (r *Record) service(x *dns.SVCB) (target string, err error) {
	params := map[dns.SVCBKey]dns.SVCBKeyValue{}
	for _, kv := range x.Value {
		params[kv.Key()] = kv
	}
	if x.Priority == 0 {
		switch {
		case len(r.Data) > 1:
			return "", errors.New("priority 0 is alias mode, which takes a single record (RFC 9460 2.4.2)")
		case len(params) > 0:
			return "", errors.New("priority 0 is alias mode, where parameters are ignored (RFC 9460 2.4.2)")
		case canonical(x.Target) == r.Name:
			return "", errors.New("an alias of itself")
		}
		return x.Target, nil
	}
	if m, ok := params[dns.SVCB_MANDATORY].(*dns.SVCBMandatory); ok {
		for _, k := range m.Code {
			if _, ok := params[k]; !ok || k == dns.SVCB_MANDATORY {
				return "", fmt.Errorf("mandatory lists %s, which is not set (RFC 9460 8)", k)
			}
		}
	}
	if _, ok := params[dns.SVCB_NO_DEFAULT_ALPN]; ok && params[dns.SVCB_ALPN] == nil {
		return "", errors.New("no-default-alpn needs alpn (RFC 9460 7.1.1)")
	}
	if x.Target == "." {
		return r.Name, nil // the owner itself (RFC 9460 2.5.2)
	}
	return x.Target, nil
}

// hinted reports whether an SVCB or HTTPS entry carries addresses.
func hinted(rd []byte) bool {
	off := 2
	for off < len(rd) && rd[off] != 0 {
		off += 1 + int(rd[off])
	}
	for off++; off+4 <= len(rd); off += 4 + int(rd[off+2])<<8 + int(rd[off+3]) {
		if k := dns.SVCBKey(uint16(rd[off])<<8 | uint16(rd[off+1])); k == dns.SVCB_IPV4HINT || k == dns.SVCB_IPV6HINT {
			return true
		}
	}
	return false
}

// validateRecords parses the records and checks what they point at.
// domains holds the names of the domains.
func (c *Config) validateRecords(domains map[string]bool, fail func(string, ...any)) {
	type key struct {
		name string
		code uint16
	}
	seen, owners := map[key]bool{}, map[string]bool{}
	for i := range c.Records {
		r := &c.Records[i]
		if err := ValidName(r.Name); err != nil {
			fail("record %q: %v", r.Name, err)
			continue
		}
		if c.ZoneOf(r.Name) == "" {
			fail("record %q: not inside any configured zone", r.Name)
		}
		if err := r.parse(); err != nil {
			fail("record %s %s: %v", r.Name, r.Type, err)
			continue
		}
		if k := (key{r.Name, r.Code}); seen[k] {
			fail("record %s %s: listed twice, put every entry under one data list", r.Name, r.Type)
		} else {
			seen[k] = true
		}
		owners[r.Name] = true
	}
	for i := range c.Records {
		r := &c.Records[i]
		for j, t := range r.Targets {
			switch {
			case t == "":
			case domains[t]:
				if (r.Code == dns.TypeSVCB || r.Code == dns.TypeHTTPS) && hinted(r.RData[j]) {
					fail("record %s %s: ipv4hint and ipv6hint would send clients past the steering of %s", r.Name, r.Type, t)
				}
			case !owners[t] && c.ZoneOf(t) != "":
				fail("record %s %s: points at %s, which is in a zone served here and does not exist", r.Name, r.Type, t)
			}
		}
	}
}

// validateErrorReports checks the agent domains of RFC 9567.
func (c *Config) validateErrorReports(domains map[string]bool, fail func(string, ...any)) {
	for _, z := range c.Zones {
		agent := z.ErrorReports
		if agent == "" {
			continue
		}
		if err := ValidName(agent); err != nil {
			fail("zone %q: error_reports %q: %v", z.Name, agent, err)
			continue
		}
		if agent == z.Name || strings.HasSuffix(agent, "."+z.Name) {
			fail("zone %q: error_reports %q: must not lie in the zone it reports on (RFC 9567 8.1)", z.Name, agent)
		}
		for _, host := range c.Zones {
			// A signed agent zone would need a signature for every report, and
			// its NSEC records would let resolvers answer reports themselves.
			if host.Name == c.ZoneOf(agent) && host.DNSSEC != nil {
				fail("zone %q: error_reports %q: must lie in an unsigned zone (RFC 9567 8.2)", z.Name, agent)
			}
		}
		if domains[agent] {
			fail("zone %q: error_reports %q: is a domain", z.Name, agent)
		}
	}
}
