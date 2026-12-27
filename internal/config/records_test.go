package config

import (
	"encoding/hex"
	"strings"
	"testing"
)

const recordsBase = `
zones:
  - {name: gslb.example.com, ns: [ns1.example.net]}
domains:
  - {name: app.gslb.example.com, backends: [{addr: 192.0.2.1}]}
records:
`

func TestRecords(t *testing.T) {
	c, err := Parse([]byte(recordsBase + `
  - {name: App.GSLB.example.com., type: https, ttl: 60, data: ['1 . alpn="h2,h3"']}
  - {name: _sip._tcp.gslb.example.com, type: SRV, data: ["10 50 5060 App.gslb.example.com."]}
  - {name: x.gslb.example.com, type: TYPE731, data: ['\# 3 abcdef']}
  - {name: gslb.example.com, type: CAA, data: ['0 issue "ca.example.net"']}
`))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		name, rdata, target string
		code                uint16
		ttl                 uint32
	}{
		// RFC 9460 2.2: priority 1, the root name, key 1 (alpn) with 6 octets.
		{"app.gslb.example.com", "0001" + "00" + "0001" + "0006" + "026832" + "026833", "app.gslb.example.com", 65, 60},
		{"_sip._tcp.gslb.example.com", "000a00321" + "3c4" + "03417070" + "0467736c62076578616d706c6503636f6d00", "app.gslb.example.com", 33, 30},
		{"x.gslb.example.com", "abcdef", "", 731, 30}, // RFC 3597
		{"gslb.example.com", "00" + "056973737565" + hex.EncodeToString([]byte("ca.example.net")), "", 257, 30},
	} {
		r := c.Records[i]
		if r.Name != want.name || r.Code != want.code || r.TTL != want.ttl || hex.EncodeToString(r.RData[0]) != want.rdata || r.Targets[0] != want.target {
			t.Errorf("record %d: %s type %d ttl %d %x -> %q, want %+v", i, r.Name, r.Code, r.TTL, r.RData[0], r.Targets[0], want)
		}
	}
}

func TestRecordValidation(t *testing.T) {
	rec := func(name, typ string, data ...string) string {
		return "  - {name: " + name + ", type: " + typ + ", data: ['" + strings.Join(data, "', '") + "']}\n"
	}
	const own = "a.gslb.example.com"
	many := make([]string, 65)
	for i := range many {
		many[i] = strings.Repeat("x", i+1)
	}
	for _, tc := range []struct{ name, doc, want string }{
		{"outside every zone", rec("a.example.org", "TXT", "x"), "not inside any configured zone"},
		{"unknown type", rec(own, "NOPE", "x"), "not a DNS record type"},
		{"address", rec(own, "A", "192.0.2.1"), "use a domain"},
		{"alias", rec(own, "CNAME", "b.example.net."), "not supported"},
		{"delegation", rec(own, "NS", "ns.example.net."), "delegations"},
		{"signature", rec(own, "RRSIG", "x"), "gslbd signs"},
		{"a denied type by number", rec(own, "TYPE47", "x"), "gslbd signs"},
		{"query type", rec(own, "ANY", "x"), "query type"},
		{"query type by number", rec(own, "TYPE200", "x"), "query type"},
		{"syntax", rec(own, "SRV", "10 50 app.gslb.example.com."), "bad SRV"},
		{"rest of the line", rec(own, "SRV", "1 1 80 app.gslb.example.com. more"), "SRV"},
		{"two records in one entry", "  - {name: " + own + `, type: TXT, data: ["x\ny.example.com. TXT z"]}` + "\n", "one record an entry"},
		{"listed twice", rec(own, "TXT", "x") + rec(own, "TXT", "y"), "listed twice"},
		{"same record twice", rec(own, "TXT", "x", `"x"`), "RFC 2181"},
		{"too many", rec(own, "TXT", many...), "65 entries"},
		{"too long", rec(own, "TXT", strings.Repeat("x", 2100)), "at most 2048"},
		{"target that does not exist", rec("_s._tcp.gslb.example.com", "SRV", "1 1 80 gone.gslb.example.com."), "does not exist"},
		{"target elsewhere", rec("_s._tcp.gslb.example.com", "SRV", "1 1 80 host.example.net."), ""},
		{"naptr to srv", rec("n.gslb.example.com", "NAPTR", `1 1 "s" "x-3gpp-pgw:x-s5-gtp" "" _s._tcp.gslb.example.com.`) + rec("_s._tcp.gslb.example.com", "SRV", "1 1 80 app.gslb.example.com."), ""},
		{"naptr with both", rec(own, "NAPTR", `1 1 "u" "E2U+sip" "!^.*$!sip:x@example.net!" app.gslb.example.com.`), "RFC 3403"},
		{"https alias at the apex", rec("gslb.example.com", "HTTPS", "0 app.gslb.example.com."), ""},
		{"https alias of itself", rec("app.gslb.example.com", "HTTPS", "0 app.gslb.example.com."), "alias of itself"},
		{"https alias and more", rec(own, "HTTPS", "0 app.gslb.example.com.", "1 app.gslb.example.com."), "single record"},
		{"https alias with parameters", rec(own, "HTTPS", "0 app.gslb.example.com. alpn=h2"), "ignored"},
		{"https mandatory missing", rec(own, "HTTPS", "1 app.gslb.example.com. mandatory=port alpn=h2"), "mandatory"},
		{"https no-default-alpn alone", rec(own, "HTTPS", "1 app.gslb.example.com. no-default-alpn"), "needs alpn"},
		{"https key twice", rec(own, "HTTPS", "1 app.gslb.example.com. port=1 port=2"), "repeated"},
		{"https hint past steering", rec("app.gslb.example.com", "HTTPS", "1 . alpn=h2 ipv4hint=192.0.2.1"), "past the steering"},
		{"https hint elsewhere", rec(own, "HTTPS", "1 cdn.example.net. ipv6hint=2001:db8::1"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(recordsBase + tc.doc))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestErrorReportsValidation(t *testing.T) {
	for agent, want := range map[string]string{
		"er.ops.example.net":      "",
		"er.gslb.example.com":     "RFC 9567 8.1",
		"gslb.example.com":        "RFC 9567 8.1",
		"er.signed.example.org":   "RFC 9567 8.2",
		"er.unsigned.example.org": "",
	} {
		_, err := Parse([]byte(`
zones:
  - {name: gslb.example.com, ns: [ns1.example.net], error_reports: ` + agent + `}
  - {name: signed.example.org, ns: [ns1.example.net], dnssec: {keys: [k]}}
  - {name: unsigned.example.org, ns: [ns1.example.net]}
`))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", agent, err, want)
		}
	}
}
