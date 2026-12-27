package e2e

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// discover finds a node as 3GPP TS 29.303 has an MME find a packet gateway,
// which is S-NAPTR (RFC 3958): the NAPTR records of the access point name that
// offer the service, by order and preference, then SRV for flag "s", then the
// addresses. It returns host and address of each candidate, best first.
func (d *daemon) discover(name, service string) (out []string) {
	d.t.Helper()
	var naptr []*dns.NAPTR
	for _, rr := range d.query("tcp", q(name, dns.TypeNAPTR)).Answer {
		if n := rr.(*dns.NAPTR); slices.Contains(strings.Split(n.Service, ":"), service) {
			naptr = append(naptr, n)
		}
	}
	slices.SortFunc(naptr, func(a, b *dns.NAPTR) int {
		return int(a.Order)<<16 + int(a.Preference) - int(b.Order)<<16 - int(b.Preference)
	})
	for _, n := range naptr {
		hosts := []string{n.Replacement}
		if n.Flags == "s" {
			var srv []*dns.SRV
			for _, rr := range d.query("tcp", q(n.Replacement, dns.TypeSRV)).Answer {
				srv = append(srv, rr.(*dns.SRV))
			}
			slices.SortFunc(srv, func(a, b *dns.SRV) int { return int(a.Priority) - int(b.Priority) })
			hosts = nil
			for _, s := range srv {
				hosts = append(hosts, s.Target)
			}
		}
		for _, h := range hosts {
			for _, a := range addrs(d.query("udp", q(h, dns.TypeA))) {
				out = append(out, strings.SplitN(h, ".", 2)[0]+"="+a)
			}
		}
	}
	return out
}

// TestRecords serves the records a mobile core and a browser need, in a signed
// zone, and takes sites down: the records that lead to a dead site go with it,
// and two independent validators accept every answer.
func TestRecords(t *testing.T) {
	const epc = "epc.mnc001.mcc001.3gppnetwork.org" // the PLMN reserved for tests
	dir := t.TempDir()
	east, west, web := newBackend(t, "127.0.12.1"), newBackend(t, "127.0.12.2"), newBackend(t, "127.0.12.3")
	cfg := `zones: [{name: ` + epc + `, ns: [ns1.example.net, ns2.example.net], ttl: 300%s}]
` + fastCheck + `domains:
  - {name: pgw-east.` + epc + `, check: web, backends: [` + east.yaml("") + `]}
  - {name: pgw-west.` + epc + `, check: web, backends: [` + west.yaml("") + `]}
  - {name: www.` + epc + `, check: web, backends: [` + web.yaml("") + `]}
records:
  - name: internet.apn.` + epc + `
    type: NAPTR
    data:
      - '10 1 "s" "x-3gpp-pgw:x-s5-gtp:x-s8-gtp" "" _pgw._udp.` + epc + `.'
      - '20 1 "a" "x-3gpp-upf:x-n4" "" pgw-west.` + epc + `.'
  - name: _pgw._udp.` + epc + `
    type: SRV
    data: ["1 60 2123 pgw-east.` + epc + `.", "2 40 2123 pgw-west.` + epc + `."]
  - {name: www.` + epc + `, type: HTTPS, ttl: 60, data: ['1 . alpn="h2,h3"']}
  - {name: ` + epc + `, type: CAA, ttl: 300, data: ['0 issue "ca.example.net"']}
  - {name: ` + epc + `, type: HTTPS, data: ["0 www.` + epc + `."]}
`
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+fmt.Sprintf(cfg, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	csk := genKey(t, plain, dir, epc, "-ksk")
	d := startDaemon(t, fmt.Sprintf(cfg, fmt.Sprintf(", dnssec: {keys: [%q]}", csk)))
	d.waitUp(10*time.Second, true, east.IP, west.IP, web.IP)

	pgw := func(want ...string) {
		t.Helper()
		eventually(t, 5*time.Second, fmt.Sprintf("gateways %v", want), func() error {
			if got := d.discover("internet.apn."+epc, "x-s5-gtp"); !slices.Equal(got, want) {
				return fmt.Errorf("got %v", got)
			}
			return nil
		})
	}
	pgw("pgw-east="+east.IP, "pgw-west="+west.IP)
	if got := d.discover("internet.apn."+epc, "x-n4"); !slices.Equal(got, []string{"pgw-west=" + west.IP}) {
		t.Fatalf("user plane function: %v", got)
	}

	vs := validators(t, d.DNS, epc, csk)
	validate := func() {
		t.Helper()
		mustValidate(t, vs, "internet.apn."+epc, "NAPTR", "x-3gpp-pgw")
		mustValidate(t, vs, "_pgw._udp."+epc, "SRV", "2123")
	}
	validate()
	mustValidate(t, vs, "www."+epc, "HTTPS", "h3")
	mustValidate(t, vs, epc, "CAA", "ca.example.net")
	mustValidate(t, vs, epc, "HTTPS", "www."+epc)
	mustValidate(t, vs, "www."+epc, "MX", "")              // NODATA next to records
	mustValidate(t, vs, "apn."+epc, "A", "")               // empty non-terminal above records
	mustValidate(t, vs, "nope.apn."+epc, "NAPTR", "nxdom") // and nothing beside them

	east.setStatus(http.StatusInternalServerError)
	d.waitUp(5*time.Second, false, east.IP)
	pgw("pgw-west=" + west.IP)
	validate() // over the part that is left, signed on the spot

	west.setStatus(http.StatusInternalServerError)
	d.waitUp(5*time.Second, false, west.IP)
	pgw("pgw-east="+east.IP, "pgw-west="+west.IP) // nothing is healthy: answer everything, as a domain does
	validate()

	east.setStatus(http.StatusOK)
	d.waitUp(5*time.Second, true, east.IP)
	eventually(t, 5*time.Second, "the west gateway gone from both records", func() error {
		srv, naptr := d.query("tcp", q("_pgw._udp."+epc, dns.TypeSRV)), d.query("tcp", q("internet.apn."+epc, dns.TypeNAPTR))
		if len(srv.Answer) != 1 || len(naptr.Answer) != 1 {
			return fmt.Errorf("%v %v", srv.Answer, naptr.Answer)
		}
		return nil
	})
	validate()

	out, err := exec.Command(gslbdBin, "-config", d.cfgPath, "-check").CombinedOutput()
	if err != nil {
		t.Fatalf("-check: %v\n%s", err, out)
	}
	d.stop(5 * time.Second)
}

// reportChannels returns the agent domains in the Report-Channel options.
func reportChannels(t *testing.T, m *dns.Msg) (out []string) {
	t.Helper()
	opt := m.IsEdns0()
	if opt == nil {
		return nil
	}
	for _, o := range opt.Option {
		var data []byte
		switch v := o.(type) {
		case *dns.EDNS0_LOCAL:
			if v.Code != 18 {
				continue
			}
			data = v.Data
		case *dns.EDNS0_REPORTING:
			out = append(out, v.AgentDomain)
			continue
		default:
			continue
		}
		name, end, err := dns.UnpackDomainName(data, 0)
		if err != nil || end != len(data) {
			t.Fatalf("agent domain %x: %v", data, err)
		}
		out = append(out, name)
	}
	return out
}

// TestErrorReports is DNS error reporting (RFC 9567) in both roles: gslbd
// tells resolvers where to report errors with a zone, and takes the reports.
func TestErrorReports(t *testing.T) {
	d := startDaemon(t, `zones:
  - {name: gslb.test, ns: [ns1.example.net], error_reports: er.ops.test}
  - {name: ops.test, ns: [ns1.example.net], ttl: 600}
domains:
  - {name: app.gslb.test, backends: [{addr: 192.0.2.1}]}
`)
	edns := func(name string, qtype uint16) *dns.Msg {
		m := q(name, qtype)
		m.SetEdns0(1232, false)
		return m
	}
	for name, want := range map[string]int{"app.gslb.test": 1, "nope.gslb.test": 1, "gslb.test": 1, "ops.test": 0} {
		if got := reportChannels(t, d.query("udp", edns(name, dns.TypeA))); len(got) != want || want == 1 && got[0] != "er.ops.test." {
			t.Fatalf("%s: agent domains %v", name, got)
		}
	}
	if d.query("udp", q("app.gslb.test", dns.TypeA)).IsEdns0() != nil {
		t.Fatal("an OPT record nobody asked for")
	}

	// A minimising resolver asks its way down. Never NXDOMAIN (RFC 9567 8.2).
	const report = "_er.1.app.gslb.test.7._er.er.ops.test"
	for name := report; name != "ops.test"; _, name, _ = strings.Cut(name, ".") {
		if r := d.query("udp", edns(name, dns.TypeA)); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Fatalf("%s A: rcode %d, %v", name, r.Rcode, r.Answer)
		}
	}
	reports := func(class string) float64 {
		return d.metric(`gslb_dns_error_reports_total{error="` + class + `"}`)
	}
	// Over UDP anyone can forge the source: come back over TCP.
	if r := d.query("udp", edns(report, dns.TypeTXT)); !r.Truncated || len(r.Answer) != 0 || reports("dnssec") != 0 {
		t.Fatalf("report without a cookie: truncated %v, %v, counted %v", r.Truncated, r.Answer, reports("dnssec"))
	}
	r := d.query("tcp", edns(report, dns.TypeTXT))
	if len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != dns.TypeTXT || r.Answer[0].Header().Ttl != 600 || !r.Authoritative {
		t.Fatalf("report over TCP: %v", r)
	}
	// With the cookie the server handed out, UDP is as good.
	m := edns("_er.28.app.gslb.test.23._er.er.ops.test", dns.TypeTXT)
	ck := &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}
	m.IsEdns0().Option = append(m.IsEdns0().Option, ck)
	r = d.query("udp", m)
	if !r.Truncated {
		t.Fatal("a client cookie alone proves nothing")
	}
	for _, o := range r.IsEdns0().Option {
		if c, ok := o.(*dns.EDNS0_COOKIE); ok {
			ck.Cookie = c.Cookie
		}
	}
	if r = d.query("udp", m); r.Truncated || len(r.Answer) != 1 {
		t.Fatalf("report with a cookie: %v", r)
	}
	if got := []float64{reports("dnssec"), reports("network"), reports("other")}; !slices.Equal(got, []float64{1, 1, 0}) {
		t.Fatalf("counted %v", got)
	}
	log := d.logs.String()
	if !strings.Contains(log, "app.gslb.test.") || !strings.Contains(log, "Signature Expired") {
		t.Fatalf("no trace of the report in the log:\n%s", log)
	}
	d.stop(5 * time.Second)
}
