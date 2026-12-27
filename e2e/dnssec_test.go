package e2e

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// DNSSEC is checked by two independent validators driving gslbd from the
// outside, BIND's delv and Unbound's unbound-host, each anchored at the DS
// records a parent would hold. Keys come from gslbd's own -dnssec-keygen.

// genKey runs gslbd -dnssec-keygen and returns the key's path prefix.
func genKey(t *testing.T, cfg, dir, zone string, args ...string) string {
	t.Helper()
	cmd := exec.Command(gslbdBin, append([]string{"-config", cfg, "-dnssec-keygen", zone, "-keydir", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("keygen: %v: %s", err, out)
	}
	return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
}

func keyOf(t *testing.T, prefix string) *dns.DNSKEY {
	t.Helper()
	raw, err := os.ReadFile(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line != "" && !strings.HasPrefix(line, ";") {
			rr, err := dns.NewRR(line)
			if err != nil {
				t.Fatal(err)
			}
			return rr.(*dns.DNSKEY)
		}
	}
	t.Fatalf("%s.key: no DNSKEY", prefix)
	return nil
}

// validator runs one external validator for a query and reports whether
// the result was cryptographically validated.
type validator struct {
	name string
	run  func(qname, qtype string) (string, bool)
}

// validators anchors delv and unbound-host at the DS records of zone's
// keys (the given prefixes), querying gslbd at addr.
func validators(t *testing.T, addr, zone string, keys ...string) []validator {
	t.Helper()
	for _, tool := range []string{"delv", "unbound-host"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed (run: make e2e)", tool)
		}
	}
	host, port, _ := net.SplitHostPort(addr)
	dir := t.TempDir()
	var bind, unbound []string
	for _, k := range keys {
		ds := keyOf(t, k).ToDS(dns.SHA256)
		bind = append(bind, fmt.Sprintf("%s. static-ds %d %d %d %q;", zone, ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest))
		unbound = append(unbound, fmt.Sprintf("    trust-anchor: \"%s. DS %d %d %d %s\"", zone, ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest))
	}
	anchors := filepath.Join(dir, "anchors.conf")
	if err := os.WriteFile(anchors, []byte("trust-anchors {\n"+strings.Join(bind, "\n")+"\n};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "unbound.conf")
	// Unbound answers the special-use test. TLD itself (RFC 6761) unless
	// told not to.
	ub := fmt.Sprintf("server:\n    do-not-query-localhost: no\n    module-config: \"validator iterator\"\n    local-zone: \"test.\" nodefault\n%s\nstub-zone:\n    name: \"%s\"\n    stub-addr: %s@%s\n", strings.Join(unbound, "\n"), zone, host, port)
	if err := os.WriteFile(conf, []byte(ub), 0o600); err != nil {
		t.Fatal(err)
	}
	return []validator{
		{"delv", func(qname, qtype string) (string, bool) {
			out, _ := exec.Command("delv", "@"+host, "-p", port, "-a", anchors, "+root="+zone, qname, qtype).CombinedOutput()
			return string(out), strings.Contains(string(out), "fully validated")
		}},
		{"unbound", func(qname, qtype string) (string, bool) {
			out, _ := exec.Command("unbound-host", "-C", conf, "-v", "-t", qtype, qname).CombinedOutput()
			s := string(out)
			return s, strings.Contains(s, "(secure)") && !strings.Contains(s, "BOGUS") && !strings.Contains(s, "insecure")
		}},
	}
}

func mustValidate(t *testing.T, vs []validator, qname, qtype, want string) {
	t.Helper()
	for _, v := range vs {
		out, ok := v.run(qname, qtype)
		if !ok {
			t.Fatalf("%s: %s %s not validated:\n%s", v.name, qname, qtype, out)
		}
		if want != "" && !strings.Contains(strings.ToLower(out), want) {
			t.Fatalf("%s: %s %s: want %q in:\n%s", v.name, qname, qtype, want, out)
		}
	}
}

// doQuery asks over TCP with DO set.
func doQuery(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(1232, true)
	r, _, err := (&dns.Client{Net: "tcp", Timeout: 2 * time.Second}).Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// sigTags returns the key tags of the RRSIGs covering typ in the answer.
func sigTags(r *dns.Msg, typ uint16) []uint16 {
	var out []uint16
	for _, rr := range r.Answer {
		if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == typ {
			out = append(out, s.KeyTag)
		}
	}
	return out
}

func count(r *dns.Msg, typ uint16) int {
	n := 0
	for _, rr := range r.Answer {
		if rr.Header().Rrtype == typ {
			n++
		}
	}
	return n
}

const signedZones = `zones:
  - {name: gslb.test, ns: [ns1.example.net, ns2.example.net], ttl: 300, minimum: 60%s}
  - {name: example.net, ns: [ns1.example.net, ns2.example.net], ttl: 300%s}
`

// TestDNSSEC: a KSK+ZSK zone and a CSK zone that hosts its name servers.
func TestDNSSEC(t *testing.T) {
	dir := t.TempDir()
	var bs []*backend
	var ys []string
	for i := range 3 {
		b := newBackend(t, fmt.Sprintf("127.0.9.%d", i+1))
		bs = append(bs, b)
		ys = append(ys, b.yaml(""))
	}
	domains := fastCheck + "domains:\n" +
		"  - {name: app.gslb.test, check: web, max_answers: 2, backends: [" + strings.Join(ys, ", ") + "]}\n" +
		"  - {name: v6.gslb.test, backends: [{addr: \"2001:db8::1\"}, {addr: \"2001:db8::2\"}]}\n" +
		"  - {name: deep.a.gslb.test, backends: [{addr: 192.0.2.9}]}\n" +
		"  - {name: ns1.example.net, backends: [{addr: 192.0.2.53}]}\n"
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+fmt.Sprintf(signedZones, "", "")+domains), 0o600); err != nil {
		t.Fatal(err)
	}
	ksk := genKey(t, plain, dir, "gslb.test", "-ksk")
	zsk := genKey(t, plain, dir, "gslb.test")
	csk := genKey(t, plain, dir, "example.net", "-ksk", "-alg", "15")
	cfg := fmt.Sprintf(signedZones, fmt.Sprintf(", dnssec: {keys: [%q, %q], csync: true}", ksk, zsk), fmt.Sprintf(", dnssec: {keys: [%q]}", csk)) + domains
	d := startDaemon(t, cfg)
	d.waitUp(10*time.Second, true, bs[0].IP, bs[1].IP, bs[2].IP)

	vs := validators(t, d.DNS, "gslb.test", ksk)
	mustValidate(t, vs, "app.gslb.test", "A", "127.0.9.")
	mustValidate(t, vs, "v6.gslb.test", "AAAA", "2001:db8::")
	mustValidate(t, vs, "nope.gslb.test", "A", "nxdomain")
	mustValidate(t, vs, "x.y.nope.gslb.test", "A", "nxdomain")
	mustValidate(t, vs, "app.gslb.test", "MX", "") // NODATA
	mustValidate(t, vs, "a.gslb.test", "A", "")    // empty non-terminal: NODATA, not NXDOMAIN
	mustValidate(t, vs, "v6.gslb.test", "A", "")   // name with AAAA only
	mustValidate(t, vs, "gslb.test", "SOA", "ns1.example.net")
	mustValidate(t, vs, "gslb.test", "NS", "ns2.example.net")
	mustValidate(t, vs, "gslb.test", "DNSKEY", "")
	mustValidate(t, vs, "gslb.test", "CSYNC", "") // RFC 7477, signed by the ZSK

	// CDS/CDNSKEY (RFC 7344): the KSK's DS and DNSKEY, signed by the KSK.
	k := keyOf(t, ksk)
	r := doQuery(t, d.DNS, "gslb.test", dns.TypeCDS)
	if count(r, dns.TypeCDS) != 1 || !strings.EqualFold(r.Answer[0].(*dns.CDS).Digest, k.ToDS(dns.SHA256).Digest) {
		t.Fatalf("CDS: %v", r.Answer)
	}
	if tags := sigTags(r, dns.TypeCDS); len(tags) != 1 || tags[0] != k.KeyTag() {
		t.Fatalf("CDS signed by %v, want the KSK %d", tags, k.KeyTag())
	}
	r = doQuery(t, d.DNS, "gslb.test", dns.TypeCDNSKEY)
	if count(r, dns.TypeCDNSKEY) != 1 || r.Answer[0].(*dns.CDNSKEY).PublicKey != k.PublicKey {
		t.Fatalf("CDNSKEY: %v", r.Answer)
	}

	// RFC 9615: the CDS of gslb.test, published under each name server's
	// signal name in example.net and validated through example.net's key.
	vn := validators(t, d.DNS, "example.net", csk)
	mustValidate(t, vn, "_dsboot.gslb.test._signal.ns1.example.net", "CDS", "")
	mustValidate(t, vn, "_dsboot.gslb.test._signal.ns2.example.net", "CDNSKEY", "")
	mustValidate(t, vn, "_signal.ns1.example.net", "A", "") // empty non-terminal of the signal tree

	// A health change makes a new answer set, signed on first use.
	before := doQuery(t, d.DNS, "app.gslb.test", dns.TypeA)
	bs[0].setStatus(500)
	bs[1].setStatus(500)
	d.waitUp(5*time.Second, false, bs[0].IP, bs[1].IP)
	mustValidate(t, vs, "app.gslb.test", "A", bs[2].IP)
	after := doQuery(t, d.DNS, "app.gslb.test", dns.TypeA)
	if count(after, dns.TypeA) != 1 || count(before, dns.TypeA) != 2 {
		t.Fatalf("answer sets: %d then %d records", count(before, dns.TypeA), count(after, dns.TypeA))
	}

	out, err := exec.Command(gslbdBin, "-config", d.cfgPath, "-check").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "DS for the parent") || !strings.Contains(string(out), fmt.Sprint(k.KeyTag())) {
		t.Fatalf("-check: %v\n%s", err, out)
	}
	d.stop(5 * time.Second)
}

// TestDNSSECRollover: rollovers scheduled by -dnssec-keygen -successor
// (RFC 7583), observed live and validated at every phase.
func TestDNSSECRollover(t *testing.T) {
	dir := t.TempDir()
	zones := `zones:
  - {name: gslb.test, ns: [ns1.example.net, ns2.example.net], ttl: 2, minimum: 2%s}
domains: [{name: app.gslb.test, ttl: 2, backends: [{addr: 192.0.2.1}]}]
`
	signing := ", dnssec: {keys: [%s], dnskey_ttl: 2, signature_validity: 1h, signature_refresh: 30m}"
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+fmt.Sprintf(zones, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	ksk1 := genKey(t, plain, dir, "gslb.test", "-ksk")
	zsk1 := genKey(t, plain, dir, "gslb.test")
	keys := func(ps ...string) string {
		return fmt.Sprintf(zones, fmt.Sprintf(signing, `"`+strings.Join(ps, `", "`)+`"`))
	}
	d := startDaemon(t, keys(ksk1, zsk1))

	// ZSK pre-publish rollover: the new key is published now, signs after
	// the DNSKEY TTL (2 s) + margin (1 s); the old one stops then and is
	// removed after the largest TTL (2 s) + margin.
	zsk2 := genKey(t, plain, dir, "gslb.test", "-successor", zsk1, "-margin", "1s")
	t0 := time.Now()
	d.reload(keys(ksk1, zsk1, zsk2))
	vs := validators(t, d.DNS, "gslb.test", ksk1)
	z1, z2 := keyOf(t, zsk1).KeyTag(), keyOf(t, zsk2).KeyTag()
	phase := func(at time.Duration, signer uint16, published int) {
		t.Helper()
		time.Sleep(time.Until(t0.Add(at)))
		eventually(t, 3*time.Second, fmt.Sprintf("phase +%v", at), func() error {
			soa := doQuery(t, d.DNS, "gslb.test", dns.TypeSOA)
			keys := doQuery(t, d.DNS, "gslb.test", dns.TypeDNSKEY)
			if tags := sigTags(soa, dns.TypeSOA); len(tags) != 1 || tags[0] != signer || count(keys, dns.TypeDNSKEY) != published {
				return fmt.Errorf("SOA signed by %v (want %d), %d DNSKEYs (want %d)", tags, signer, count(keys, dns.TypeDNSKEY), published)
			}
			return nil
		})
		mustValidate(t, vs, "app.gslb.test", "A", "192.0.2.1")
		mustValidate(t, vs, "nope.gslb.test", "A", "nxdomain")
	}
	phase(500*time.Millisecond, z1, 3)  // new ZSK pre-published, old one signs
	phase(3500*time.Millisecond, z2, 3) // new ZSK signs, old one still published for cached signatures
	phase(6500*time.Millisecond, z2, 2) // old ZSK removed

	// KSK double-DS rollover: the new KSK's CDS appears once its DNSKEY can
	// be cached; the old CDS and key stay until the parent's DS TTL passed.
	ksk2 := genKey(t, plain, dir, "gslb.test", "-ksk", "-successor", ksk1, "-margin", "1s", "-parent-ds-ttl", "2s")
	t0 = time.Now()
	d.reload(keys(ksk1, ksk2, zsk2))
	vs = validators(t, d.DNS, "gslb.test", ksk1, ksk2) // a parent that follows the CDS holds both DS during the rollover
	k1, k2 := keyOf(t, ksk1).KeyTag(), keyOf(t, ksk2).KeyTag()
	cds := func(at time.Duration, signers []uint16, want ...uint16) {
		t.Helper()
		time.Sleep(time.Until(t0.Add(at)))
		eventually(t, 3*time.Second, fmt.Sprintf("KSK phase +%v", at), func() error {
			r := doQuery(t, d.DNS, "gslb.test", dns.TypeCDS)
			var got []uint16
			for _, rr := range r.Answer {
				if c, ok := rr.(*dns.CDS); ok {
					got = append(got, c.KeyTag)
				}
			}
			keys := doQuery(t, d.DNS, "gslb.test", dns.TypeDNSKEY)
			if fmt.Sprint(got) != fmt.Sprint(want) || fmt.Sprint(sigTags(keys, dns.TypeDNSKEY)) != fmt.Sprint(signers) {
				return fmt.Errorf("CDS for %v (want %v), DNSKEY signed by %v (want %v)", got, want, sigTags(keys, dns.TypeDNSKEY), signers)
			}
			return nil
		})
		mustValidate(t, vs, "gslb.test", "DNSKEY", "")
	}
	cds(500*time.Millisecond, []uint16{k1}, k1)          // new KSK published, not yet in CDS
	cds(3500*time.Millisecond, []uint16{k1, k2}, k1, k2) // both sign, both CDS: the parent adds the new DS
	cds(6500*time.Millisecond, []uint16{k2}, k2)         // old CDS withdrawn, old KSK retired
	cds(9500*time.Millisecond, []uint16{k2}, k2)         // old KSK removed from the DNSKEY RRset
	if logs := d.logs.String(); !strings.Contains(logs, `"dnssec key state"`) {
		t.Fatal("no key state transition logged")
	}

	// RFC 8078: the delete signal, for a zone going insecure.
	d.reload(strings.Replace(keys(ksk2, zsk2), "signature_refresh: 30m", "signature_refresh: 30m, remove_ds: true", 1))
	eventually(t, 5*time.Second, "CDS delete", func() error {
		r := doQuery(t, d.DNS, "gslb.test", dns.TypeCDS)
		if count(r, dns.TypeCDS) != 1 || r.Answer[0].(*dns.CDS).Algorithm != 0 || r.Answer[0].(*dns.CDS).DigestType != 0 {
			return fmt.Errorf("CDS: %v", r.Answer)
		}
		return nil
	})
	d.stop(5 * time.Second)
}

// With affinity and several answers, the client's network picks the set, so
// one client that varies its EDNS Client Subnet asks for a new signature with
// every query. All of them must be answered and valid, before and after the
// cache of signatures has filled up and started again.
func TestDNSSECManyAnswerSets(t *testing.T) {
	dir := t.TempDir()
	var ys []string
	for i := range 40 {
		ys = append(ys, fmt.Sprintf("{addr: 192.0.2.%d}", i+1))
	}
	domains := "domains:\n  - {name: app.gslb.test, affinity: client, max_answers: 4, backends: [" + strings.Join(ys, ", ") + "]}\n"
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+fmt.Sprintf(signedZones, "", "")+domains), 0o600); err != nil {
		t.Fatal(err)
	}
	csk := genKey(t, plain, dir, "gslb.test", "-ksk")
	d := startDaemon(t, fmt.Sprintf(signedZones, fmt.Sprintf(", dnssec: {keys: [%q]}", csk), "")+domains)
	key := keyOf(t, csk)

	const workers, each = 32, 800 // 25,600 networks, more than the 16,384 sets that are kept
	var mu sync.Mutex
	sets := map[string]bool{}
	errs := make(chan error, workers)
	for w := range workers {
		go func() {
			errs <- func() error {
				network := "udp"
				if w%8 == 0 { // these are signed one at a time
					network = "tcp"
				}
				c, err := dns.Dial(network, d.DNS)
				if err != nil {
					return err
				}
				defer func() { _ = c.Close() }()
				for i := range each {
					n := w*each + i
					m := withECS(q("app.gslb.test", dns.TypeA), fmt.Sprintf("10.%d.%d.0/24", n>>8, n&255))
					m.IsEdns0().SetDo()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					if err := c.WriteMsg(m); err != nil {
						return err
					}
					r, err := c.ReadMsg()
					if err != nil {
						return fmt.Errorf("query %d: %w", n, err)
					}
					var rrs []dns.RR
					var sig *dns.RRSIG
					var ips []string
					for _, rr := range r.Answer {
						if s, ok := rr.(*dns.RRSIG); ok {
							sig = s
						} else {
							rrs, ips = append(rrs, rr), append(ips, rr.(*dns.A).A.String())
						}
					}
					if len(rrs) != 4 || sig == nil {
						return fmt.Errorf("query %d: %d addresses, signature %v", n, len(rrs), sig != nil)
					}
					if err := sig.Verify(key, rrs); err != nil {
						return fmt.Errorf("query %d: %w", n, err)
					}
					sort.Strings(ips)
					mu.Lock()
					sets[strings.Join(ips, " ")] = true
					mu.Unlock()
				}
				return nil
			}()
		}()
	}
	for range workers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d different sets in %d answers", len(sets), workers*each)
	if len(sets) <= 16384 {
		t.Fatalf("%d sets do not fill the cache, the test proves nothing", len(sets))
	}
	d.stop(5 * time.Second)
}

// TestSigningWaits: clients that need new signatures do not hold up the others.
// gslbd is stopped while 300 of their queries arrive and then an ordinary one,
// and it has one reader. The ordinary query must be answered long before the
// signatures are done, and each of those must still come.
func TestSigningWaits(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the queue is part of the Linux readers")
	}
	dir := t.TempDir()
	var ys []string
	for i := range 40 {
		ys = append(ys, fmt.Sprintf("{addr: 192.0.2.%d}", i+1))
	}
	domains := "domains:\n  - {name: app.gslb.test, backends: [{addr: 198.51.100.1}]}\n" +
		"  - {name: many.gslb.test, affinity: client, max_answers: 4, backends: [" + strings.Join(ys, ", ") + "]}\n"
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+fmt.Sprintf(signedZones, "", "")+domains), 0o600); err != nil {
		t.Fatal(err)
	}
	csk := genKey(t, plain, dir, "gslb.test", "-ksk")
	d := startDaemonWith(t, fmt.Sprintf(signedZones, fmt.Sprintf(", dnssec: {keys: [%q]}", csk), "")+domains,
		func(c *exec.Cmd) { c.Env = append(c.Env, "GOMAXPROCS=1") })
	key := keyOf(t, csk)
	c, err := net.Dial("udp", d.DNS)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.(*net.UDPConn).SetReadBuffer(4 << 20)

	_ = d.cmd.Process.Signal(syscall.SIGSTOP)
	const n = 300
	for i := range n {
		m := withECS(q("many.gslb.test", dns.TypeA), fmt.Sprintf("10.%d.%d.0/24", i>>8, i&255))
		m.IsEdns0().SetDo()
		if i%2 == 1 { // a long query must not get around the queue
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 1000)})
		}
		if _, err := c.Write(pack(t, m)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Write(pack(t, q("app.gslb.test", dns.TypeA))); err != nil {
		t.Fatal(err)
	}
	_ = d.cmd.Process.Signal(syscall.SIGCONT)

	before, signed := -1, 0
	for buf := make([]byte, 4096); signed < n || before < 0; {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		k, err := c.Read(buf)
		if err != nil {
			t.Fatalf("%d of %d signed answers, ordinary one after %d: %v", signed, n, before, err)
		}
		r := new(dns.Msg)
		if err := r.Unpack(buf[:k]); err != nil {
			t.Fatal(err)
		}
		if r.Question[0].Name == "app.gslb.test." {
			before = signed
			continue
		}
		if len(r.Answer) != 5 {
			t.Fatalf("%d records, want 4 addresses and a signature", len(r.Answer))
		}
		if err := r.Answer[4].(*dns.RRSIG).Verify(key, r.Answer[:4]); err != nil {
			t.Fatal(err)
		}
		signed++
	}
	t.Logf("the ordinary query was answered after %d of %d signatures", before, n)
	if before > n/4 {
		t.Fatalf("the ordinary query waited for %d of %d signatures", before, n)
	}
	if got := d.metric(`gslb_dns_dropped_total{reason="signing"}`); got != 0 {
		t.Fatalf("%v queries dropped", got)
	}
	d.stop(5 * time.Second)
}
