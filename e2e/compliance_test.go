package e2e

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// raw sends a hand-built query over UDP or TCP and parses the reply.
func (d *daemon) raw(t *testing.T, network string, pkt []byte) *dns.Msg {
	t.Helper()
	c, err := net.DialTimeout(network, d.DNS, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	co := &dns.Conn{Conn: c}
	if network == "udp" {
		co.UDPSize = 4096
	}
	if _, err := co.Write(pkt); err != nil {
		t.Fatal(err)
	}
	r, err := co.ReadMsg()
	if err != nil {
		t.Fatalf("%s: %v", network, err)
	}
	return r
}

func pack(t *testing.T, m *dns.Msg) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ednsQ(name string, qtype uint16) *dns.Msg {
	m := q(name, qtype)
	m.SetEdns0(1232, false)
	return m
}

// TestRFCCompliance runs the RFC 8906 section 8 probe list (adapted to an
// authoritative-only server) and the newer RFCs over real UDP and TCP.
func TestRFCCompliance(t *testing.T) {
	d := startDaemon(t, zone+"dns: {nsid: e2e-1, cookie_secret: 000102030405060708090a0b0c0d0e0f}\n"+
		"domains:\n  - name: app.gslb.test\n    affinity: client\n    backends: [{addr: 192.0.2.1}]\n")

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			// RFC 8906 8.1 plain DNS / 8.2 plain EDNS.
			r := d.raw(t, network, pack(t, q("gslb.test", dns.TypeSOA)))
			if r.Rcode != 0 || !r.Authoritative || r.IsEdns0() != nil || len(r.Answer) != 1 {
				t.Fatalf("8.1 SOA: %v", r)
			}
			if r = d.raw(t, network, pack(t, ednsQ("gslb.test", dns.TypeSOA))); r.IsEdns0() == nil || r.IsEdns0().Version() != 0 {
				t.Fatalf("8.2 EDNS: %v", r)
			}
			// 8.3 EDNS version 1 -> BADVERS with OPT version 0.
			m := ednsQ("gslb.test", dns.TypeSOA)
			m.IsEdns0().SetVersion(1)
			if r = d.raw(t, network, pack(t, m)); r.Rcode != dns.RcodeBadVers || r.IsEdns0().Version() != 0 {
				t.Fatalf("8.3 BADVERS: %v", r)
			}
			// 8.4 unknown EDNS option: ignored, not echoed.
			m = ednsQ("gslb.test", dns.TypeSOA)
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1, 2}})
			if r = d.raw(t, network, pack(t, m)); r.Rcode != 0 || len(r.IsEdns0().Option) != 0 {
				t.Fatalf("8.4 unknown option: %v", r)
			}
			// 8.5 unknown EDNS flag: ignored, not copied (RFC 8906 3.1.3).
			m = ednsQ("gslb.test", dns.TypeSOA)
			m.IsEdns0().SetZ(0x4000)
			if r = d.raw(t, network, pack(t, m)); r.Rcode != 0 || r.IsEdns0().Z() != 0 {
				t.Fatalf("8.5 unknown EDNS flag copied: %v", r)
			}
			// 8.6 Z bit and AD bit in the header: answered, not copied.
			m = q("gslb.test", dns.TypeSOA)
			m.AuthenticatedData = true
			b := pack(t, m)
			b[3] |= 0x40 // Z
			if r = d.raw(t, network, b); r.Rcode != 0 || r.Zero || r.AuthenticatedData {
				t.Fatalf("8.6 Z/AD copied: %v", r)
			}
			// 8.7 unknown opcode -> NOTIMP.
			m = q("gslb.test", dns.TypeSOA)
			m.Opcode = 15
			if r = d.raw(t, network, pack(t, m)); r.Rcode != dns.RcodeNotImplemented {
				t.Fatalf("8.7 unknown opcode: %v", r)
			}
			// 8.9 DO bit copied.
			m = ednsQ("gslb.test", dns.TypeSOA)
			m.IsEdns0().SetDo()
			if r = d.raw(t, network, pack(t, m)); !r.IsEdns0().Do() {
				t.Fatalf("8.9 DO not copied: %v", r)
			}
			// RFC 3597: an unknown type at an existing name is NODATA.
			if r = d.raw(t, network, pack(t, q("app.gslb.test", 1234))); r.Rcode != 0 || len(r.Answer) != 0 || len(r.Ns) != 1 {
				t.Fatalf("RFC 3597 unknown type: %v", r)
			}
			// RFC 9619: QDCOUNT 2 -> FORMERR.
			m = q("gslb.test", dns.TypeSOA)
			m.Question = append(m.Question, m.Question[0])
			if r = d.raw(t, network, pack(t, m)); r.Rcode != dns.RcodeFormatError {
				t.Fatalf("RFC 9619 QDCOUNT 2: %v", r)
			}
			// RFC 8914 EDE 20 on REFUSED outside the zones.
			r = d.raw(t, network, pack(t, ednsQ("example.org", dns.TypeA)))
			if e := ede(r); r.Rcode != dns.RcodeRefused || e == nil || e.InfoCode != 20 {
				t.Fatalf("RFC 8914 EDE 20: %v", r)
			}
			// RFC 7871 7.4: negative answers carry ECS scope 0.
			r = d.raw(t, network, pack(t, withECS(q("nope.gslb.test", dns.TypeA), "192.0.2.0/24")))
			if s, ok := ecsScope(r); r.Rcode != dns.RcodeNameError || !ok || s != 0 {
				t.Fatalf("RFC 7871 scope on NXDOMAIN: %v", r)
			}
			// RFC 7873 / 9018: a client cookie gets a server cookie that
			// verifies against the configured secret; QDCOUNT=0 works.
			m = ednsQ("app.gslb.test", dns.TypeA)
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "a1b2c3d4e5f60718"})
			if r = d.raw(t, network, pack(t, m)); len(cookie(r)) != 48 {
				t.Fatalf("RFC 7873 cookie: %v", r)
			}
			empty := new(dns.Msg)
			empty.SetEdns0(1232, false)
			empty.IsEdns0().Option = append(empty.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "a1b2c3d4e5f60718"})
			if r = d.raw(t, network, pack(t, empty)); r.Rcode != 0 || len(r.Question) != 0 || len(cookie(r)) != 48 {
				t.Fatalf("RFC 7873 5.4 QDCOUNT=0: %v", r)
			}
			// RFC 5001: NSID only when asked.
			m = ednsQ("app.gslb.test", dns.TypeA)
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID})
			if r = d.raw(t, network, pack(t, m)); nsid(r) != hex.EncodeToString([]byte("e2e-1")) {
				t.Fatalf("RFC 5001 NSID: %v", r)
			}
			// RFC 7828: keepalive only over TCP.
			m = ednsQ("app.gslb.test", dns.TypeA)
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE})
			r = d.raw(t, network, pack(t, m))
			if _, has := keepalive(r); has != (network == "tcp") {
				t.Fatalf("RFC 7828 keepalive over %s: %v", network, r)
			}
		})
	}
	d.stop(5 * time.Second)
}

func opts(r *dns.Msg) []dns.EDNS0 {
	if o := r.IsEdns0(); o != nil {
		return o.Option
	}
	return nil
}

func ede(r *dns.Msg) *dns.EDNS0_EDE {
	for _, o := range opts(r) {
		if e, ok := o.(*dns.EDNS0_EDE); ok {
			return e
		}
	}
	return nil
}

func cookie(r *dns.Msg) string {
	for _, o := range opts(r) {
		if c, ok := o.(*dns.EDNS0_COOKIE); ok {
			return c.Cookie
		}
	}
	return ""
}

func nsid(r *dns.Msg) string {
	for _, o := range opts(r) {
		if n, ok := o.(*dns.EDNS0_NSID); ok {
			return n.Nsid
		}
	}
	return ""
}

func keepalive(r *dns.Msg) (uint16, bool) {
	for _, o := range opts(r) {
		if k, ok := o.(*dns.EDNS0_TCP_KEEPALIVE); ok {
			return k.Timeout, true
		}
	}
	return 0, false
}

func ecsScope(r *dns.Msg) (uint8, bool) {
	for _, o := range opts(r) {
		if e, ok := o.(*dns.EDNS0_SUBNET); ok {
			return e.SourceScope, true
		}
	}
	return 0, false
}

// TestDeploymentGuidance: gslbd -check enforces RFC 9715 (UDP size) and
// warns about RFC 2182 / RFC 10001 / ICANN KINDNS name server counts; the
// admin API refuses configuration changes from non-loopback clients.
func TestDeploymentGuidance(t *testing.T) {
	dir := t.TempDir()
	check := func(cfg string) string {
		writeFile(t, dir+"/c.yaml", cfg)
		out, _ := exec.Command(gslbdBin, "-check", "-config", dir+"/c.yaml").CombinedOutput()
		return string(out)
	}
	one := "zones: [{name: gslb.test, ns: [ns1.example.net]}]\ndomains: [{name: a.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
	if out := check(one); !strings.Contains(out, "has 1 name server") || !strings.Contains(out, "KINDNS") {
		t.Fatalf("single name server not flagged:\n%s", out)
	}
	if out := check(zone + "dns: {max_udp_size: 4096}\ndomains: [{name: a.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"); !strings.Contains(out, "max_udp_size") {
		t.Fatalf("RFC 9715 size limit not enforced:\n%s", out)
	}

	// Admin on all addresses, reached over the container's own non-loopback
	// address: reads work, configuration changes are refused.
	var ext string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			ext = n.IP.String()
			break
		}
	}
	if ext == "" {
		t.Skip("no non-loopback IPv4 address")
	}
	port := freePort(t, "0.0.0.0")
	d := startDaemonAt(t, zone+"domains: [{name: a.gslb.test, backends: [{addr: 192.0.2.1}]}]\n",
		fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")), fmt.Sprintf("0.0.0.0:%d", port))
	resp, err := http.Post(fmt.Sprintf("http://%s:%d/api/v1/config/use?generation=1", ext, port), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("configuration change from %s: status %d, want 403", ext, resp.StatusCode)
	}
	d.stop(5 * time.Second)
	_ = os.Remove(dir + "/c.yaml")
}
