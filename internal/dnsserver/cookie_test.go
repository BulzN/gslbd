package dnsserver

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The reference vector from the SipHash paper (Aumasson, Bernstein 2012,
// appendix A): key 00..0f, message 00..0e, output a129ca6149be45e5.
func TestSipHashPaperVector(t *testing.T) {
	var key [16]byte
	for i := range key {
		key[i] = byte(i)
	}
	msg := make([]byte, 15)
	for i := range msg {
		msg[i] = byte(i)
	}
	if got := siphash24(&key, msg); got != 0xa129ca6149be45e5 {
		t.Fatalf("siphash24 = %016x, want a129ca6149be45e5", got)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 9018 appendix A test vectors, verbatim from the RFC text.
func TestRFC9018Vectors(t *testing.T) {
	const secret1 = "e5e973e5a6b2a43f48e7dc849e37bfcf" // the RFC's public test key. gitleaks:allow
	for _, tc := range []struct {
		name, client, ip, secret string
		ts                       uint32
		want                     string // response COOKIE option
	}{
		{"A.1 learning a new server cookie", "2464c4abcf10c957", "198.51.100.100", secret1, 1559731985, "2464c4abcf10c957010000005cf79f111f8130c3eee29480"},
		{"A.2 same client, renewed cookie", "2464c4abcf10c957", "198.51.100.100", secret1, 1559734385, "2464c4abcf10c957010000005cf7a871d4a564a1442aca77"},
		{"A.3 another client, renewed cookie", "fc93fc62807ddb86", "203.0.113.203", secret1, 1559734700, "fc93fc62807ddb86010000005cf7a9acf73a7810aca2381e"},
		{"A.4 IPv6, new secret", "22681ab97d52c298", "2001:db8:220:1:59de:d0f4:8769:82b8", "445536bcd2513298075a5d379663c962", 1559741961, "22681ab97d52c298010000005cf7c609a6bb79d16625507a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var secret [16]byte
			copy(secret[:], mustHex(t, tc.secret))
			var got [serverCookieLen]byte
			serverCookie(&got, &secret, mustHex(t, tc.client), netip.MustParseAddr(tc.ip), tc.ts)
			if opt := tc.client + hex.EncodeToString(got[:]); opt != tc.want {
				t.Fatalf("COOKIE %s, want %s", opt, tc.want)
			}
			if ok, renew := validCookie(&secret, mustHex(t, tc.client), got[:], netip.MustParseAddr(tc.ip), tc.ts+60); !ok || renew {
				t.Fatalf("own cookie rejected: valid=%v renew=%v", ok, renew)
			}
		})
	}
	// A.3's request has a non-zero Reserved field (abcdef): the hash is
	// computed over the received bytes, not over zeros.
	var s1 [16]byte
	copy(s1[:], mustHex(t, secret1))
	req := mustHex(t, "fc93fc62807ddb8601abcdef5cf78f71a314227b6679ebf5")
	if h := cookieHash(&s1, req[:8], req[8:16], netip.MustParseAddr("203.0.113.203")); h != binary.LittleEndian.Uint64(req[16:]) {
		t.Fatalf("A.3 request hash %016x does not verify", h)
	}
	if ok, _ := validCookie(&s1, req[:8], req[8:], netip.MustParseAddr("203.0.113.203"), 1559727985+60); !ok {
		t.Fatal("A.3 request cookie (reserved abcdef) rejected")
	}
	// A.4's request was issued under the old secret.
	var old [16]byte
	copy(old[:], mustHex(t, "dd3bdf9344b678b185a6f5cb60fca715"))
	req = mustHex(t, "22681ab97d52c298010000005cf7c57926556bd0934c72f8")
	if ok, _ := validCookie(&old, req[:8], req[8:], netip.MustParseAddr("2001:db8:220:1:59de:d0f4:8769:82b8"), 1559741961); !ok {
		t.Fatal("A.4 request cookie rejected under the old secret")
	}
	// RFC 9018 §5: during rollover the previous secret still validates,
	// and the client is told to renew so the next cookie uses the current one.
	ip := netip.MustParseAddr("2001:db8:220:1:59de:d0f4:8769:82b8")
	if ok, renew := validCookieAny(&s1, &old, true, req[:8], req[8:], ip, 1559741961); !ok || !renew {
		t.Fatalf("previous secret: valid=%v renew=%v", ok, renew)
	}
	if ok, _ := validCookieAny(&s1, nil, false, req[:8], req[8:], ip, 1559741961); ok {
		t.Fatal("previous secret accepted when no rollover is configured")
	}
}

func TestCookieValidity(t *testing.T) {
	var secret [16]byte
	client := []byte("12345678")
	ip := netip.MustParseAddr("192.0.2.1")
	var c [serverCookieLen]byte
	serverCookie(&c, &secret, client, ip, 1000000)
	for _, tc := range []struct {
		now          uint32
		valid, renew bool
	}{
		{1000000, true, false},
		{1000000 + 1801, true, true},  // older than 30 min: renew
		{1000000 + 3601, false, true}, // older than 1 h: invalid
		{1000000 - 299, true, false},  // up to 5 min ahead is fine
		{1000000 - 301, false, true},  // further ahead is not
	} {
		if v, r := validCookie(&secret, client, c[:], ip, tc.now); v != tc.valid || r != tc.renew {
			t.Errorf("now %d: valid=%v renew=%v, want %v %v", tc.now, v, r, tc.valid, tc.renew)
		}
	}
	if v, _ := validCookie(&secret, client, c[:], netip.MustParseAddr("192.0.2.2"), 1000000); v {
		t.Error("cookie accepted from another client address")
	}
}

// With max_udp_size_without_cookie, one spoofed UDP query reflects no more
// than that. The same question with the server cookie the truncated answer
// carried, or over TCP, gets the whole answer, and a small answer never needs
// either.
func TestUDPLimitWithoutCookie(t *testing.T) {
	var many []string
	for i := range 16 {
		many = append(many, fmt.Sprintf(`{addr: "2001:db8::%x"}`, i+1))
	}
	f := newFixture(t, `
zones: [{name: example.com, ns: [ns1.example.net]}]
dns: {max_udp_size_without_cookie: 256}
domains:
  - {name: big.example.com, max_answers: 16, backends: [`+strings.Join(many, ", ")+`]}
  - {name: small.example.com, backends: [{addr: "2001:db8::1"}]}
`)
	ask := func(name, cookie string, tcp bool) (*dns.Msg, int) {
		t.Helper()
		q := newQuery(name, dns.TypeAAAA)
		q.SetEdns0(1232, false)
		if cookie != "" {
			q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cookie})
		}
		raw, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		out := f.w.handle(raw, resolver, tcp)
		m := new(dns.Msg)
		if err := m.Unpack(out); err != nil {
			t.Fatal(err)
		}
		return m, len(out)
	}
	if m, n := ask("big.example.com.", "", false); !m.Truncated || len(m.Answer) != 0 || n > 256 {
		t.Fatalf("no cookie: %d bytes, TC=%v, %d answers", n, m.Truncated, len(m.Answer))
	}
	m, n := ask("big.example.com.", "0123456789abcdef", false)
	if !m.Truncated || n > 256 {
		t.Fatalf("client cookie only: %d bytes, TC=%v", n, m.Truncated)
	}
	cookie := m.IsEdns0().Option[0].(*dns.EDNS0_COOKIE).Cookie
	if m, _ := ask("big.example.com.", cookie, false); m.Truncated || len(m.Answer) != 16 {
		t.Fatalf("server cookie: TC=%v, %d answers", m.Truncated, len(m.Answer))
	}
	forged := cookie[:len(cookie)-1] + string("0123456789abcdef"[(strings.IndexByte("0123456789abcdef", cookie[len(cookie)-1])+1)%16])
	if m, _ := ask("big.example.com.", forged, false); !m.Truncated {
		t.Fatal("a forged server cookie lifted the limit")
	}
	if m, _ := ask("big.example.com.", "", true); m.Truncated || len(m.Answer) != 16 {
		t.Fatalf("TCP: TC=%v, %d answers", m.Truncated, len(m.Answer))
	}
	if m, _ := ask("small.example.com.", "", false); m.Truncated || len(m.Answer) != 1 {
		t.Fatalf("small answer: TC=%v, %d answers", m.Truncated, len(m.Answer))
	}
}
