package xdpfilter

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// The program runs on hand-built packets with BPF_PROG_TEST_RUN: the real
// verifier, the real JIT and real maps, no interface needed. Needs CAP_BPF;
// `make chaos` provides it, elsewhere these tests skip.

func load(t *testing.T, c Config) *Filter {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("XDP is Linux only (run: make chaos)")
	}
	if c.Ports == nil {
		c.Ports = []uint16{53}
	}
	if c.QueriesPerSecond == 0 {
		c.QueriesPerSecond = 10
	}
	if c.Burst == 0 {
		c.Burst = time.Second
	}
	if c.V4Bits == 0 {
		c.V4Bits, c.V6Bits = 24, 56
	}
	f, err := Load(c)
	if err != nil {
		// The kernel reports a verifier rejection as EACCES too: that is a
		// broken program, never a reason to skip.
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier rejected the program:\n%+v", ve)
		}
		// EACCES without a verifier log is a missing capability. ENOSYS is
		// qemu-user (or a kernel) with no bpf syscall. Neither is the program.
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, errors.ErrUnsupported) || strings.Contains(err.Error(), "function not implemented") {
			t.Skipf("bpf not available here (run: make chaos): %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// packet builds Ethernet + IP + UDP + payload. dns is the DNS message.
func packet(src string, dport uint16, dns []byte, opts ...func([]byte)) []byte {
	a := netip.MustParseAddr(src)
	var b []byte
	b = append(b, make([]byte, 12)...) // MACs
	udp := binary.BigEndian.AppendUint16(nil, 40000)
	udp = binary.BigEndian.AppendUint16(udp, dport)
	udp = binary.BigEndian.AppendUint16(udp, uint16(8+len(dns)))
	udp = append(udp, 0, 0)
	if a.Is4() {
		b = binary.BigEndian.AppendUint16(b, 0x0800)
		ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0}
		binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(dns)))
		s, d := a.As4(), [4]byte{192, 0, 2, 53}
		ip = append(ip, s[:]...)
		ip = append(ip, d[:]...)
		b = append(b, ip...)
	} else {
		b = binary.BigEndian.AppendUint16(b, 0x86dd)
		ip := []byte{0x60, 0, 0, 0, 0, 0, 17, 64}
		binary.BigEndian.PutUint16(ip[4:], uint16(8+len(dns)))
		s, d := a.As16(), netip.MustParseAddr("2001:db8::53").As16()
		ip = append(ip, s[:]...)
		ip = append(ip, d[:]...)
		b = append(b, ip...)
	}
	b = append(b, udp...)
	b = append(b, dns...)
	for _, o := range opts {
		o(b)
	}
	// BPF_PROG_TEST_RUN wants at least an Ethernet frame's worth.
	for len(b) < 64 {
		b = append(b, 0)
	}
	return b
}

var query = []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}

func verdicts(t *testing.T, f *Filter, pkt []byte, n int) (pass, drop int) {
	t.Helper()
	for range n {
		v, err := f.Run(pkt)
		if err != nil {
			t.Fatal(err)
		}
		switch v {
		case XDPPass:
			pass++
		case XDPDrop:
			drop++
		default:
			t.Fatalf("verdict %d", v)
		}
	}
	return pass, drop
}

func TestBudgetPerSourceNetwork(t *testing.T) {
	f := load(t, Config{})
	// 10/s with 1 s of burst: 1 + 10 pass, the rest of an instant flood drops.
	if p, d := verdicts(t, f, packet("192.0.2.7", 53, query), 100); p != 11 || d != 89 {
		t.Fatalf("flood from one /24: pass %d drop %d, want 11/89", p, d)
	}
	if p, _ := verdicts(t, f, packet("192.0.2.200", 53, query), 5); p != 0 {
		t.Fatalf("same /24 must share the budget: %d passed", p)
	}
	if p, _ := verdicts(t, f, packet("192.0.3.7", 53, query), 5); p != 5 {
		t.Fatalf("another /24 has its own budget: %d/5", p)
	}
	st := f.Stats()
	if st[0] != 16 || st[1] != 94 {
		t.Fatalf("stats pass %d drop_rate %d", st[0], st[1])
	}
}

func TestIPv6Prefix(t *testing.T) {
	f := load(t, Config{})
	verdicts(t, f, packet("2001:db8:0:100::1", 53, query), 50)
	if p, _ := verdicts(t, f, packet("2001:db8:0:1ff::99", 53, query), 5); p != 0 {
		t.Fatalf("same /56 must share the budget: %d passed", p)
	}
	if p, _ := verdicts(t, f, packet("2001:db8:0:200::1", 53, query), 5); p != 5 {
		t.Fatalf("another /56: %d/5", p)
	}
}

func TestPassAndDropRules(t *testing.T) {
	f := load(t, Config{Exempt: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
	resp := append([]byte(nil), query...)
	resp[2] |= 0x80
	for _, tc := range []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"other UDP port", packet("192.0.2.1", 123, query), XDPPass},
		{"DNS response sent to us", packet("192.0.2.1", 53, resp), XDPDrop},
		{"runt", packet("192.0.2.1", 53, query[:5]), XDPDrop},
		{"IPv4 fragment", packet("192.0.2.1", 53, query, func(b []byte) { b[14+6] = 0x20 }), XDPPass},
		{"TCP", packet("192.0.2.1", 53, query, func(b []byte) { b[14+9] = 6 }), XDPPass},
	} {
		if v, err := f.Run(tc.pkt); err != nil || v != tc.want {
			t.Errorf("%s: verdict %d, want %d (%v)", tc.name, v, tc.want, err)
		}
	}
	if p, _ := verdicts(t, f, packet("198.51.100.9", 53, query), 200); p != 200 {
		t.Fatalf("exempt network limited: %d/200", p)
	}
}

func TestLiveUpdate(t *testing.T) {
	f := load(t, Config{})
	verdicts(t, f, packet("192.0.2.1", 53, query), 100) // exhaust
	c := Config{Ports: []uint16{53}, QueriesPerSecond: 10, Burst: time.Second, V4Bits: 24, V6Bits: 56,
		Exempt: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if err := f.Update(c); err != nil {
		t.Fatal(err)
	}
	if p, _ := verdicts(t, f, packet("192.0.2.1", 53, query), 20); p != 20 {
		t.Fatalf("exemption added live: %d/20", p)
	}
	c.Exempt = nil
	if err := f.Update(c); err != nil {
		t.Fatal(err)
	}
	if p, _ := verdicts(t, f, packet("192.0.2.1", 53, query), 20); p != 0 {
		t.Fatalf("exemption removed live: %d/20 passed", p)
	}
}

// cookieQuery is a query for example. A with one OPT record carrying the
// given COOKIE option payload.
func cookieQuery(cookie []byte) []byte {
	m := []byte{0xab, 0xcd, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1}
	m = append(m, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1)
	m = append(m, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0)
	m = binary.BigEndian.AppendUint16(m, uint16(4+len(cookie)))
	m = append(m, 0, 10)
	m = binary.BigEndian.AppendUint16(m, uint16(len(cookie)))
	return append(m, cookie...)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 9018 appendix A, verbatim: client IP, secret, the server's clock and
// the full cookie (client | server) the client sends back.
var vectors = []struct {
	name, ip, secret string
	ts               int64
	cookie           string
}{
	{"A.1", "198.51.100.100", "e5e973e5a6b2a43f48e7dc849e37bfcf", 1559731985, "2464c4abcf10c957010000005cf79f111f8130c3eee29480"},
	{"A.2", "198.51.100.100", "e5e973e5a6b2a43f48e7dc849e37bfcf", 1559734385, "2464c4abcf10c957010000005cf7a871d4a564a1442aca77"},
	{"A.3", "203.0.113.203", "e5e973e5a6b2a43f48e7dc849e37bfcf", 1559734700, "fc93fc62807ddb86010000005cf7a9acf73a7810aca2381e"},
	{"A.3 request, reserved bytes set", "203.0.113.203", "e5e973e5a6b2a43f48e7dc849e37bfcf", 1559727985, "fc93fc62807ddb8601abcdef5cf78f71a314227b6679ebf5"},
	{"A.4 IPv6", "2001:db8:220:1:59de:d0f4:8769:82b8", "445536bcd2513298075a5d379663c962", 1559741961, "22681ab97d52c298010000005cf7c609a6bb79d16625507a"},
}

// cookieFilter loads the filter with a vector's secret and clock (plus
// skew) and a per-network budget high enough not to interfere.
func cookieFilter(t *testing.T, secret string, ts int64, skew time.Duration, extra func(*Config)) *Filter {
	c := Config{Cookies: true, QueriesPerSecond: 1e6, WallClock: func() time.Time { return time.Unix(ts, 0).Add(skew) }}
	copy(c.Secret[:], unhex(t, secret))
	if extra != nil {
		extra(&c)
	}
	return load(t, c)
}

func TestCookieVectors(t *testing.T) {
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			f := cookieFilter(t, v.secret, v.ts, time.Minute, nil)
			if r, err := f.Run(packet(v.ip, 53, cookieQuery(unhex(t, v.cookie)))); err != nil || r != XDPPass {
				t.Fatalf("verdict %d (%v)", r, err)
			}
			if st := f.Stats(); st[StatPassCookie] != 1 || st[StatPass] != 0 {
				t.Fatalf("the program did not accept the RFC's cookie: %v", st)
			}
		})
	}
}

func TestCookieRejects(t *testing.T) {
	v := vectors[0]
	good := unhex(t, v.cookie)
	flip := func(i int) []byte {
		b := append([]byte(nil), good...)
		b[i] ^= 1
		return b
	}
	other := append(append([]byte(nil), good[:8]...), 1, 2, 3, 4, 5, 6, 7, 8)
	compressed := cookieQuery(good)
	compressed[12], compressed[13] = 0xc0, 0x0c
	noOPT := cookieQuery(good)
	noOPT[11] = 0
	for _, tc := range []struct {
		name   string
		ip     string
		skew   time.Duration
		secret string
		dns    []byte
	}{
		{"another source address", "198.51.100.101", time.Minute, v.secret, cookieQuery(good)},
		{"older than an hour", v.ip, 3601 * time.Second, v.secret, cookieQuery(good)},
		{"more than 5 minutes ahead", v.ip, -301 * time.Second, v.secret, cookieQuery(good)},
		{"another secret", v.ip, time.Minute, "00000000000000000000000000000000", cookieQuery(good)},
		{"hash bit flipped", v.ip, time.Minute, v.secret, cookieQuery(flip(23))},
		{"client cookie bit flipped", v.ip, time.Minute, v.secret, cookieQuery(flip(0))},
		{"timestamp bit flipped", v.ip, time.Minute, v.secret, cookieQuery(flip(15))},
		{"server cookie version 2", v.ip, time.Minute, v.secret, cookieQuery(flip(8))},
		{"client cookie only", v.ip, time.Minute, v.secret, cookieQuery(good[:8])},
		{"another implementation's 8-byte server cookie", v.ip, time.Minute, v.secret, cookieQuery(other)},
		{"compressed question name", v.ip, time.Minute, v.secret, compressed},
		{"no additional record", v.ip, time.Minute, v.secret, noOPT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cookieFilter(t, tc.secret, v.ts, tc.skew, nil)
			if r, err := f.Run(packet(tc.ip, 53, tc.dns)); err != nil || r != XDPPass {
				t.Fatalf("verdict %d (%v): unproven queries pass when there is no global budget", r, err)
			}
			if st := f.Stats(); st[StatPassCookie] != 0 || st[StatPass] != 1 {
				t.Fatalf("accepted as proof: %v", st)
			}
		})
	}
}

// TestUnverifiedBudget runs repeats inside one BPF_PROG_TEST_RUN call, so
// they stay on one CPU and meet one per-CPU budget.
func TestUnverifiedBudget(t *testing.T) {
	v := vectors[0]
	f := cookieFilter(t, v.secret, v.ts, time.Minute, func(c *Config) { c.UnverifiedPerCPU = 10; c.Burst = time.Second })
	if _, _, err := f.Cost(packet("192.0.2.1", 53, query), 100); err != nil {
		t.Fatal(err)
	}
	st := f.Stats()
	if st[StatPass] != 11 || st[StatDropUnverified] != 89 {
		t.Fatalf("unproven flood at 10/s per CPU, burst 1 s: pass %d drop %d, want 11/89", st[StatPass], st[StatDropUnverified])
	}
	if _, _, err := f.Cost(packet(v.ip, 53, cookieQuery(unhex(t, v.cookie))), 50); err != nil {
		t.Fatal(err)
	}
	if st := f.Stats(); st[StatPassCookie] != 50 || st[StatDropUnverified] != 89 {
		t.Fatalf("proven queries must bypass the exhausted budget: %v", st)
	}
}

func TestProvenStillMeetNetworkBudget(t *testing.T) {
	v := vectors[0]
	f := cookieFilter(t, v.secret, v.ts, time.Minute, func(c *Config) { c.QueriesPerSecond = 10 })
	p, d := verdicts(t, f, packet(v.ip, 53, cookieQuery(unhex(t, v.cookie))), 100)
	if p != 11 || d != 89 {
		t.Fatalf("a proven but flooding network: pass %d drop %d, want 11/89", p, d)
	}
}

// vlan inserts 802.1Q/802.1ad tags after the MAC addresses.
func vlan(pkt []byte, tpids ...uint16) []byte {
	out := append([]byte(nil), pkt[:12]...)
	for _, tp := range tpids {
		out = binary.BigEndian.AppendUint16(out, tp)
		out = append(out, 0, 100)
	}
	return append(out, pkt[12:]...)
}

func TestLinkLayers(t *testing.T) {
	for _, tc := range []struct {
		name string
		l3   bool
		pkt  func([]byte) []byte
	}{
		{"802.1Q", false, func(b []byte) []byte { return vlan(b, 0x8100) }},
		{"802.1ad QinQ", false, func(b []byte) []byte { return vlan(b, 0x88a8, 0x8100) }},
		{"no link-layer header (WireGuard, IPIP)", true, func(b []byte) []byte { return append([]byte(nil), b[14:]...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := load(t, Config{L3: tc.l3})
			for _, src := range []string{"192.0.2.7", "2001:db8::7"} {
				if p, d := verdicts(t, f, tc.pkt(packet(src, 53, query)), 100); p != 11 || d != 89 {
					t.Fatalf("%s flood: pass %d drop %d, want 11/89", src, p, d)
				}
			}
		})
	}
}

// TestCostPerPacket measures the program in the kernel (the mean of 1M runs
// per path, timed by the kernel). It bounds each path loosely, to catch
// gross regressions; the numbers are for docs and capacity planning.
func TestCostPerPacket(t *testing.T) {
	v4, v6 := vectors[0], vectors[4]
	for _, tc := range []struct {
		name   string
		secret string
		ts     int64
		uv     float64
		pkt    []byte
	}{
		{"non-DNS UDP: pass", v4.secret, v4.ts, 0, packet("192.0.2.1", 123, query)},
		{"per-network budget: drop", v4.secret, v4.ts, 0, packet("192.0.2.1", 53, query)},
		{"no cookie, global budget: drop", v4.secret, v4.ts, 1, packet("192.0.2.1", 53, query)},
		{"client cookie only, global budget: drop", v4.secret, v4.ts, 1, packet("192.0.2.1", 53, cookieQuery(unhex(t, v4.cookie)[:8]))},
		{"valid IPv4 cookie: verify", v4.secret, v4.ts, 1, packet(v4.ip, 53, cookieQuery(unhex(t, v4.cookie)))},
		{"valid IPv6 cookie: verify", v6.secret, v6.ts, 1, packet(v6.ip, 53, cookieQuery(unhex(t, v6.cookie)))},
	} {
		f := cookieFilter(t, tc.secret, tc.ts, time.Minute, func(c *Config) {
			c.UnverifiedPerCPU = tc.uv
			if tc.name == "per-network budget: drop" {
				c.QueriesPerSecond = 1
			}
		})
		d, _, err := f.Cost(tc.pkt, 1_000_000)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%-42s %4d ns/packet", tc.name, d.Nanoseconds())
		if d > 5*time.Microsecond {
			t.Errorf("%s: %v per packet", tc.name, d)
		}
	}
}
