package xdpfilter

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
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
// verifier, the real JIT and real maps, no interface needed. Needs CAP_BPF.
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
	if errors.Is(err, ErrNoProgram) { // make chaos builds it first, or fails
		t.Skip(err)
	}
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
		{"IPv6, per-network budget: drop", v4.secret, v4.ts, 0, packet("2001:db8:1:2::3", 53, query)},
		{"IPv4, per-network drop, exempt list set", v4.secret, v4.ts, 0, packet("192.0.2.1", 53, query)},
		{"IPv6, per-network drop, exempt list set", v4.secret, v4.ts, 0, packet("2001:db8:1:2::3", 53, query)},
		{"valid IPv4 cookie: verify", v4.secret, v4.ts, 1, packet(v4.ip, 53, cookieQuery(unhex(t, v4.cookie)))},
		{"forged IPv4 cookie (fresh, bad MAC): verify, reject", v4.secret, v4.ts, 1, packet(v4.ip, 53, cookieQuery(forged(unhex(t, v4.cookie))))},
		{"forged IPv4 cookie, previous secret set: two hashes", v4.secret, v4.ts, 1, packet(v4.ip, 53, cookieQuery(forged(unhex(t, v4.cookie))))},
		{"valid IPv6 cookie: verify", v6.secret, v6.ts, 1, packet(v6.ip, 53, cookieQuery(unhex(t, v6.cookie)))},
	} {
		f := cookieFilter(t, tc.secret, tc.ts, time.Minute, func(c *Config) {
			c.UnverifiedPerCPU = tc.uv
			if strings.Contains(tc.name, "per-network") {
				c.QueriesPerSecond = 1
			}
			if strings.Contains(tc.name, "previous secret") {
				c.HasPrev = true
				c.PrevSecret = c.Secret
				c.PrevSecret[0] ^= 1
			}
			if strings.Contains(tc.name, "exempt list set") {
				c.Exempt = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:ffff::/48")}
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

// forged keeps a cookie well formed (version, fresh timestamp) and ruins
// its MAC, so the program pays for the hash and then rejects it.
func forged(c []byte) []byte {
	out := append([]byte(nil), c...)
	out[len(out)-1] ^= 0xff
	return out
}

// flipBit toggles bit n (0 is the most significant) of an address.
func flipBit(a netip.Addr, n int) netip.Addr {
	b := a.AsSlice()
	b[n/8] ^= 0x80 >> (n % 8)
	out, _ := netip.AddrFromSlice(b)
	return out
}

// TestPrefixMasks sweeps the prefix lengths of both families, including
// the ones that cross the program's two 64-bit IPv6 halves (/60, /64, /65,
// /96) and a partial byte (/20, /60). An address that differs from the
// source only in the first bit outside the prefix shares its budget; one
// that differs in the last bit inside the prefix has its own.
func TestPrefixMasks(t *testing.T) {
	for _, tc := range []struct {
		base string
		bits []int
	}{
		{"192.0.2.77", []int{8, 16, 20, 24, 31, 32}},
		{"2001:db8:abcd:ef01:2345:6789:abcd:ef01", []int{16, 32, 48, 56, 60, 64, 65, 96, 127, 128}},
	} {
		base := netip.MustParseAddr(tc.base)
		for _, bits := range tc.bits {
			t.Run(fmt.Sprintf("v%d/%d", map[bool]int{true: 4, false: 6}[base.Is4()], bits), func(t *testing.T) {
				c := Config{V4Bits: 24, V6Bits: 56}
				if base.Is4() {
					c.V4Bits = bits
				} else {
					c.V6Bits = bits
				}
				f := load(t, c)
				if p, d := verdicts(t, f, packet(base.String(), 53, query), 60); p != 11 || d != 49 {
					t.Fatalf("source: pass %d drop %d, want 11/49", p, d)
				}
				if bits < base.BitLen() {
					same := flipBit(base, bits) // first bit outside the prefix
					if p, _ := verdicts(t, f, packet(same.String(), 53, query), 5); p != 0 {
						t.Fatalf("%s differs only outside the /%d: it must share the budget, %d passed", same, bits, p)
					}
				}
				other := flipBit(base, bits-1) // last bit inside the prefix
				if p, _ := verdicts(t, f, packet(other.String(), 53, query), 5); p != 5 {
					t.Fatalf("%s differs inside the /%d: it needs its own budget, %d/5 passed", other, bits, p)
				}
			})
		}
	}
}

// TestPreviousSecret: during a rotation (RFC 9018 section 5) a cookie made
// with the previous secret must still prove its source, or every client
// becomes unproven at once and meets the global budget together. Without a
// previous secret configured it must not.
func TestPreviousSecret(t *testing.T) {
	v := vectors[0] // made with secret e5e9...
	const other = "00112233445566778899aabbccddeeff"
	for _, tc := range []struct {
		name     string
		cur, old string
		hasPrev  bool
		want     bool
	}{
		{"current secret", v.secret, other, true, true},
		{"previous secret during rotation", other, v.secret, true, true},
		{"previous secret, no rotation configured", other, v.secret, false, false},
		{"neither secret", other, "ffeeddccbbaa99887766554433221100", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cookieFilter(t, tc.cur, v.ts, time.Minute, func(c *Config) {
				copy(c.PrevSecret[:], unhex(t, tc.old))
				c.HasPrev = tc.hasPrev
			})
			if r, err := f.Run(packet(v.ip, 53, cookieQuery(unhex(t, v.cookie)))); err != nil || r != XDPPass {
				t.Fatalf("verdict %d (%v)", r, err)
			}
			if got := f.Stats()[StatPassCookie] == 1; got != tc.want {
				t.Fatalf("accepted as proof: %v, want %v (%v)", got, tc.want, f.Stats())
			}
		})
	}
}

// TestL3VersionCheck: on an interface without a link-layer header the first
// nibble says which IP version follows. Anything but 4 and 6 is not ours to
// police, and must not consume a budget or be counted.
func TestL3VersionCheck(t *testing.T) {
	f := load(t, Config{L3: true})
	for _, ver := range []byte{0, 1, 5, 7, 15} {
		pkt := packet("192.0.2.1", 53, query)[14:]
		pkt[0] = ver<<4 | pkt[0]&0x0f
		for range 30 {
			if v, err := f.Run(pkt); err != nil || v != XDPPass {
				t.Fatalf("version %d: verdict %d (%v), want pass", ver, v, err)
			}
		}
	}
	if st := f.Stats(); st != [len(st)]uint64{} {
		t.Fatalf("a non-IP packet was counted or limited: %v", st)
	}
}

// TestShortFirstBuffer: with xdp.frags a driver hands the program only the
// first buffer, so the DNS header may be cut off by the buffer, not by the
// packet. The UDP length decides whether it is a runt; a short first buffer
// alone must never drop (the pre-change program did, a latent bug for
// jumbo-MTU drivers). A genuinely short UDP length still drops.
func TestShortFirstBuffer(t *testing.T) {
	f := load(t, Config{QueriesPerSecond: 1e6})
	full := packet("192.0.2.1", 53, query)
	cut := append([]byte(nil), full[:14+20+8+4]...) // headers and 4 bytes of the DNS header
	binary.BigEndian.PutUint16(cut[14+20+4:], 8+40) // UDP length: a 40-byte message exists
	if v, err := f.Run(cut); err != nil {
		t.Skipf("kernel refuses a %d-byte test packet: %v", len(cut), err)
	} else if v != XDPPass {
		t.Fatalf("first buffer cut inside a 40-byte message: verdict %d, want pass", v)
	}
	if st := f.Stats(); st[StatDropInvalid] != 0 {
		t.Fatalf("dropped as invalid: %v", st)
	}
	runt := append([]byte(nil), full...)
	binary.BigEndian.PutUint16(runt[14+20+4:], 8+11) // UDP length: 11 bytes, not a DNS header
	if v, err := f.Run(runt); err != nil || v != XDPDrop {
		t.Fatalf("UDP length of 11: verdict %d (%v), want drop", v, err)
	}
}

// cookieQueryName is cookieQuery for an arbitrary question name (wire form).
func cookieQueryName(name, cookie []byte) []byte {
	m := []byte{0xab, 0xcd, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1}
	m = append(m, name...)
	m = append(m, 0, 1, 0, 1)
	m = append(m, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0)
	m = binary.BigEndian.AppendUint16(m, uint16(4+len(cookie)))
	m = append(m, 0, 10)
	m = binary.BigEndian.AppendUint16(m, uint16(len(cookie)))
	return append(m, cookie...)
}

// TestQuestionNameBound: a question name is at most 255 bytes (RFC 1035
// section 2.3.4). A longer one is malformed however valid its cookie looks:
// it must not count as proof, and the label walk must stop early instead of
// spending its full 128 iterations on a crafted packet.
func TestQuestionNameBound(t *testing.T) {
	v := vectors[0]
	ck := unhex(t, v.cookie)
	long := func(labels int) []byte { // labels x (1 length byte + 4)
		var n []byte
		for range labels {
			n = append(n, 4, 'a', 'b', 'c', 'd')
		}
		return append(n, 0)
	}
	for _, tc := range []struct {
		name   string
		labels int
		proof  bool
	}{
		{"a 251-byte name is legal", 50, true}, // 50*5+1 = 251
		{"a 256-byte name is not", 51, false},  // 51*5+1 = 256
		{"a 600-byte name is not", 120, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cookieFilter(t, v.secret, v.ts, time.Minute, nil)
			if r, err := f.Run(packet(v.ip, 53, cookieQueryName(long(tc.labels), ck))); err != nil || r != XDPPass {
				t.Fatalf("verdict %d (%v)", r, err)
			}
			if got := f.Stats()[StatPassCookie] == 1; got != tc.proof {
				t.Fatalf("accepted as proof: %v, want %v", got, tc.proof)
			}
		})
	}
}
