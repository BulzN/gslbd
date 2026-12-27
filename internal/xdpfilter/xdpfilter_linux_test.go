package xdpfilter

import (
	"errors"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// onCPU runs fn with the calling thread pinned to cpu. BPF_PROG_TEST_RUN
// executes on the CPU of the calling thread, so this is how a test chooses
// which per-CPU map slot the program uses.
func onCPU(t *testing.T, cpu int, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var old unix.CPUSet
	if err := unix.SchedGetaffinity(0, &old); err != nil {
		t.Skipf("sched_getaffinity: %v", err)
	}
	var set unix.CPUSet
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Skipf("sched_setaffinity(%d): %v", cpu, err)
	}
	defer func() { _ = unix.SchedSetaffinity(0, &old) }()
	fn()
}

func allowedCPUs(t *testing.T) []int {
	t.Helper()
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Skipf("sched_getaffinity: %v", err)
	}
	var out []int
	for i := range 1024 {
		if set.IsSet(i) {
			out = append(out, i)
		}
	}
	return out
}

// TestUnverifiedBudgetIsPerCPU characterises, and so documents, how the
// global budget for unproven queries behaves when receive-side scaling
// spreads traffic unevenly. Each CPU has its own bucket (no shared cache
// line, no atomics), so the budget the interface admits is the per-CPU rate
// times the number of CPUs that actually receive unproven traffic. Spread
// over N queues it admits N buckets; concentrated on one queue it admits one.
// The configured rate is a per-CPU rate and must be sized for the queues
// that carry traffic; see the xdp section of docs/cloud-native.md.
func TestUnverifiedBudgetIsPerCPU(t *testing.T) {
	cpus := allowedCPUs(t)
	if len(cpus) < 2 {
		t.Skip("needs two CPUs")
	}
	// 10/s per CPU with 1 s of burst: 11 unproven queries per CPU, then drops.
	// The per-network budget is set high so only the global one acts.
	cfg := func(c *Config) { c.UnverifiedPerCPU = 10; c.QueriesPerSecond = 1e6 }
	pkt := packet("192.0.2.1", 53, query)
	run := func(f *Filter, cpu, n int) {
		onCPU(t, cpu, func() {
			if _, _, err := f.Cost(pkt, n); err != nil {
				t.Fatal(err)
			}
		})
	}
	v := vectors[0]

	skewed := cookieFilter(t, v.secret, v.ts, 0, cfg)
	run(skewed, cpus[0], 200) // every unproven query lands on one CPU
	st := skewed.Stats()
	if st[StatPass] != 11 || st[StatDropUnverified] != 189 {
		t.Fatalf("one CPU: pass %d drop %d, want 11/189", st[StatPass], st[StatDropUnverified])
	}

	spread := cookieFilter(t, v.secret, v.ts, 0, cfg)
	run(spread, cpus[0], 100) // the same 200 queries, half on each of two CPUs
	run(spread, cpus[1], 100)
	st = spread.Stats()
	if st[StatPass] != 22 || st[StatDropUnverified] != 178 {
		t.Fatalf("two CPUs: pass %d drop %d, want 22/178", st[StatPass], st[StatDropUnverified])
	}
}

// TestLoadWithoutFrags: the program Attach falls back to when a driver
// refuses the multi-buffer flag must behave the same.
func TestLoadWithoutFrags(t *testing.T) {
	f := load(t, Config{noFrags: true})
	if f.Frags() {
		t.Fatal("loaded with the frags flag")
	}
	if p, d := verdicts(t, f, packet("192.0.2.7", 53, query), 100); p != 11 || d != 89 {
		t.Fatalf("pass %d drop %d, want 11/89", p, d)
	}
	g := load(t, Config{})
	if !g.Frags() {
		t.Skip("kernel loaded the program without the frags flag")
	}
}

// TestAttachRetriesWithoutFrags drives Attach's fallback: loopback has no
// native XDP, so forcing native mode fails the fragment-aware attempt, and
// Attach must try again without the flag and report both errors. (That a
// real driver without multi-buffer support then accepts the second attempt
// needs such a driver; none is available in this environment.)
func TestAttachRetriesWithoutFrags(t *testing.T) {
	_, err := Attach(Config{Interface: "lo", Mode: "native", QueriesPerSecond: 10, Burst: 1e9, V4Bits: 24, V6Bits: 56, Ports: []uint16{53}})
	if err == nil {
		t.Skip("loopback accepted a native attach")
	}
	if errors.Is(err, ErrNoProgram) { // make chaos builds it first
		t.Skip(err)
	}
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("no CAP_BPF/CAP_NET_ADMIN: %v", err)
	}
	if !strings.Contains(err.Error(), "fragment-aware") {
		t.Fatalf("the error does not show that the retry ran: %v", err)
	}
}

// TestAttachmentPassesOn hands an attached filter's place to the next one, and
// back to the first, as a failed upgrade does.
func TestAttachmentPassesOn(t *testing.T) {
	cfg := Config{Interface: "lo", Mode: "generic", QueriesPerSecond: 10, Burst: 1e9, V4Bits: 24, V6Bits: 56, Ports: []uint16{53}}
	attach := func(from *Filter, mode string) *Filter {
		t.Helper()
		c := cfg
		c.Mode = mode
		if from != nil {
			a, err := from.Attachment()
			if err != nil {
				t.Fatal(err)
			}
			c.Old = a
		}
		f, err := Attach(c)
		if errors.Is(err, ErrNoProgram) || errors.Is(err, os.ErrPermission) {
			t.Skip(err)
		}
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	place := func(f *Filter) link.ID { // checks that f's program is the one that runs
		t.Helper()
		at, err := f.link.Info()
		if err != nil {
			t.Fatal(err)
		}
		prog, err := f.objs.DNSFilter.Info()
		if err != nil {
			t.Fatal(err)
		}
		if id, _ := prog.ID(); id != at.Program || at.XDP().Ifindex == 0 {
			t.Fatalf("program %d is attached to interface %d, want %d", at.Program, at.XDP().Ifindex, id)
		}
		return at.ID
	}
	first := attach(nil, "generic")
	next := attach(first, "generic")
	at, err := first.link.Info()
	if err != nil {
		t.Fatal(err)
	}
	if at.ID != place(next) {
		t.Error("the second filter has a place of its own")
	}
	_ = next.Close() // it died before it was ready
	again := attach(first, "generic")
	_ = first.Close()
	was := place(again)
	other := attach(again, "auto") // lo has no native mode, so this is generic too
	if place(other) == was {
		t.Error("another mode took over the place")
	}
	_ = again.Close()
	place(other)

	// What stays the same until a restart, whatever a reload says.
	c := cfg
	c.Mode, c.Ports, c.QueriesPerSecond = "native", []uint16{54}, 20
	if err := other.Update(c); err != nil {
		t.Fatal(err)
	}
	if c := other.Config(); c.Mode != "auto" || c.Ports[0] != 53 || c.QueriesPerSecond != 20 {
		t.Errorf("after an update the filter runs with %+v", c)
	}
	// A failure leaves no file open that would keep the program attached.
	a, err := other.Attachment()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Attach(Config{Interface: "none", Old: a}); err == nil || a.File.Close() == nil {
		t.Errorf("an attachment is still open after %v", err)
	}
	_ = other.Close()
}

// TestBypassTakes checks which packets go to an AF_XDP socket. What the kernel
// would treat differently has to go to the kernel.
func TestBypassTakes(t *testing.T) {
	fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skip(err)
	}
	defer unix.Close(fd) //nolint:errcheck // a test
	if err := unix.SetsockoptInt(fd, unix.SOL_XDP, unix.XDP_RX_RING, 64); err != nil {
		t.Fatal(err)
	}
	mac := [6]byte{2, 0, 0, 0, 0, 1}
	f := load(t, Config{Interface: "lo", QueriesPerSecond: 1e9, Bypass: true, MAC: mac, Listen: []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53"), netip.MustParseAddrPort("127.0.0.1:53"),
	}, Ports: []uint16{53, 5353}})
	to := func(mac [6]byte) func([]byte) { return func(b []byte) { copy(b, mac[:]) } }
	const redirect = 4
	if v, err := f.Run(packet("192.0.2.7", 53, query, to(mac))); err != nil || v != XDPPass {
		t.Fatalf("without a socket: verdict %d, %v", v, err)
	}
	if err := f.SetSocket(0, fd); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"IPv4", packet("192.0.2.7", 53, query, to(mac)), redirect},
		{"IPv6", packet("2001:db8::7", 53, query, to(mac)), redirect},
		{"another MAC address, on a promiscuous interface", packet("192.0.2.7", 53, query, to([6]byte{2, 0, 0, 0, 0, 2})), XDPPass},
		{"broadcast", packet("192.0.2.7", 53, query, to([6]byte{255, 255, 255, 255, 255, 255})), XDPPass},
		{"another address", packet("192.0.2.7", 53, query, to(mac), func(b []byte) { b[14+19]++ }), XDPPass},
		{"loopback address", packet("192.0.2.7", 53, query, to(mac), func(b []byte) { copy(b[14+16:], []byte{127, 0, 0, 1}) }), XDPPass},
		{"a port without this address", packet("192.0.2.7", 5353, query, to(mac)), XDPPass},
		{"VLAN", vlan(packet("192.0.2.7", 53, query, to(mac)), 0x8100), XDPPass},
		{"IP length beyond the frame", packet("192.0.2.7", 53, query, to(mac), func(b []byte) { b[14+2] = 1 }), XDPPass},
		{"UDP length beyond the IP packet", packet("192.0.2.7", 53, query, to(mac), func(b []byte) { b[14+20+5]++ }), XDPPass},
	} {
		if v, err := f.Run(tc.pkt); err != nil || v != tc.want {
			t.Errorf("%s: verdict %d, want %d (%v)", tc.name, v, tc.want, err)
		}
	}
	f.NoSockets()
	if v, err := f.Run(packet("192.0.2.7", 53, query, to(mac))); err != nil || v != XDPPass {
		t.Errorf("after NoSockets: verdict %d, %v", v, err)
	}
}
