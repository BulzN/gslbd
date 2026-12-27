package xdpfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/BulzN/gslbd/internal/telemetry"
)

// Config of the filter. Ports are the DNS ports to police (at most 4).
type Config struct {
	Interface        string
	Mode             string // auto, native, generic
	QueriesPerSecond float64
	Burst            time.Duration
	V4Bits, V6Bits   int
	Entries          int
	Exempt           []netip.Prefix
	Ports            []uint16

	// Cookies enables the server cookie check with Secret, the key gslbd
	// itself uses (RFC 9018).
	Cookies bool
	Secret  [16]byte
	// PrevSecret is also accepted while set (HasPrev), so a secret rotation
	// does not turn every client's cookie into an unproven query at once
	// (RFC 9018 section 5). It costs a second SipHash only on a miss.
	PrevSecret [16]byte
	HasPrev    bool
	// UnverifiedPerCPU is the budget, per receiving CPU, for queries
	// without a valid server cookie; 0: none.
	UnverifiedPerCPU float64
	// L3 is set for interfaces without a link-layer header, and MAC is the
	// address of the others; Attach sets both from the interface.
	L3  bool
	MAC [6]byte
	// WallClock replaces time.Now for cookie timestamps (tests).
	WallClock func() time.Time

	// Bypass hands queries for Listen that arrive for MAC to the sockets given to
	// SetSocket. An unspecified address stands for every address of the host.
	Bypass bool
	Listen []netip.AddrPort

	// Old is the attachment of the process before this one, or nil. If it is on
	// the same interface, Attach replaces its program and nothing else. A
	// driver starts its queues again when a first program comes or the last one
	// goes, and loses what is in them.
	Old *Attachment

	// noFrags loads the program without the multi-buffer flag. Attach sets
	// it for itself when a driver refuses the fragment-aware program.
	noFrags bool
}

// Attachment is the hold of an attached filter on its interface. The program
// stays attached while any process has it.
type Attachment struct {
	File *os.File
	Mode string
}

// Filter is a loaded (and, after Attach, attached) XDP program.
type Filter struct {
	objs   loaded
	link   link.Link
	frags  bool
	mu     sync.Mutex
	cfg    Config
	exempt map[netip.Prefix]bool
	own    map[addrPort]bool
	queues int // of the interface that can have a socket
	index  int // of the interface
	stop   chan struct{}
	done   chan struct{}
}

// xdpHasFrags is BPF_F_XDP_HAS_FRAGS (kernel 5.18).
const xdpHasFrags = 1 << 5

// Load loads the program and its maps without attaching it. Needs
// CAP_BPF (and CAP_NET_ADMIN to attach).
func Load(c Config) (*Filter, error) {
	spec, err := program()
	if err != nil {
		return nil, err
	}
	if c.Entries > 0 {
		spec.Maps["tat"].MaxEntries = uint32(c.Entries) //nolint:gosec // validated
	}
	queues := 1
	if c.Bypass {
		queues = max(1, socketQueues(c.Interface))
	}
	spec.Maps["xsks"].MaxEntries = uint32(queues) //nolint:gosec // small and positive
	f := &Filter{queues: queues, own: map[addrPort]bool{}, exempt: map[netip.Prefix]bool{}, stop: make(chan struct{}), done: make(chan struct{})}
	prog := spec.Programs["dns_filter"]
	if c.noFrags {
		prog.Flags &^= xdpHasFrags
	}
	f.frags = prog.Flags&xdpHasFrags != 0
	err = spec.LoadAndAssign(&f.objs, nil)
	if err != nil && f.frags {
		// Kernels before 5.18 reject fragment-aware programs.
		prog.Flags &^= xdpHasFrags
		if spec.LoadAndAssign(&f.objs, nil) == nil {
			err, f.frags = nil, false
		}
	}
	if err != nil {
		return nil, fmt.Errorf("load XDP program (needs CAP_BPF and kernel >= 5.12): %w", err)
	}
	if err := f.Update(c); err != nil {
		_ = f.objs.Close()
		return nil, err
	}
	go f.keepClock()
	return f, nil
}

// Frags reports whether the program was loaded fragment-aware.
func (f *Filter) Frags() bool { return f.frags }

// keepClock refreshes the program's wall-clock offset, which cookie
// timestamps are checked against, as NTP slews the clock.
func (f *Filter) keepClock() {
	defer close(f.done)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-f.stop:
			return
		case <-t.C:
			f.mu.Lock()
			_ = f.putSettings(f.cfg)
			_ = f.putOwn(f.cfg) // an address may have come or gone
			f.mu.Unlock()
		}
	}
}

// Config returns what the filter runs with.
func (f *Filter) Config() Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg
}

// Update applies new limits and exempt networks to the running program;
// nothing is detached or reloaded. What belongs to the attachment or to the
// sockets of the server stays as it is.
//
// The program reads the settings struct while this writes it, and a map
// update is not atomic over the whole struct. A reader can therefore see a
// mix of old and new fields for the few nanoseconds of one update. The
// fields that matter, the cookie keys, fail closed: a half-written key makes
// a cookie look unproven, and the query meets the global budget instead of
// passing as proven. No update makes the program more permissive by tearing.
func (f *Filter) Update(c Config) error {
	if len(c.Ports) == 0 || len(c.Ports) > 4 {
		return errors.New("xdp: 1 to 4 DNS ports")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.link != nil {
		was := f.cfg
		c.Interface, c.Mode, c.L3, c.MAC, c.Entries, c.noFrags = was.Interface, was.Mode, was.L3, was.MAC, was.Entries, was.noFrags
		c.Listen, c.Ports, c.Bypass = was.Listen, was.Ports, was.Bypass && c.Bypass // can be turned off
	}
	if err := f.putSettings(c); err != nil {
		return err
	}
	if err := f.putOwn(c); err != nil {
		return err
	}
	f.cfg = c
	want := map[netip.Prefix]bool{}
	for _, p := range c.Exempt {
		p = p.Masked()
		want[p] = true
		if !f.exempt[p] {
			if err := f.putExempt(p); err != nil {
				return err
			}
		}
	}
	for p := range f.exempt {
		if !want[p] {
			if err := f.deleteExempt(p); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	f.exempt = want
	return nil
}

func wall(c Config) time.Time {
	if c.WallClock != nil {
		return c.WallClock()
	}
	return time.Now()
}

// putSettings writes c to the program's settings, with a fresh wall-clock
// offset. Call with f.mu held.
func (f *Filter) putSettings(c Config) error {
	s := settings{
		PeriodNs:     uint64(float64(time.Second) / c.QueriesPerSecond),
		BurstNs:      uint64(c.Burst), //nolint:gosec // positive, validated
		UvBurstNs:    uint64(c.Burst), //nolint:gosec // positive, validated
		WallOffsetNs: wall(c).UnixNano() - monotonicNow(),
		K0:           binary.LittleEndian.Uint64(c.Secret[0:8]),
		K1:           binary.LittleEndian.Uint64(c.Secret[8:16]),
	}
	if c.HasPrev {
		s.HasPrev = 1
		s.Pk0 = binary.LittleEndian.Uint64(c.PrevSecret[0:8])
		s.Pk1 = binary.LittleEndian.Uint64(c.PrevSecret[8:16])
	}

	if c.UnverifiedPerCPU > 0 {
		s.UvPeriodNs = uint64(float64(time.Second) / c.UnverifiedPerCPU)
	}
	if c.Cookies {
		s.Cookies = 1
	}
	if c.L3 {
		s.L3 = 1
	}
	if c.Bypass {
		s.Bypass = 1
	}
	// The IPv6 prefix as two 64-bit masks, in memory (network) order, so the
	// program masks an address with two loads and two ANDs.
	var m6 [16]byte
	copy(m6[:], net.CIDRMask(c.V6Bits, 128))
	s.V6MaskHi = binary.NativeEndian.Uint64(m6[0:8])
	s.V6MaskLo = binary.NativeEndian.Uint64(m6[8:16])
	m4 := net.CIDRMask(c.V4Bits, 32)
	s.V4Mask = binary.NativeEndian.Uint32(m4) // compared with the raw network-order address
	for i := range s.Mac {
		s.Mac[i] = binary.NativeEndian.Uint16(c.MAC[2*i:])
	}
	for i, p := range c.Ports {
		s.Ports[i] = binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, p))
	}
	return f.objs.SettingsMap.Put(uint32(0), s)
}

// putOwn makes the program's list of addresses equal to c.Listen. Call with
// f.mu held.
func (f *Filter) putOwn(c Config) error {
	want := map[addrPort]bool{}
	if c.Bypass {
		for _, l := range c.Listen {
			hosts := []netip.Addr{l.Addr()}
			if l.Addr().IsUnspecified() {
				hosts = hostAddrs(l.Addr().Is4())
			}
			for _, a := range hosts {
				if a.IsLoopback() { // nobody may send to it from outside
					continue
				}
				want[addrPort{Addr: a.As16(), Port: [2]uint8(binary.BigEndian.AppendUint16(nil, l.Port()))}] = true
			}
		}
	}
	for k := range want {
		if !f.own[k] {
			if err := f.objs.Own.Put(k, uint8(1)); err != nil {
				return fmt.Errorf("xdp: listen address: %w", err)
			}
		}
	}
	for k := range f.own {
		if !want[k] {
			_ = f.objs.Own.Delete(k)
		}
	}
	f.own = want
	return nil
}

// hostAddrs lists the unicast addresses of this host.
func hostAddrs(only4 bool) []netip.Addr {
	addrs, _ := net.InterfaceAddrs()
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && (ip.Unmap().Is4() || !only4) {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// Queues returns the index of the interface and how many of its queues can have a
// socket, or why none can.
func (f *Filter) Queues() (ifindex, queues int, err error) {
	return f.index, f.queues, noBypass(f.index, f.Config().L3)
}

// SetSocket gives the queries of one receive queue to an AF_XDP socket.
func (f *Filter) SetSocket(queue, fd int) error {
	return f.objs.Xsks.Put(uint32(queue), uint32(fd)) //nolint:gosec // both small and not negative
}

// NoSockets sends all queries to the kernel's network stack again.
func (f *Filter) NoSockets() {
	for q := range f.queues {
		_ = f.objs.Xsks.Delete(uint32(q)) //nolint:gosec // small and not negative
	}
}

func (f *Filter) putExempt(p netip.Prefix) error {
	if p.Addr().Is4() {
		a := p.Addr().As4()
		return f.objs.Exempt4.Put(lpm4{Prefixlen: uint32(p.Bits()), Addr: binary.NativeEndian.Uint32(a[:])}, uint8(1)) //nolint:gosec // <= 32
	}
	return f.objs.Exempt6.Put(lpm6{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}, uint8(1)) //nolint:gosec // <= 128
}

func (f *Filter) deleteExempt(p netip.Prefix) error {
	if p.Addr().Is4() {
		a := p.Addr().As4()
		return f.objs.Exempt4.Delete(lpm4{Prefixlen: uint32(p.Bits()), Addr: binary.NativeEndian.Uint32(a[:])}) //nolint:gosec // <= 32
	}
	return f.objs.Exempt6.Delete(lpm6{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}) //nolint:gosec // <= 128
}

// Run executes the program once on a packet (BPF_PROG_TEST_RUN) and
// returns the XDP verdict. For tests.
func (f *Filter) Run(pkt []byte) (uint32, error) {
	return f.objs.DNSFilter.Run(&ebpf.RunOptions{Data: pkt})
}

// Cost runs the program n times on pkt in the kernel and returns the mean
// time per run, as the kernel measures it, and the last verdict.
func (f *Filter) Cost(pkt []byte, n int) (time.Duration, uint32, error) {
	v, d, err := f.objs.DNSFilter.Benchmark(pkt, n, nil)
	return d, v, err
}

// Verdicts returned by Run.
const (
	XDPDrop = 1
	XDPPass = 2
)

// Stats counters, in filter.c order.
var statNames = [...]string{"pass", "drop_rate", "drop_invalid", "exempt", "pass_cookie", "drop_unverified"}

// Stats indexes.
const (
	StatPass = iota
	StatDropRate
	StatDropInvalid
	StatExempt
	StatPassCookie
	StatDropUnverified
)

// Stats sums the per-CPU counters.
func (f *Filter) Stats() [len(statNames)]uint64 {
	var out [len(statNames)]uint64
	for i := range out {
		var per []uint64
		if f.objs.Stats.Lookup(uint32(i), &per) == nil { //nolint:gosec // < 4
			for _, v := range per {
				out[i] += v
			}
		}
	}
	return out
}

// Collect reports the filter's verdicts (fixed cardinality: 6 series).
func (f *Filter) Collect(add func(telemetry.Metric)) {
	st := f.Stats()
	pts := make([]telemetry.Point, len(st))
	for i, v := range st {
		pts[i] = telemetry.Point{Attrs: []telemetry.Attr{{Key: "action", Value: statNames[i]}}, Value: int64(v)} //nolint:gosec // counters fit
	}
	add(telemetry.Metric{Name: "gslb.xdp.packets", Unit: "{packet}", Help: "DNS packets seen by the XDP pre-filter, by verdict.", Kind: telemetry.Sum, Points: pts})
}

// Close detaches the program and frees its maps.
func (f *Filter) Close() error {
	close(f.stop)
	<-f.done
	var err error
	if f.link != nil {
		err = f.link.Close()
	}
	return errors.Join(err, f.objs.Close())
}
