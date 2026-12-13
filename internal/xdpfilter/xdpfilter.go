package xdpfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"cng-gslb/internal/telemetry"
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
	// UnverifiedPerCPU is the budget, per receiving CPU, for queries
	// without a valid server cookie; 0: none.
	UnverifiedPerCPU float64
	// L3 is set for interfaces without a link-layer header; Attach sets it
	// from the interface type.
	L3 bool
	// WallClock replaces time.Now for cookie timestamps (tests).
	WallClock func() time.Time
}

// Filter is a loaded (and, after Attach, attached) XDP program.
type Filter struct {
	objs   filterObjects
	link   link.Link
	frags  bool
	mu     sync.Mutex
	cfg    Config
	exempt map[netip.Prefix]bool
	stop   chan struct{}
	done   chan struct{}
}

// xdpHasFrags is BPF_F_XDP_HAS_FRAGS (kernel 5.18).
const xdpHasFrags = 1 << 5

// Load loads the program and its maps without attaching it. Needs
// CAP_BPF (and CAP_NET_ADMIN to attach).
func Load(c Config) (*Filter, error) {
	spec, err := loadFilter()
	if err != nil {
		return nil, err
	}
	if c.Entries > 0 {
		spec.Maps["tat"].MaxEntries = uint32(c.Entries) //nolint:gosec // validated
	}
	f := &Filter{exempt: map[netip.Prefix]bool{}, stop: make(chan struct{}), done: make(chan struct{})}
	prog := spec.Programs["dns_filter"]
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
			f.mu.Unlock()
		}
	}
}

// Update applies new limits and exempt networks to the running program;
// nothing is detached or reloaded.
func (f *Filter) Update(c Config) error {
	if len(c.Ports) == 0 || len(c.Ports) > 4 {
		return errors.New("xdp: 1 to 4 DNS ports")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.link != nil {
		c.L3 = f.cfg.L3 // a property of the attached interface
	}
	if err := f.putSettings(c); err != nil {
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
	s := filterSettings{
		PeriodNs:     uint64(float64(time.Second) / c.QueriesPerSecond),
		BurstNs:      uint64(c.Burst),      //nolint:gosec // positive, validated
		UvBurstNs:    uint64(c.Burst),      //nolint:gosec // positive, validated
		V6Bytes:      uint32(c.V6Bits / 8), //nolint:gosec // <= 16
		WallOffsetNs: wall(c).UnixNano() - monotonicNow(),
		Secret:       c.Secret,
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
	if r := c.V6Bits % 8; r != 0 {
		s.V6Tail = byte(0xff << (8 - r))
	}
	m4 := net.CIDRMask(c.V4Bits, 32)
	s.V4Mask = binary.NativeEndian.Uint32(m4) // compared with the raw network-order address
	for i, p := range c.Ports {
		s.Ports[i] = binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, p))
	}
	return f.objs.SettingsMap.Put(uint32(0), s)
}

func (f *Filter) putExempt(p netip.Prefix) error {
	if p.Addr().Is4() {
		a := p.Addr().As4()
		return f.objs.Exempt4.Put(filterLpm4{Prefixlen: uint32(p.Bits()), Addr: binary.NativeEndian.Uint32(a[:])}, uint8(1)) //nolint:gosec // <= 32
	}
	return f.objs.Exempt6.Put(filterLpm6{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}, uint8(1)) //nolint:gosec // <= 128
}

func (f *Filter) deleteExempt(p netip.Prefix) error {
	if p.Addr().Is4() {
		a := p.Addr().As4()
		return f.objs.Exempt4.Delete(filterLpm4{Prefixlen: uint32(p.Bits()), Addr: binary.NativeEndian.Uint32(a[:])}) //nolint:gosec // <= 32
	}
	return f.objs.Exempt6.Delete(filterLpm6{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}) //nolint:gosec // <= 128
}

// Run executes the program once on a packet (BPF_PROG_TEST_RUN) and
// returns the XDP verdict. For tests.
func (f *Filter) Run(pkt []byte) (uint32, error) {
	return f.objs.DnsFilter.Run(&ebpf.RunOptions{Data: pkt})
}

// Cost runs the program n times on pkt in the kernel and returns the mean
// time per run, as the kernel measures it, and the last verdict.
func (f *Filter) Cost(pkt []byte, n int) (time.Duration, uint32, error) {
	v, d, err := f.objs.DnsFilter.Benchmark(pkt, n, nil)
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
