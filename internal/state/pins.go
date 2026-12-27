package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Pin is an operator's override of one backend's health, set at run time
// without touching the configuration. HAProxy calls this set server state,
// Vinyl calls it backend.set_health, gdnsd calls it admin_state.
type Pin uint32

const (
	// PinAuto follows the health check.
	PinAuto Pin = iota
	// PinUp answers the backend whatever the health check says, for a probe
	// that is wrong.
	PinUp
	// PinDrain never answers the backend, not even when everything is down
	// and the domain fails open. It does not count in its group's weight,
	// exactly like weight 0, so up_threshold sees the group without it.
	PinDrain
	// PinDown answers as if the health check failed: the backend counts in
	// its group's weight, so up_threshold sees a failure, and it comes back
	// when the domain fails open. It rehearses a failover exactly as a real
	// outage would run it. Use drain to keep a backend out for good.
	PinDown
)

var pinNames = [...]string{PinAuto: "auto", PinUp: "up", PinDrain: "drain", PinDown: "down"}

func (p Pin) String() string {
	if int(p) < len(pinNames) {
		return pinNames[p]
	}
	return "invalid"
}

// ParsePin converts a name written by String back to a Pin.
func ParsePin(s string) (Pin, bool) {
	for p, n := range pinNames {
		if n == s {
			return Pin(p), true
		}
	}
	return 0, false
}

// MarshalText writes the pin's name, so JSON carries "drain", not 2.
func (p Pin) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText is the inverse of MarshalText.
func (p *Pin) UnmarshalText(b []byte) error {
	v, ok := ParsePin(string(b))
	if !ok {
		return fmt.Errorf("unknown state %q", b)
	}
	*p = v
	return nil
}

// MaxWeightPercent bounds a weight override: at most ten times the
// configured weight.
const MaxWeightPercent = 1000

// Override is everything an operator set on one address: a pin and a weight
// in percent of the configured weight of each backend with that address, so
// one override means the same in domains that weigh the address differently.
// Weight 0 drains, as a configured weight 0 does.
type Override struct {
	State  Pin    `json:"state"`
	Weight uint32 `json:"weight"`
}

// NoOverride is the state of an address nobody has touched.
var NoOverride = Override{State: PinAuto, Weight: 100}

// String is the override as "drain/50%": state, then weight.
func (o Override) String() string { return fmt.Sprintf("%s/%d%%", o.State, o.Weight) }

// FullCapacity is the capacity, in percent, of an address nobody reports on.
const FullCapacity = 100

// Everything set on one address lives in one atomic uint32, so a query reads
// it in a single load and never sees half of an update: the pin in the low
// byte, the weight in the two above it, and the reported capacity on top.
func (o Override) cell(capacity uint32) uint32 {
	return uint32(o.State) | o.Weight<<8 | capacity<<24
}

func overrideOf(v uint32) Override { return Override{State: Pin(v & 0xff), Weight: v >> 8 & 0xffff} }

func capacityOf(v uint32) uint32 { return v >> 24 }

// noOverrideCell is NoOverride.cell(FullCapacity).
const noOverrideCell = uint32(PinAuto) | 100<<8 | FullCapacity<<24

func (o Override) valid() error {
	if int(o.State) >= len(pinNames) {
		return fmt.Errorf("invalid pin %d", o.State)
	}
	if o.Weight > MaxWeightPercent {
		return fmt.Errorf("weight %d%%: at most %d", o.Weight, MaxWeightPercent)
	}
	return nil
}

// Pins holds the override of every address, shared by all domains and by
// every configuration generation, so a reload keeps them. An address has one
// override, because "take this machine out" means out of every domain.
//
// A Pins with a file writes every change to it and reads it at start, so
// overrides survive a restart and a SIGUSR2 upgrade. Without a file they
// live in memory only. Each gslbd instance has its own set, unless the nodes
// share theirs, see Merge.
//
// Pins also holds the capacity reported for an address, see Report.
type Pins struct {
	file   string
	mu     sync.Mutex
	cells  map[netip.Addr]*atomic.Uint32
	leases map[netip.Addr]*lease // addresses reported below full capacity
	at     map[netip.Addr]int64  // when each override was set, see Stamped
	shared bool                  // the file keeps those times too
}

// lease is how long a report holds.
type lease struct {
	until time.Time
	timer *time.Timer
}

// OpenPins loads the pin file. A missing file is an empty set. An unreadable
// one is an error: starting without a pin the operator set could send traffic
// to a machine that was taken out on purpose. file "" keeps pins in memory.
//
// An entry is {"state": "drain", "weight": 100}, or the state alone as a
// string, which is what gslbd 0.1 wrote and what this one still writes for an
// entry with weight 100, so a rollback can read the file. Nodes that share
// their overrides add "at" to every entry, which 0.3 and older refuse to read.
func OpenPins(file string) (*Pins, error) {
	p := &Pins{file: file, cells: map[netip.Addr]*atomic.Uint32{}, leases: map[netip.Addr]*lease{}, at: map[netip.Addr]int64{}}
	if file == "" {
		return p, nil
	}
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("pins file %s: %w", file, err)
	}
	for k, v := range m {
		a, err := netip.ParseAddr(k)
		if err != nil {
			return nil, fmt.Errorf("pins file %s: %w", file, err)
		}
		// Without a time it is older than anything set since, but it is set.
		o := Stamped{Override: NoOverride, At: 1}
		if len(v) > 0 && v[0] == '"' {
			err = json.Unmarshal(v, &o.State)
		} else {
			dec := json.NewDecoder(bytes.NewReader(v))
			dec.DisallowUnknownFields()
			err = dec.Decode(&o)
		}
		if err == nil {
			err = o.valid(maxFileAt)
		}
		if err != nil {
			return nil, fmt.Errorf("pins file %s: %s: %w", file, k, err)
		}
		p.cell(a.Unmap()).Store(o.cell(FullCapacity))
		p.at[a.Unmap()] = o.At
	}
	return p, nil
}

// cell returns the address's cell, creating it. Cells are never removed, so
// a Backend can keep the pointer for the life of the process.
func (p *Pins) cell(a netip.Addr) *atomic.Uint32 {
	c := p.cells[a]
	if c == nil {
		c = new(atomic.Uint32)
		c.Store(noOverrideCell)
		p.cells[a] = c
	}
	return c
}

// Cell is cell for callers outside the lock, used when building a snapshot.
func (p *Pins) Cell(a netip.Addr) *atomic.Uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cell(a)
}

// Get returns the override of a: NoOverride when none was set.
func (p *Pins) Get(a netip.Addr) Override {
	p.mu.Lock()
	c := p.cells[a.Unmap()]
	p.mu.Unlock()
	if c == nil {
		return NoOverride
	}
	return overrideOf(c.Load())
}

// Set changes the pin of a and keeps its weight.
func (p *Pins) Set(a netip.Addr, pin Pin) error {
	return p.Update(a, func(o Override) (Override, bool) { o.State = pin; return o, true })
}

// Update replaces the override of a with f of the current one, unless f says
// false, and saves the file, as one step: two concurrent updates cannot lose
// each other's change. If the result is invalid or the file cannot be written,
// nothing changes and the error is returned, so memory and disk never disagree.
//
// Setting what is set already counts when the nodes share: a node that was cut
// off may hold an older change, and the last word is what was said last.
func (p *Pins) Update(a netip.Addr, f func(Override) (Override, bool)) error {
	a = a.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.cell(a)
	old, oldAt := c.Load(), p.at[a]
	o, set := f(overrideOf(old))
	if !set {
		return nil
	}
	if err := o.valid(); err != nil {
		return err
	}
	if o == overrideOf(old) && !p.shared {
		return nil
	}
	c.Store(o.cell(capacityOf(old)))
	p.stamp(a, max(time.Now().UnixMicro(), oldAt+1))
	if err := p.save(); err != nil {
		c.Store(old)
		p.stamp(a, oldAt)
		return err
	}
	return nil
}

// List returns every address whose override is not NoOverride.
func (p *Pins) List() map[string]Override {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := map[string]Override{}
	for a, c := range p.cells {
		if o := overrideOf(c.Load()); o != NoOverride {
			m[a.String()] = o
		}
	}
	return m
}

// Report sets how much of its weight a backend can serve now, in percent,
// as told by something that is neither a probe nor an operator: a controller
// that counts ready pods, or a backend about to stop. It returns the capacity
// from before.
//
// 0 is a veto: the backend is down whatever its probe says, and it comes back
// if the domain fails open. That is the lame duck state of Google's SRE book,
// a server that still answers but asks for no new clients. Between 0 and 100
// it scales the weight, as the capability score of the book's weighted round
// robin does.
//
// The report is a lease. Unless it is renewed within ttl the address goes
// back to FullCapacity, so a reporter that dies cannot keep a backend out,
// and the probe decides again. A timer ends the lease, not a clock read in the
// query path. Reports are not saved: after a restart the reporter's next
// renewal sets them again.
func (p *Pins) Report(a netip.Addr, capacity uint32, ttl time.Duration) (before uint32, err error) {
	if capacity > FullCapacity {
		return 0, fmt.Errorf("capacity %d%%: at most %d", capacity, FullCapacity)
	}
	if ttl <= 0 {
		return 0, fmt.Errorf("ttl %v: must be positive", ttl)
	}
	a = a.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	before = p.setCapacity(a, capacity)
	l := p.leases[a]
	switch {
	case capacity == FullCapacity: // the same as no report
		if l != nil {
			l.timer.Stop()
			delete(p.leases, a)
		}
	case l == nil:
		p.leases[a] = &lease{until: time.Now().Add(ttl), timer: time.AfterFunc(ttl, func() { p.lapse(a) })}
	default:
		l.until = time.Now().Add(ttl)
		l.timer.Reset(ttl)
	}
	return before, nil
}

// lapse ends the report on a, unless it was renewed while the timer fired.
func (p *Pins) lapse(a netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l := p.leases[a]; l == nil || time.Now().Before(l.until) {
		return
	}
	delete(p.leases, a)
	before := p.setCapacity(a, FullCapacity)
	slog.Warn("capacity report expired, it was not renewed in time", "addr", a, "capacity", before)
}

// setCapacity changes the capacity of a and keeps its override. p.mu is held,
// so the load and the store are one step.
func (p *Pins) setCapacity(a netip.Addr, capacity uint32) (before uint32) {
	c := p.cell(a)
	old := c.Load()
	c.Store(overrideOf(old).cell(capacity))
	return capacityOf(old)
}

// Report is one report in place, for the API.
type Report struct {
	Capacity uint32    `json:"capacity"`
	Expires  time.Time `json:"expires"`
}

// Reports returns every address reported below FullCapacity.
func (p *Pins) Reports() map[string]Report {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := make(map[string]Report, len(p.leases))
	for a, l := range p.leases {
		m[a.String()] = Report{Capacity: capacityOf(p.cells[a].Load()), Expires: l.until}
	}
	return m
}

// save writes the file through a temporary one and a rename, so a crash
// leaves the old or the new content and never half of it.
func (p *Pins) save() error {
	if p.file == "" {
		return nil
	}
	m := map[string]any{}
	for a, c := range p.cells {
		switch o := overrideOf(c.Load()); {
		case p.shared && p.at[a] != 0:
			m[a.String()] = Stamped{Override: o, At: p.at[a]}
		case o == NoOverride:
		case o.Weight == NoOverride.Weight:
			m[a.String()] = o.State // the 0.1 format, see OpenPins
		default:
			m[a.String()] = o
		}
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.file), ".pins-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // after a successful rename there is nothing to remove
	_, werr := tmp.Write(append(raw, '\n'))
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.file)
}
