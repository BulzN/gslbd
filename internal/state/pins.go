package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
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

// An Override lives in one atomic uint32, so a query reads pin and weight in
// a single load and never sees half of an update: the pin in the low byte,
// the weight above it.
func (o Override) cell() uint32 { return uint32(o.State) | o.Weight<<8 }

func overrideOf(v uint32) Override { return Override{State: Pin(v & 0xff), Weight: v >> 8} }

// noOverrideCell is NoOverride.cell().
const noOverrideCell = uint32(PinAuto) | 100<<8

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
// live in memory only. Each gslbd instance has its own: an override set on
// one node is not sent to its peers.
type Pins struct {
	file  string
	mu    sync.Mutex
	cells map[netip.Addr]*atomic.Uint32
}

// OpenPins loads the pin file. A missing file is an empty set. An unreadable
// one is an error: starting without a pin the operator set could send traffic
// to a machine that was taken out on purpose. file "" keeps pins in memory.
//
// An entry is {"state": "drain", "weight": 100}, or the state alone as a
// string, which is what gslbd 0.1 wrote and what this one still writes for an
// entry with weight 100, so a rollback can read the file.
func OpenPins(file string) (*Pins, error) {
	p := &Pins{file: file, cells: map[netip.Addr]*atomic.Uint32{}}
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
		o := NoOverride
		if len(v) > 0 && v[0] == '"' {
			err = json.Unmarshal(v, &o.State)
		} else {
			dec := json.NewDecoder(bytes.NewReader(v))
			dec.DisallowUnknownFields()
			err = dec.Decode(&o)
		}
		if err == nil {
			err = o.valid()
		}
		if err != nil {
			return nil, fmt.Errorf("pins file %s: %s: %w", file, k, err)
		}
		p.cell(a.Unmap()).Store(o.cell())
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
	return p.Update(a, func(o Override) Override { o.State = pin; return o })
}

// Update replaces the override of a with f of the current one, and saves the
// file, as one step: two concurrent updates cannot lose each other's change.
// If the result is invalid or the file cannot be written, nothing changes and
// the error is returned, so memory and disk never disagree.
func (p *Pins) Update(a netip.Addr, f func(Override) Override) error {
	a = a.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.cell(a)
	old := c.Load()
	o := f(overrideOf(old))
	if err := o.valid(); err != nil {
		return err
	}
	c.Store(o.cell())
	if err := p.save(); err != nil {
		c.Store(old)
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

// save writes the file through a temporary one and a rename, so a crash
// leaves the old or the new content and never half of it.
func (p *Pins) save() error {
	if p.file == "" {
		return nil
	}
	m := map[string]any{}
	for a, c := range p.cells {
		switch o := overrideOf(c.Load()); {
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
