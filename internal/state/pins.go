package state

import (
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

// Pin is an operator's override of one backend address, set at run time
// without touching the configuration. HAProxy calls this set server state,
// Vinyl calls it backend.set_health.
type Pin uint32

const (
	// PinAuto follows the health check and the configured weight.
	PinAuto Pin = iota
	// PinUp answers the backend whatever the health check says, for a probe
	// that is wrong.
	PinUp
	// PinDrain never answers the backend, not even when everything is down
	// and the domain fails open. It does not count in its group's weight,
	// exactly like weight 0, so up_threshold sees the group without it.
	PinDrain
)

var pinNames = [...]string{PinAuto: "auto", PinUp: "up", PinDrain: "drain"}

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

// Pins holds the pin of every address, shared by all domains and by every
// configuration generation, so a reload keeps them. An address has one pin,
// because "take this machine out" means out of every domain.
//
// A Pins with a file writes every change to it and reads it at start, so
// pins survive a restart and a SIGUSR2 upgrade. Without a file they live in
// memory only.
type Pins struct {
	file  string
	mu    sync.Mutex
	cells map[netip.Addr]*atomic.Uint32
}

// OpenPins loads the pin file. A missing file is an empty set. An unreadable
// one is an error: starting without a pin the operator set could send traffic
// to a machine that was taken out on purpose. file "" keeps pins in memory.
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
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("pins file %s: %w", file, err)
	}
	for k, v := range m {
		a, err := netip.ParseAddr(k)
		if err != nil {
			return nil, fmt.Errorf("pins file %s: %w", file, err)
		}
		pin, ok := ParsePin(v)
		if !ok {
			return nil, fmt.Errorf("pins file %s: %s: unknown state %q", file, k, v)
		}
		p.cell(a.Unmap()).Store(uint32(pin))
	}
	return p, nil
}

// cell returns the address's pin cell, creating it. Cells are never removed,
// so a Backend can keep the pointer for the life of the process.
func (p *Pins) cell(a netip.Addr) *atomic.Uint32 {
	c := p.cells[a]
	if c == nil {
		c = new(atomic.Uint32)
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

// Set changes the pin of a and saves the file. If the file cannot be
// written the change is undone and the error returned, so memory and disk
// never disagree.
func (p *Pins) Set(a netip.Addr, pin Pin) error {
	if int(pin) >= len(pinNames) {
		return fmt.Errorf("invalid pin %d", pin)
	}
	a = a.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.cell(a)
	old := c.Swap(uint32(pin))
	if err := p.save(); err != nil {
		c.Store(old)
		return err
	}
	return nil
}

// List returns every address that is not on auto.
func (p *Pins) List() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.listLocked()
}

func (p *Pins) listLocked() map[string]string {
	m := map[string]string{}
	for a, c := range p.cells {
		if pin := Pin(c.Load()); pin != PinAuto {
			m[a.String()] = pin.String()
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
	raw, err := json.MarshalIndent(p.listLocked(), "", "  ")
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
