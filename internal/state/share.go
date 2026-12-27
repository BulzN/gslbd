package state

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Stamped is an override and when it was set: a last-writer-wins register,
// the simplest replicated data type that converges without coordination
// (Shapiro et al., "Conflict-Free Replicated Data Types", 2011). Nodes copy
// each other's registers and keep the newest. The order of copies, repeats and
// lost ones do not matter, and no node is the primary.
//
// At is Unix time in microseconds, except that it always moves past the value
// it replaces. So whoever changes what they see wins, however wrong the clocks
// are, and clocks only decide between changes made at the same time on nodes
// that had not heard of each other (Lamport 1978, and the hybrid clocks of
// Kulkarni et al. 2014).
type Stamped struct {
	Override
	At int64 `json:"at"`
}

// newer orders registers: by time, then by value, so that every node keeps the
// same one of two that were set in the same microsecond.
func (s Stamped) newer(than Stamped) bool {
	if s.At != than.At {
		return s.At > than.At
	}
	return s.cell(0) > than.cell(0)
}

// Latest times that are accepted. No clock gets near them. The one for the
// file leaves room for every change made here after taking over the latest a
// peer may send, so a broken peer cannot make a file that does not load.
const (
	maxPeerAt = 1 << 55 // the year 3111
	maxFileAt = 1 << 60
)

func (s Stamped) valid(latest int64) error {
	if s.At < 1 || s.At > latest {
		return fmt.Errorf("time %d", s.At)
	}
	return s.Override.valid()
}

// stamp sets the time of a, where 0 is an address that was never overridden.
func (p *Pins) stamp(a netip.Addr, at int64) {
	if at == 0 {
		delete(p.at, a)
	} else {
		p.at[a] = at
	}
}

// Merged is an override that Merge took over.
type Merged struct {
	Addr     netip.Addr
	From, To Override
}

// Share says whether this node shares its overrides, and with it whether the
// pins file keeps their times.
func (p *Pins) Share(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shared = on
}

// Shared returns what this node tells its peers: every address that was ever
// overridden, also those set back to NoOverride since. Without these a peer
// that missed the change would bring the old override back. It is false when
// this node does not share.
func (p *Pins) Shared() (map[netip.Addr]Stamped, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.shared {
		return nil, false
	}
	m := make(map[netip.Addr]Stamped, len(p.at))
	for a, at := range p.at {
		m[a] = Stamped{Override: overrideOf(p.cells[a].Load()), At: at}
	}
	return m, true
}

// Merge takes over every override of a peer that is newer than the one here,
// in one pass over theirs, and returns those that changed something. A set
// with an invalid entry is refused as a whole, and when the file cannot be
// written nothing changes.
func (p *Pins) Merge(theirs map[netip.Addr]Stamped) ([]Merged, error) {
	for a, s := range theirs {
		if !a.IsValid() { // the key "" in JSON
			return nil, errors.New("an override without an address")
		}
		if err := s.valid(maxPeerAt); err != nil {
			return nil, fmt.Errorf("%s: %w", a, err)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	type undo struct {
		addr netip.Addr
		cell uint32
		at   int64
	}
	var old []undo
	var out []Merged
	for a, s := range theirs {
		a = a.Unmap()
		c := p.cell(a)
		v := c.Load()
		if !s.newer(Stamped{Override: overrideOf(v), At: p.at[a]}) {
			continue
		}
		old = append(old, undo{a, v, p.at[a]})
		c.Store(s.cell(capacityOf(v)))
		p.at[a] = s.At
		if from := overrideOf(v); from != s.Override {
			out = append(out, Merged{Addr: a, From: from, To: s.Override})
		}
	}
	if len(old) == 0 {
		return nil, nil
	}
	if err := p.save(); err != nil {
		for _, u := range old {
			p.cells[u.addr].Store(u.cell)
			p.stamp(u.addr, u.at)
		}
		return nil, err
	}
	slices.SortFunc(out, func(a, b Merged) int { return a.Addr.Compare(b.Addr) })
	return out, nil
}
