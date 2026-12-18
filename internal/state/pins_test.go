package state

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func pinned(t *testing.T, pins *Pins, bs []Backend) {
	t.Helper()
	for i := range bs {
		bs[i].pin = pins.Cell(bs[i].Addr)
	}
}

func TestPinDrainAndUp(t *testing.T) {
	pins, _ := OpenPins("")
	bs := weighted(1, 1, 1)
	pinned(t, pins, bs)
	d := &Domain{MaxAnswers: 3, FailOpen: true, V4: bs}
	var buf [16]netip.Addr
	count := func() int { return len(d.Select(buf[:0], false, Client{})) }

	if err := pins.Set(bs[0].Addr, PinDrain); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("one drained: %d answers, want 2", n)
	}
	// Fail open must not bring a drained backend back.
	for i := range bs {
		bs[i].Health.Force(false)
	}
	for range 50 {
		for _, a := range d.Select(buf[:0], false, Client{}) {
			if a == bs[0].Addr {
				t.Fatal("drained backend answered while failing open")
			}
		}
	}
	// A pin up answers a backend whose probe says down, and only that one
	// when the others are down.
	for i := range bs {
		bs[i].Health.Force(false)
	}
	if err := pins.Set(bs[2].Addr, PinUp); err != nil {
		t.Fatal(err)
	}
	if got := d.Select(buf[:0], false, Client{}); len(got) != 1 || got[0] != bs[2].Addr {
		t.Fatalf("pin up with all probes down: %v, want only %v", got, bs[2].Addr)
	}
	if err := pins.Set(bs[0].Addr, PinAuto); err != nil {
		t.Fatal(err)
	}
	if bs[0].Pin() != PinAuto {
		t.Fatal("auto did not clear the pin")
	}
}

// Drain removes the backend from up_threshold accounting, as weight 0 does,
// and a down one does not.
func TestPinDrainIsOutsideThreshold(t *testing.T) {
	pins, _ := OpenPins("")
	bs := weighted(1, 1, 1, 1)
	pinned(t, pins, bs)
	d := &Domain{MaxAnswers: 1, UpShare: 0.5, V4: append(slicesClone(bs[:2]), withPriority(bs[2:], 1)...)}
	bs = d.V4
	// Priority 0 has two backends, one down: 50% up, meets the threshold.
	bs[1].Health.Force(false)
	var buf [16]netip.Addr
	if got := d.Select(buf[:0], false, Client{}); len(got) != 1 || got[0] != bs[0].Addr {
		t.Fatalf("got %v", got)
	}
	// Draining the live one leaves priority 0 with nothing up, so the
	// standby priority answers.
	if err := pins.Set(bs[0].Addr, PinDrain); err != nil {
		t.Fatal(err)
	}
	got := d.Select(buf[:0], false, Client{})
	if len(got) != 1 || got[0] == bs[0].Addr || got[0] == bs[1].Addr {
		t.Fatalf("got %v, want a priority 1 backend", got)
	}
}

func slicesClone(b []Backend) []Backend { return append([]Backend(nil), b...) }

func withPriority(b []Backend, p uint32) []Backend {
	b = slicesClone(b)
	for i := range b {
		b[i].Priority = p
	}
	return b
}

func TestPinsPersist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pins.json")
	p, err := OpenPins(file)
	if err != nil {
		t.Fatal(err)
	}
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	if err := p.Set(a, PinDrain); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(netip.MustParseAddr("::ffff:192.0.2.2"), PinUp); err != nil { // v4-mapped is the same address
		t.Fatal(err)
	}
	if err := p.Set(b, PinUp); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(b, PinAuto); err != nil { // auto is not stored
		t.Fatal(err)
	}
	q, err := OpenPins(file)
	if err != nil {
		t.Fatal(err)
	}
	got := q.List()
	if len(got) != 2 || got["192.0.2.1"] != "drain" || got["192.0.2.2"] != "up" {
		t.Fatalf("reloaded pins = %v", got)
	}
	if Pin(q.Cell(a).Load()) != PinDrain {
		t.Fatal("cell not restored")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(file), ".pins-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestPinsRefuseBadFile(t *testing.T) {
	for name, body := range map[string]string{
		"json":    "{",
		"address": `{"nope":"drain"}`,
		"state":   `{"192.0.2.1":"maint"}`,
	} {
		file := filepath.Join(t.TempDir(), "pins.json")
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenPins(file); err == nil {
			t.Errorf("%s: a bad pins file was accepted", name)
		}
	}
}

// A failed save must leave memory as it was.
func TestPinsSaveFailureUndoes(t *testing.T) {
	dir := t.TempDir()
	p, err := OpenPins(filepath.Join(dir, "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.0.2.1")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700) //nolint:errcheck
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if err := p.Set(a, PinDrain); err == nil {
		t.Fatal("Set succeeded with an unwritable directory")
	}
	if Pin(p.Cell(a).Load()) != PinAuto {
		t.Fatal("failed Set changed the pin")
	}
}
