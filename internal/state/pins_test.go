package state

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
	if len(got) != 2 || got["192.0.2.1"].State != PinDrain || got["192.0.2.2"].State != PinUp {
		t.Fatalf("reloaded pins = %v", got)
	}
	if overrideOf(q.Cell(a).Load()) != (Override{PinDrain, 100}) {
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
		"weight":  `{"192.0.2.1":{"state":"auto","weight":1001}}`,
		"field":   `{"192.0.2.1":{"state":"auto","wieght":50}}`,
		"type":    `{"192.0.2.1":3}`,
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
	if overrideOf(p.Cell(a).Load()) != NoOverride {
		t.Fatal("failed Set changed the pin")
	}
}

// A weight override scales the configured weight of every backend with the
// address, and weight 0 drains.
func TestWeightOverride(t *testing.T) {
	pins, _ := OpenPins("")
	bs := weighted(1, 3)
	pinned(t, pins, bs)
	d := &Domain{MaxAnswers: 1, V4: bs}
	var buf [16]netip.Addr
	share := func(n int) int {
		hit := 0
		for range n {
			if d.Select(buf[:0], false, Client{})[0] == bs[0].Addr {
				hit++
			}
		}
		return hit
	}
	const n = 20000
	within(t, "weight 1 of 4", share(n), n, 0.25)
	// 1 x 900% against 3 x 100%: 9 of 12.
	if err := pins.Update(bs[0].Addr, func(o Override) (Override, bool) { o.Weight = 900; return o, true }); err != nil {
		t.Fatal(err)
	}
	within(t, "weight 9 of 12", share(n), n, 0.75)
	if err := pins.Update(bs[0].Addr, func(o Override) (Override, bool) { o.Weight = 0; return o, true }); err != nil {
		t.Fatal(err)
	}
	if got := share(1000); got != 0 {
		t.Fatalf("weight 0%%: answered %d times", got)
	}
	if bs[0].Up() {
		t.Fatal("a backend at weight 0% reports up")
	}
	if err := pins.Update(bs[0].Addr, func(o Override) (Override, bool) { o.Weight = MaxWeightPercent + 1; return o, true }); err == nil {
		t.Fatal("weight above the maximum accepted")
	}
	if got := bs[0].Override(); got.Weight != 0 {
		t.Fatalf("a refused update changed the override: %+v", got)
	}
}

// Down is a failed probe: it counts in up_threshold, unlike drain, and the
// domain fails open to it.
func TestPinDown(t *testing.T) {
	pins, _ := OpenPins("")
	bs := weighted(1, 1, 1, 1)
	pinned(t, pins, bs)
	d := &Domain{MaxAnswers: 1, UpShare: 0.6, FailOpen: true, V4: append(slicesClone(bs[:2]), withPriority(bs[2:], 1)...)}
	bs = d.V4
	var buf [16]netip.Addr
	// Down on one of the two priority 0 backends: 50% up, under 60%, so
	// priority 1 answers. A drain would leave 100% of a smaller group up.
	if err := pins.Set(bs[0].Addr, PinDown); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		if got := d.Select(buf[:0], false, Client{}); got[0] == bs[0].Addr || got[0] == bs[1].Addr {
			t.Fatalf("got %v, want priority 1 with a down pin in priority 0", got)
		}
	}
	if err := pins.Set(bs[0].Addr, PinDrain); err != nil {
		t.Fatal(err)
	}
	if got := d.Select(buf[:0], false, Client{}); got[0] != bs[1].Addr {
		t.Fatalf("drained: got %v, want %v", got, bs[1].Addr)
	}
	// Everything else down: failing open answers the down-pinned backend.
	if err := pins.Set(bs[0].Addr, PinDown); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(bs); i++ {
		bs[i].Health.Force(false)
	}
	seen := false
	for range 200 {
		for _, a := range d.Select(buf[:0], false, Client{}) {
			seen = seen || a == bs[0].Addr
		}
	}
	if !seen {
		t.Fatal("failing open never answered the down-pinned backend")
	}
}

// The file keeps the 0.1 format (state as a string) for weight 100, so a
// rollback reads it, and reads both formats.
func TestPinsFileFormat(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pins.json")
	p, _ := OpenPins(file)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if err := p.Set(a, PinDrain); err != nil {
		t.Fatal(err)
	}
	if err := p.Update(b, func(o Override) (Override, bool) { o.State, o.Weight = PinDown, 50; return o, true }); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["192.0.2.1"]) != `"drain"` || !strings.Contains(string(m["192.0.2.2"]), `"weight": 50`) {
		t.Fatalf("file = %s", raw)
	}
	q, err := OpenPins(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := q.List(); got["192.0.2.1"] != (Override{PinDrain, 100}) || got["192.0.2.2"] != (Override{PinDown, 50}) {
		t.Fatalf("reloaded = %v", got)
	}
}
