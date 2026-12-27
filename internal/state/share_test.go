package state

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openShared(t testing.TB, file string) *Pins {
	t.Helper()
	p, err := OpenPins(file)
	if err != nil {
		t.Fatal(err)
	}
	p.Share(true)
	return p
}

func pull(t testing.TB, to, from *Pins) []Merged {
	t.Helper()
	m, on := from.Shared()
	if !on {
		t.Fatal("not shared")
	}
	raw, err := json.Marshal(m) // as over the wire
	if err != nil {
		t.Fatal(err)
	}
	var theirs map[netip.Addr]Stamped
	if err := json.Unmarshal(raw, &theirs); err != nil {
		t.Fatal(err)
	}
	out, err := to.Merge(theirs)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Whatever operators do on whichever node, and in whatever order nodes hear
// of it, all nodes end with the same overrides once the reads have gone round.
func TestShareConverges(t *testing.T) {
	const nodes, addrs = 5, 4
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 1))
		ps := make([]*Pins, nodes)
		for i := range ps {
			ps[i] = openShared(t, "")
		}
		for range 60 {
			n := r.IntN(nodes)
			if r.IntN(3) == 0 {
				a := netip.AddrFrom4([4]byte{192, 0, 2, byte(r.IntN(addrs))})
				o := Override{State: Pin(r.IntN(4)), Weight: uint32(r.IntN(3) * 50)}
				if err := ps[n].Update(a, func(Override) (Override, bool) { return o, true }); err != nil {
					t.Fatal(err)
				}
			} else {
				pull(t, ps[n], ps[r.IntN(nodes)])
			}
		}
		for range nodes - 1 { // a ring: each reads only the one before it
			for i := range ps {
				pull(t, ps[(i+1)%nodes], ps[i])
			}
		}
		want, _ := ps[0].Shared()
		for i, p := range ps {
			if got, _ := p.Shared(); !maps.Equal(got, want) {
				t.Fatalf("seed %d: node %d has %v, node 0 has %v", seed, i, got, want)
			}
			if again := pull(t, p, ps[0]); len(again) != 0 {
				t.Fatalf("seed %d: merging the same thing again changed %v", seed, again)
			}
		}
	}
}

// A change made after seeing another one wins, even on a node whose clock is
// far behind.
func TestShareClockBehind(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	ahead, behind := openShared(t, ""), openShared(t, "")
	future := time.Now().Add(1000 * time.Hour).UnixMicro()
	if _, err := ahead.Merge(map[netip.Addr]Stamped{a: {Override{PinDrain, 100}, future}}); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(pull(t, behind, ahead)); got != "[{192.0.2.1 auto/100% drain/100%}]" {
		t.Fatalf("merged %s", got)
	}
	if err := behind.Set(a, PinAuto); err != nil {
		t.Fatal(err)
	}
	if pull(t, behind, ahead); behind.Get(a) != NoOverride {
		t.Fatalf("the old override came back: %v", behind.Get(a))
	}
	if pull(t, ahead, behind); ahead.Get(a) != NoOverride {
		t.Fatalf("the change did not reach the other node: %v", ahead.Get(a))
	}
}

func TestShareFile(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	file := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(file, []byte(`{"192.0.2.1": "drain"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := openShared(t, file)
	other := openShared(t, "")
	if pull(t, other, p); other.Get(a).State != PinDrain {
		t.Fatal("an override from before sharing was switched on is not shared")
	}
	if err := p.Set(b, PinDown); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(b, PinAuto); err != nil {
		t.Fatal(err)
	}
	want, _ := p.Shared()
	if got, _ := openShared(t, file).Shared(); !maps.Equal(got, want) || len(got) != 2 {
		t.Fatalf("after a restart %v, want %v", got, want)
	}
	// Without sharing the file is what 0.3 reads.
	p.Share(false)
	if err := p.Set(b, PinDrain); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), "at") || !strings.Contains(string(raw), `"192.0.2.2": "drain"`) {
		t.Fatalf("file: %s", raw)
	}
	if _, on := p.Shared(); on {
		t.Fatal("still shared")
	}
}

// The last word counts, also when it repeats what this node thinks already
// holds: a change it has not heard of may say otherwise.
func TestShareRepeatedOverride(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	here, there := openShared(t, ""), openShared(t, "")
	if err := here.Set(a, PinDrain); err != nil {
		t.Fatal(err)
	}
	pull(t, there, here)
	if err := there.Set(a, PinAuto); err != nil { // here does not hear of it
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if err := here.Set(a, PinDrain); err != nil {
		t.Fatal(err)
	}
	pull(t, here, there)
	pull(t, there, here)
	if here.Get(a).State != PinDrain || there.Get(a).State != PinDrain {
		t.Fatalf("the older change won: %v, %v", here.Get(a), there.Get(a))
	}
}

// A disk that was full for a moment leaves nothing behind that peers refuse.
func TestShareAfterFailedSave(t *testing.T) {
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	dir := filepath.Join(t.TempDir(), "later")
	p, peer := openShared(t, filepath.Join(dir, "pins.json")), openShared(t, "")
	if err := p.Set(a, PinDrain); err == nil {
		t.Fatal("saved to a directory that does not exist")
	}
	if _, err := p.Merge(map[netip.Addr]Stamped{b: {Override{PinDrain, 100}, 5}}); err == nil {
		t.Fatal("saved to a directory that does not exist")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(c, PinDrain); err != nil {
		t.Fatal(err)
	}
	if pull(t, peer, p); peer.Get(c).State != PinDrain || peer.Get(a) != NoOverride || peer.Get(b) != NoOverride {
		t.Fatalf("the peer has %v", peer.List())
	}
}

// Nothing a peer can send makes a file this node cannot start from.
func TestShareFileAlwaysLoads(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	file := filepath.Join(t.TempDir(), "pins.json")
	p := openShared(t, file)
	if _, err := p.Merge(map[netip.Addr]Stamped{a: {Override{PinDrain, 100}, maxPeerAt}}); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(a, PinUp); err != nil {
		t.Fatal(err)
	}
	if got := openShared(t, file).Get(a).State; got != PinUp {
		t.Fatalf("after a restart %v", got)
	}
}

func TestMergeRefuses(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	p := openShared(t, "")
	for _, bad := range []Stamped{{Override{9, 100}, 5}, {Override{PinDrain, 5000}, 5}, {Override{PinDrain, 100}, 0}, {Override{PinDrain, 100}, maxPeerAt + 1}} {
		if _, err := p.Merge(map[netip.Addr]Stamped{a: {Override{PinDrain, 100}, 5}, b: bad}); err == nil || p.Get(a) != NoOverride {
			t.Fatalf("%v: %v, %v", bad, err, p.Get(a))
		}
	}
	if _, err := p.Merge(map[netip.Addr]Stamped{{}: {Override{PinDrain, 100}, 5}}); err == nil {
		t.Fatal("an override of no address")
	}
	// A disk that is full: memory stays what the file says.
	gone := openShared(t, filepath.Join(t.TempDir(), "gone", "pins.json"))
	if _, err := gone.Merge(map[netip.Addr]Stamped{a: {Override{PinDrain, 100}, 5}}); err == nil || gone.Get(a) != NoOverride {
		t.Fatalf("%v, %v", err, gone.Get(a))
	}
	if m, _ := gone.Shared(); len(m) != 0 {
		t.Fatalf("kept %v", m)
	}
}
