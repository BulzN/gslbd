// SPDX-License-Identifier: AGPL-3.0-or-later

package state

import (
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func mustReport(t *testing.T, p *Pins, a netip.Addr, capacity uint32, ttl time.Duration) {
	t.Helper()
	if _, err := p.Report(a, capacity, ttl); err != nil {
		t.Fatal(err)
	}
}

// A report of 0 takes the backend out although its probe passes, a partial
// one scales its share, the operator's pins win over both, and fail open
// brings a reported backend back but not a drained one.
func TestReportSteers(t *testing.T) {
	pins, _ := OpenPins("")
	bs := weighted(1, 1)
	pinned(t, pins, bs)
	d := &Domain{MaxAnswers: 1, V4: bs}
	var buf [16]netip.Addr
	const n = 40000
	hits := func() int {
		c := 0
		for range n {
			if got := d.Select(buf[:0], false, Client{}); len(got) == 1 && got[0] == bs[0].Addr {
				c++
			}
		}
		return c
	}

	mustReport(t, pins, bs[0].Addr, 25, time.Hour)
	within(t, "25% capacity next to 100%", hits(), n, 0.2)
	mustReport(t, pins, bs[0].Addr, 0, time.Hour)
	if c := hits(); c != 0 || bs[0].Up() {
		t.Fatalf("reported down: answered %d times, up=%v", c, bs[0].Up())
	}
	if err := pins.Set(bs[0].Addr, PinUp); err != nil {
		t.Fatal(err)
	}
	within(t, "forced up over a report of 0", hits(), n, 0.5)
	if err := pins.Set(bs[0].Addr, PinAuto); err != nil {
		t.Fatal(err)
	}
	if c := hits(); c != 0 {
		t.Fatalf("back on auto, the report is lost: answered %d times", c)
	}

	// Everything is down one way or the other.
	bs[1].Health.Force(false)
	if c := hits(); c != 0 {
		t.Fatalf("all down, not failing open: %d answers", c)
	}
	d.FailOpen = true
	within(t, "failing open", hits(), n, 0.5)
	if err := pins.Set(bs[0].Addr, PinDrain); err != nil {
		t.Fatal(err)
	}
	if c := hits(); c != 0 {
		t.Fatalf("drained, failing open: answered %d times", c)
	}

	// A probe that fails is not overruled by a report of full capacity.
	d.FailOpen = false
	if err := pins.Set(bs[0].Addr, PinAuto); err != nil {
		t.Fatal(err)
	}
	mustReport(t, pins, bs[0].Addr, FullCapacity, time.Hour)
	bs[0].Health.Force(false)
	if bs[0].Up() {
		t.Fatal("a report brought back a backend whose probe fails")
	}
}

// up_threshold sees capacity as a fraction, with no jump at 0: a site at 40%
// yields to the next priority exactly as one that lost 60% of its backends.
func TestReportCountsInThreshold(t *testing.T) {
	pins, _ := OpenPins("")
	bs := append(weighted(1), withPriority(weighted(1, 1)[1:], 1)...)
	pinned(t, pins, bs)
	d := &Domain{MaxAnswers: 1, UpShare: 0.5, V4: bs}
	var buf [16]netip.Addr
	for _, tc := range []struct {
		capacity uint32
		want     int
	}{{100, 0}, {51, 0}, {50, 0}, {49, 1}, {1, 1}, {0, 1}} {
		mustReport(t, pins, bs[0].Addr, tc.capacity, time.Hour)
		if got := d.Select(buf[:0], false, Client{}); len(got) != 1 || got[0] != bs[tc.want].Addr {
			t.Errorf("capacity %d%%: %v, want priority %d", tc.capacity, got, tc.want)
		}
	}
}

// With affinity a capacity change is a weight change, so lowering it only
// moves clients away from the backend that reported it.
func TestReportMovesClientsOneWay(t *testing.T) {
	pins, _ := OpenPins("")
	bs := weighted(4, 4, 4, 4)
	pinned(t, pins, bs)
	cs := clientNets()
	before := first(answers(bs, 1, cs))
	mustReport(t, pins, bs[1].Addr, 50, time.Hour)
	after, kept := first(answers(bs, 1, cs)), 0
	for c := range cs {
		if after[c] != before[c] && before[c] != bs[1].Addr {
			t.Fatalf("client moved from %v to %v", before[c], after[c])
		}
		if after[c] == bs[1].Addr {
			kept++
		}
	}
	within(t, "clients of the backend at half capacity", kept, len(cs), 2.0/14)
}

// A report ends by itself, a renewal extends it, full capacity ends it at
// once, and an override set on the address in the meantime stays.
func TestReportIsALease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pins, _ := OpenPins("")
		a := netip.MustParseAddr("192.0.2.1")
		capacity := func() uint32 { return capacityOf(pins.Cell(a).Load()) }
		at := func(want uint32, what string) {
			t.Helper()
			synctest.Wait()
			if got := capacity(); got != want {
				t.Fatalf("%s: capacity %d, want %d", what, got, want)
			}
		}
		mustReport(t, pins, netip.MustParseAddr("::ffff:192.0.2.1"), 0, 10*time.Second) // the same address
		if err := pins.Update(a, func(o Override) (Override, bool) { o.Weight = 50; return o, true }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(9 * time.Second)
		at(0, "after 9 s of 10")
		mustReport(t, pins, a, 30, 10*time.Second)
		time.Sleep(9 * time.Second)
		at(30, "9 s after the renewal")
		if r := pins.Reports(); len(r) != 1 || r[a.String()].Capacity != 30 || time.Until(r[a.String()].Expires) != time.Second {
			t.Fatalf("reports = %v", r)
		}
		time.Sleep(2 * time.Second)
		at(FullCapacity, "after the lease")
		if o := pins.Get(a); o != (Override{Weight: 50}) || len(pins.Reports()) != 0 {
			t.Fatalf("after the lease: override %v, reports %v", o, pins.Reports())
		}

		mustReport(t, pins, a, 0, time.Second)
		mustReport(t, pins, a, FullCapacity, time.Second)
		at(FullCapacity, "withdrawn")
		if r := pins.Reports(); len(r) != 0 {
			t.Fatalf("withdrawn, but still listed: %v", r)
		}
		mustReport(t, pins, a, 0, time.Minute) // the timer of the first lease must not end this one
		time.Sleep(30 * time.Second)
		at(0, "a new lease after a withdrawn one")

		// Renewed at the very instant the lease ends. Whichever of the timer
		// and the renewal gets the lock first, the backend stays out.
		for range 200 {
			mustReport(t, pins, a, 0, time.Second)
			time.Sleep(time.Second)
			mustReport(t, pins, a, 0, time.Second)
			at(0, "renewed as the lease ends")
		}
		mustReport(t, pins, a, FullCapacity, time.Second)
	})
}

// Reports and overrides of one address written at the same time do not lose
// each other, and a report never reaches the pins file.
func TestReportBesideOverride(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pins.json")
	pins, err := OpenPins(file)
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.0.2.1")
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range uint32(200) {
			if _, err := pins.Report(a, i%FullCapacity, time.Hour); err != nil {
				t.Error(err)
			}
		}
	})
	for range 50 {
		if err := pins.Update(a, func(o Override) (Override, bool) { o.Weight++; return o, true }); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if o, c := pins.Get(a), pins.Reports()[a.String()].Capacity; o.Weight != 150 || c != 199%FullCapacity {
		t.Fatalf("weight %d capacity %d, want 150 and %d", o.Weight, c, 199%FullCapacity)
	}
	again, err := OpenPins(file)
	if err != nil {
		t.Fatal(err)
	}
	if again.Get(a).Weight != 150 || capacityOf(again.Cell(a).Load()) != FullCapacity {
		raw, _ := os.ReadFile(file)
		t.Fatalf("read back %v from %s", again.Get(a), raw)
	}
	for _, bad := range []struct {
		capacity uint32
		ttl      time.Duration
	}{{101, time.Second}, {math.MaxUint32, time.Second}, {50, 0}, {50, -time.Second}} {
		if _, err := pins.Report(a, bad.capacity, bad.ttl); err == nil {
			t.Errorf("report %v accepted", bad)
		}
	}
}
