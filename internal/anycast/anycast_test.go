package anycast

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeRoutes struct {
	mu   sync.Mutex
	up   bool
	log  []bool
	fail bool
}

func (f *fakeRoutes) Announce() error { return f.set(true) }
func (f *fakeRoutes) Withdraw() error { return f.set(false) }
func (f *fakeRoutes) set(up bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("netlink says no")
	}
	f.up = up
	f.log = append(f.log, up)
	return nil
}
func (f *fakeRoutes) state() (bool, []bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.up, append([]bool(nil), f.log...)
}

// Run is driven one check at a time: each value sent on results is the
// next self-check result, and a send returns once Run has acted on the one
// before.
func TestSpeakerRiseFall(t *testing.T) {
	r := &fakeRoutes{}
	s := NewSpeaker(r, []netip.Prefix{netip.MustParsePrefix("192.0.2.53/32")}, quiet)
	var ready atomic.Bool
	ready.Store(true)
	results := make(chan error)
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		c := s.Checker(time.Millisecond, ready.Load, func(context.Context) error { return <-results })
		c.ok = 0 // as after a failure: Rise successes needed
		c.Run(ctx)
		close(done)
	}()
	check := func(err error) { results <- err }
	waitState := func(want bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Second); s.Announced() != want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("announced = %v, want %v", s.Announced(), want)
			}
		}
	}
	bad := errors.New("no answer")

	check(nil)
	check(bad) // one success, then a failure: Rise not met
	check(nil)
	if s.Announced() {
		t.Fatal("announced before Rise successes in a row")
	}
	check(nil)
	check(nil) // the next check runs only after the previous one is acted on
	waitState(true)
	check(bad)
	check(bad)
	check(nil) // two failures, then a success: Fall not met
	if !s.Announced() {
		t.Fatal("withdrawn before Fall failures in a row")
	}
	check(bad)
	check(bad)
	check(bad)
	check(nil)
	waitState(false)
	// Not ready withdraws at once, whatever the self-check says.
	check(nil)
	check(nil)
	waitState(true)
	ready.Store(false)
	check(nil)
	check(nil)
	waitState(false)
	ready.Store(true)
	// Stop withdraws for good: healthy checks do not announce again.
	check(nil)
	check(nil)
	waitState(true)
	s.Stop()
	for range 5 {
		check(nil)
	}
	if s.Announced() {
		t.Fatal("announced after Stop")
	}
	cancel()
	select {
	case results <- nil:
	case <-done:
	}
	<-done
	// announce, withdraw (Fall), announce, withdraw (not ready), announce,
	// withdraw (Stop)
	if _, log := r.state(); len(log) != 6 || log[0] != true || log[5] != false {
		t.Fatalf("route changes %v, want 6 alternating", log)
	}
}

// A route change the kernel refuses leaves the state as it was, and is
// tried again at the next check.
func TestSpeakerRetriesFailedChange(t *testing.T) {
	r := &fakeRoutes{fail: true}
	s := NewSpeaker(r, nil, quiet)
	s.set(true, "test")
	if s.Announced() {
		t.Fatal("a failed announce counts as announced")
	}
	r.fail = false
	s.set(true, "test")
	if up, _ := r.state(); !up || !s.Announced() {
		t.Fatal("not announced on retry")
	}
}

// The first check after start announces at once, so an upgrade leaves no
// gap between the old process's routes and the new one's.
func TestSpeakerFirstCheckAnnounces(t *testing.T) {
	r := &fakeRoutes{}
	s := NewSpeaker(r, nil, quiet)
	s.Checker(time.Second, func() bool { return true }, func(context.Context) error { return nil }).Step(context.Background())
	if !s.Announced() {
		t.Fatal("the first successful check did not announce")
	}
}
