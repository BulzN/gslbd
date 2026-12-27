// SPDX-License-Identifier: AGPL-3.0-or-later

package dnssec

import (
	"crypto"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func sigZone(t testing.TB, names ...Name) (*Zone, *Key) {
	t.Helper()
	dir := t.TempDir()
	prefix, err := Generate(dir, "example.test", dns.ECDSAP256SHA256, true, Key{})
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadKey(prefix, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	soa := append(wire("ns1.example.test"), wire("h.example.test")...)
	z, err := NewZone("example.test", 3600, 60, append(soa, make([]byte, 20)...), nil, names, []*Key{k}, params(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return z, k
}

// addrSet is a different set of two addresses for every i.
func addrSet(i int) []netip.Addr {
	return []netip.Addr{
		netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), //nolint:gosec // a pattern
		netip.AddrFrom4([4]byte{11, 0, 0, 1}),
	}
}

// meeting is a signer that returns only once two signatures are being made
// at the same time.
type meeting struct {
	crypto.Signer
	both *sync.WaitGroup
	late chan struct{}
}

func (m meeting) Sign(r io.Reader, digest []byte, o crypto.SignerOpts) ([]byte, error) {
	m.both.Done()
	met := make(chan struct{})
	go func() { m.both.Wait(); close(met) }()
	select {
	case <-met:
	case <-m.late:
	}
	return m.Signer.Sign(r, digest, o)
}

// Different answers must be signed at the same time. Under one lock a stream
// of new answer sets holds every core that reads queries to the rate of one.
func TestAddrSigsAreNotSerialised(t *testing.T) {
	z, k := sigZone(t)
	m := meeting{Signer: k.Signer, both: &sync.WaitGroup{}, late: make(chan struct{})}
	m.both.Add(2)
	k.Signer = m
	done := make(chan error, 2)
	for i := range 2 {
		go func() {
			_, err := z.AddrSigs(wire("app.example.test"), 30, addrSet(i), t0)
			done <- err
		}()
	}
	timeout := time.After(5 * time.Second)
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-timeout:
			close(m.late)
			t.Fatal("the second signature waited for the first")
		}
	}
}

// A client chooses its network with EDNS Client Subnet, and with it the
// answer set. Whatever it sends, a lookup must stay a short walk.
func TestSigTableStaysShort(t *testing.T) {
	z, _ := sigZone(t)
	owner := wire("app.example.test")
	n := 40000
	if testing.Short() {
		n = 20000
	}
	for i := range n {
		if _, err := z.AddrSigs(owner, 30, addrSet(i), t0); err != nil {
			t.Fatal(err)
		}
	}
	entries, longest := z.Current().table.Load().walk()
	t.Logf("%d sets signed, %d kept, longest chain %d", n, entries, longest)
	if limit := sigsPerSlot * 4096; entries == 0 || entries > limit || longest > 20 {
		t.Fatalf("%d entries kept, longest chain %d, want at most %d and 20", entries, longest, limit)
	}
	sigs, err := z.AddrSigs(owner, 30, addrSet(n-1), t0)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := z.AddrSigs(owner, 30, addrSet(n-1), t0)
	if &sigs[0][0] != &again[0][0] {
		t.Fatal("the newest set is not served from the cache")
	}
}

// Sets that clients pick may come in any number, and must not push out the
// signatures everybody uses. The server also has to learn that one is missing
// without paying for it.
func TestClientSigsAreApart(t *testing.T) {
	z, _ := sigZone(t)
	owner := wire("app.example.test")
	before, err := z.AddrSigs(owner, 30, addrSet(0), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.ClientSigs(owner, 30, addrSet(0), t0, false); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("a set nobody signed: %v", err)
	}
	for i := range sigsPerSlot*4096 + 100 { // the table starts again
		if _, err := z.ClientSigs(owner, 30, addrSet(i), t0, true); err != nil {
			t.Fatal(err)
		}
	}
	last := addrSet(sigsPerSlot*4096 + 99)
	if _, err := z.ClientSigs(owner, 30, last, t0, false); err != nil {
		t.Fatalf("a set that was just signed: %v", err)
	}
	after, _ := z.AddrSigs(owner, 30, addrSet(0), t0)
	if &before[0][0] != &after[0][0] {
		t.Fatal("the signature everybody uses was made again")
	}
}

// A zone whose domains have many backends has room for a signature of each
// set. If it had not, ordinary queries would have to be signed over and over.
func TestLargeZoneKeepsSignatures(t *testing.T) {
	owner := wire("app.example.test")
	const n = 20000
	z, _ := sigZone(t, Name{Wire: owner, Types: []uint16{dns.TypeA}, Sets: n})
	sigs := make([][][]byte, n)
	for round := range 2 {
		for i := range n {
			s, err := z.AddrSigs(owner, 30, addrSet(i), t0)
			if err != nil {
				t.Fatal(err)
			}
			if round == 1 && &s[0][0] != &sigs[i][0][0] {
				t.Fatalf("set %d of %d was signed again", i, n)
			}
			sigs[i] = s
		}
	}
}

// When a zone cannot be signed again in time, because its key has ended for
// example, the signatures it has stay in use. Else every answer would cost one.
func TestSignaturesOutliveTheRefresh(t *testing.T) {
	z, _ := sigZone(t)
	owner := wire("app.example.test")
	first, err := z.AddrSigs(owner, 30, addrSet(0), t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Duration{-10 * time.Millisecond, 0, 30 * time.Minute} {
		again, err := z.AddrSigs(owner, 30, addrSet(0), z.NextRefresh().Add(at))
		if err != nil {
			t.Fatal(err)
		}
		if &again[0][0] != &first[0][0] {
			t.Fatalf("signed again %v from the time to refresh the zone", at)
		}
	}
	late := z.NextRefresh().Add(2 * time.Hour) // the signature is an hour from its own end of use
	second, _ := z.AddrSigs(owner, 30, addrSet(0), late)
	third, _ := z.AddrSigs(owner, 30, addrSet(0), late.Add(time.Minute))
	if &second[0][0] == &first[0][0] || &third[0][0] != &second[0][0] {
		t.Fatal("an old signature has to be replaced, once")
	}
}

func (t *sigTable) walk() (entries, longest int) {
	for i := range t.slots {
		n := 0
		for e := t.slots[i].Load(); e != nil; e = e.next {
			n++
		}
		entries, longest = entries+n, max(longest, n)
	}
	return entries, longest
}

// What a cached answer costs after clients have asked for many others.
func BenchmarkAddrSigsHitAfter(b *testing.B) {
	z, _ := sigZone(b)
	owner := wire("app.example.test")
	_, _ = z.AddrSigs(owner, 30, addrSet(0), t0)
	for i := range 200000 {
		_, _ = z.AddrSigs(owner, 30, addrSet(i), t0)
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = z.AddrSigs(owner, 30, addrSet(0), t0)
	}
}

func BenchmarkAddrSigsMiss(b *testing.B) {
	z, _ := sigZone(b)
	owner := wire("app.example.test")
	var mu sync.Mutex
	next := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			mu.Lock()
			next++
			i := next
			mu.Unlock()
			_, _ = z.AddrSigs(owner, 30, addrSet(i), t0)
		}
	})
}
