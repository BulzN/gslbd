// SPDX-License-Identifier: AGPL-3.0-or-later

package dnsserver

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// frameOf builds the Ethernet frame of a UDP packet, with checksums made the
// slow and obvious way.
func frameOf(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	be := binary.BigEndian
	f := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2}
	udp := be.AppendUint16(nil, sport)
	udp = be.AppendUint16(udp, dport)
	udp = be.AppendUint16(udp, uint16(8+len(payload))) //nolint:gosec // short
	udp = append(append(udp, 0, 0), payload...)
	pseudo := append(append(src.AsSlice(), dst.AsSlice()...), 0, unix.IPPROTO_UDP, udp[4], udp[5])
	be.PutUint16(udp[6:], ^slowSum(append(pseudo, udp...)))
	if src.Is4() {
		ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, unix.IPPROTO_UDP, 0, 0}
		be.PutUint16(ip[2:], uint16(20+len(udp))) //nolint:gosec // short
		ip = append(append(ip, src.AsSlice()...), dst.AsSlice()...)
		be.PutUint16(ip[10:], ^slowSum(ip))
		return append(append(append(f, 8, 0), ip...), udp...)
	}
	ip := []byte{0x60, 0, 0, 0, 0, 0, unix.IPPROTO_UDP, 64}
	be.PutUint16(ip[4:], uint16(len(udp))) //nolint:gosec // short
	ip = append(append(ip, src.AsSlice()...), dst.AsSlice()...)
	return append(append(append(f, 0x86, 0xdd), ip...), udp...)
}

// slowSum is RFC 1071 as written: 16 bits at a time.
func slowSum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		if s += w; s > 0xffff {
			s -= 0xffff
		}
	}
	return uint16(s) //nolint:gosec // at most 0xffff
}

func TestReplyHeaders(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // not a secret
	for i := range 20000 {
		b := make([]byte, 32+r.IntN(1400))
		for j := range b {
			b[j] = byte(r.Uint32())
			if i%3 == 0 { // many carries
				b[j] |= 0xf0
			}
		}
		src, dst := netip.AddrFrom4([4]byte(b)), netip.AddrFrom4([4]byte(b[4:]))
		if i%2 == 0 {
			src, dst = netip.AddrFrom16([16]byte(b)), netip.AddrFrom16([16]byte(b[16:]))
		}
		sport, id := uint16(r.Uint32()), uint16(r.Uint32()) //nolint:gosec // any value
		query := frameOf(src, dst, sport, 53, []byte("query"))
		want := frameOf(dst, src, 53, sport, b)
		copy(want[0:6], query[6:12])
		copy(want[6:12], query[0:6])
		ipLen := 40
		if src.Is4() {
			ipLen = 20
			binary.BigEndian.PutUint16(want[18:], id)
			want[24], want[25] = 0, 0
			binary.BigEndian.PutUint16(want[24:], ^slowSum(want[14:34]))
		}
		if udp := want[etherLen+ipLen:]; udp[6]|udp[7] == 0 {
			udp[6], udp[7] = 0xff, 0xff
		}
		out := make([]byte, etherLen+ipLen+udpLen, 2048)
		for j := range out {
			out[j] = 0xee // whatever the last packet left there
		}
		out = append(out, b...)
		replyHeaders(out, query, ipLen, id)
		if !bytes.Equal(out, want) {
			t.Fatalf("%v to %v, %d bytes:\ngot  %x\nwant %x", src, dst, len(b), out[:62], want[:62])
		}
	}
}

func TestFrameSource(t *testing.T) {
	good4 := frameOf(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.53"), 1234, 53, []byte("query"))
	good6 := frameOf(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::53"), 1234, 53, []byte("query"))
	if a, n := frameSource(good4); a.String() != "192.0.2.1" || n != 20 {
		t.Error(a, n)
	}
	if a, n := frameSource(good6); a.String() != "2001:db8::1" || n != 40 {
		t.Error(a, n)
	}
	damaged := bytes.Clone(good4)
	damaged[27] ^= 1
	arp := bytes.Clone(good4)
	arp[13] = 6
	bad := map[string][]byte{"damaged header": damaged, "ARP": arp, "short": good4[:33], "short IPv6": good6[:53], "empty": nil}
	for _, a := range []string{"0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "ff02::1", "::ffff:192.0.2.1"} {
		src := netip.MustParseAddr(a)
		dst := netip.MustParseAddr("192.0.2.53")
		if src.Is6() {
			dst = netip.MustParseAddr("2001:db8::53")
		}
		bad[a] = frameOf(src, dst, 1234, 53, []byte("query"))
	}
	for name, f := range bad {
		if a, n := frameSource(f); n != 0 {
			t.Errorf("%s: %v, %d", name, a, n)
		}
	}
}

// memXSK is an AF_XDP socket without a kernel: the test plays its part.
func memXSK() *xsk {
	x := &xsk{fd: -1, mem: make([]byte, frames*frameSize), later: make([]unix.XDPDesc, 0, ringSize/4)}
	mem := func(r *ring[uint64]) {
		r.producer, r.consumer, r.flags, r.slots = new(uint32), new(uint32), new(uint32), make([]uint64, ringSize)
	}
	mem(&x.fill)
	mem(&x.done)
	x.rx = ring[unix.XDPDesc]{producer: new(uint32), consumer: new(uint32), flags: new(uint32), slots: make([]unix.XDPDesc, ringSize)}
	x.tx = ring[unix.XDPDesc]{producer: new(uint32), consumer: new(uint32), flags: new(uint32), slots: make([]unix.XDPDesc, ringSize)}
	for i := range uint64(frames) {
		x.free = append(x.free, i*frameSize)
	}
	x.refill()
	return x
}

// TestBypassFrames runs far more queries than there are frames through the
// rings, with a kernel that is sometimes behind. No frame may get lost or be in
// two places, and every answer must be the one that the socket path gives.
func TestBypassFrames(t *testing.T) {
	f := signedFixture(t)
	w := newWorker(f.w.srv, f.w.srv.newShard())
	x := memXSK()
	b := &bypass{xs: []*xsk{x}}
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.53")
	query := frameOf(src, dst, 1234, 53, doReq(t, "x.deep.example.com.", dns.TypeAAAA))
	reference := newWorker(f.w.srv, f.w.srv.newShard())
	reference.port = 1234
	want := bytes.Clone(reference.handle(query[42:], src, false))
	if len(want) == 0 {
		t.Fatal("no answer to compare with")
	}
	r := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // not a secret
	sent, answered, filled := 0, 0, uint32(0)
	for range 4000 {
		for range r.IntN(100) { // packets arrive
			if filled == *x.fill.producer || *x.rx.producer-*x.rx.consumer == ringSize {
				break
			}
			at := x.fill.slots[filled%ringSize] + 256 // the kernel leaves headroom
			filled++
			*x.fill.consumer = filled
			copy(x.mem[at:], query)
			x.rx.slots[*x.rx.producer%ringSize] = unix.XDPDesc{Addr: at, Len: uint32(len(query))} //nolint:gosec // short
			*x.rx.producer++
			sent++
		}
		b.serve(w)
		for range r.IntN(100) { // replies leave
			if *x.tx.consumer == *x.tx.producer {
				break
			}
			d := x.tx.slots[*x.tx.consumer%ringSize]
			*x.tx.consumer++
			if got := x.mem[d.Addr:][:d.Len]; !bytes.Equal(got[42:], want) {
				t.Fatalf("answer %d:\ngot  %x\nwant %x", answered, got[42:], want)
			}
			answered++
			x.done.slots[*x.done.producer%ringSize] = d.Addr
			*x.done.producer++
		}
	}
	x.reap()
	owner := make([]int, frames)
	for _, a := range x.free {
		owner[a/frameSize]++
	}
	for i := filled; i != *x.fill.producer; i++ {
		owner[x.fill.slots[i%ringSize]/frameSize]++
	}
	for i := *x.rx.consumer; i != *x.rx.producer; i++ {
		owner[x.rx.slots[i%ringSize].Addr/frameSize]++
	}
	for i := *x.tx.consumer; i != *x.tx.producer; i++ {
		owner[x.tx.slots[i%ringSize].Addr/frameSize]++
	}
	for _, d := range x.later {
		owner[d.Addr/frameSize]++
	}
	for i, n := range owner {
		if n != 1 {
			t.Fatalf("frame %d is in %d places", i, n)
		}
	}
	dropped := int(w.st.dropped[dropSendBuffer].Load()) //nolint:gosec // small
	waits := int(*x.rx.producer-*x.rx.consumer) + int(*x.tx.producer-*x.tx.consumer) + len(x.later)
	if sent != answered+dropped+waits || answered < 10*frames {
		t.Errorf("%d queries, %d answers, %d dropped, %d under way", sent, answered, dropped, waits)
	}
}

func BenchmarkReplyHeaders(b *testing.B) {
	q := frameOf(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.53"), 1234, 53, make([]byte, 40))
	out := make([]byte, 42+100)
	for b.Loop() {
		replyHeaders(out, q, 20, 7)
	}
}
