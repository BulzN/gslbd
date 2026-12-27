// SPDX-License-Identifier: AGPL-3.0-or-later

package dnsserver

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// The bypass answers queries without the kernel's network stack. The XDP program
// puts a query for one of our addresses into the memory of the reader of its
// receive queue (see xsk), and the reader writes the reply next to it. The
// kernel's part of an answer is 85% of its cost, and this leaves out most of it.
//
// The sockets stay open and are served by the same readers. Whatever the
// program does not take arrives there: fragments, VLAN tags, IP options, other
// interfaces, and everything while the bypass is not up.

const (
	etherLen = 14
	udpLen   = 8
)

var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// StartBypass opens an AF_XDP socket for each receive queue of an interface and
// gives it to a reader. set tells the XDP program about it, which sends it
// queries from then on. After an error, take the sockets from the program and
// call StopBypass. copyOnly: see openXSK.
func (s *Server) StartBypass(ifindex, queues int, copyOnly bool, set func(queue, fd int) error) (zeroCopy bool, err error) {
	// The limit for memory shared with the kernel is 8 MB by default, half of what a queue needs.
	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})
	socks := make([]*xsk, 0, queues)
	abandon := func() {
		for _, x := range socks {
			x.close()
		}
	}
	for q := range queues { // without the lock, because this can take seconds
		x, err := openXSK(ifindex, q, copyOnly)
		if err != nil {
			abandon()
			return false, err
		}
		socks = append(socks, x)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.readers) == 0 {
		abandon()
		return false, errors.New("no UDP readers")
	}
	// A network card usually has queue i interrupt CPU i, where reader i runs.
	all := s.readers[0].all
	given := make([]*bypass, len(all))
	for q, x := range socks {
		b := given[q%len(all)]
		if b == nil {
			b = &bypass{gone: make(chan struct{})}
			given[q%len(all)] = b
		}
		b.xs = append(b.xs, x)
		s.rings = append(s.rings, x.lost)
		zeroCopy = x.zeroCopy
	}
	for i, b := range given {
		if b != nil {
			all[i].bypass.Store(b)
			all[i].signal()
		}
	}
	// Last, so that somebody reads a socket before the first query is in it. Until
	// then the kernel's sockets get them.
	for q, x := range socks {
		if err := set(q, x.fd); err != nil {
			return false, err
		}
	}
	return zeroCopy, nil
}

// StopBypass answers what the sockets still hold and closes them. The XDP
// program must not send them anything any more.
func (s *Server) StopBypass() {
	// A CPU may still be handling a batch that the program sent here. This waits
	// until each has finished what it was doing (an RCU grace period).
	const membarrierGlobal = 1
	if _, _, errno := unix.Syscall(unix.SYS_MEMBARRIER, membarrierGlobal, 0, 0); errno != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.readers) == 0 {
		return // Close has done it
	}
	var stopping []*bypass // all at once: closing a socket takes milliseconds
	for _, r := range s.readers[0].all {
		if b := r.bypass.Load(); b != nil {
			b.stop.Store(true)
			r.signal()
			stopping = append(stopping, b)
		}
	}
	for _, b := range stopping {
		<-b.gone
	}
	s.rings = nil
}

// serve answers a batch from each AF_XDP socket of a reader, and one query
// that needs a new signature (see waiting). busy: there may be more.
func (b *bypass) serve(w *worker) (busy bool) {
	b.more = false
	for _, x := range b.xs {
		got := x.receive()
		for _, d := range got {
			w.answerFrame(x, d, true)
		}
		if len(x.later) > 0 {
			d := x.later[0]
			x.later = x.later[:copy(x.later, x.later[1:])]
			w.answerFrame(x, d, false)
		}
		w.flushLog() // it still points into the frames
		x.reap()
		x.refill()
		left := x.flush()
		busy = busy || len(got) > 0
		b.more = b.more || len(x.later) > 0
		b.retry = b.retry || left
	}
	return busy || b.more
}

// finish answers all that has arrived, and closes the sockets once the replies
// have left.
func (b *bypass) finish(w *worker) {
	for b.serve(w) {
	}
	for _, x := range b.xs {
		for range 100 { // up to 100 ms for a network card that is behind
			if !x.sending() {
				break
			}
			time.Sleep(time.Millisecond)
		}
		x.close()
	}
	close(b.gone)
}

// answerFrame answers the query in frame d. The XDP program has checked that it
// is Ethernet, IP without options and UDP, and that the lengths agree. The UDP
// checksum is not checked: a packet from this host has none yet. A damaged query
// gets an answer to a damaged question, which no client accepts. mayWait: a new
// signature is not made now.
func (w *worker) answerFrame(x *xsk, d unix.XDPDesc, mayWait bool) {
	p := x.mem[d.Addr:][:d.Len]
	src, ipLen := frameSource(p)
	if ipLen == 0 || len(p) < etherLen+ipLen+udpLen {
		w.st.dropped[dropMalformed].Add(1)
		x.release(d.Addr)
		return
	}
	udp := p[etherLen+ipLen:]
	w.port = binary.BigEndian.Uint16(udp)
	n := int(binary.BigEndian.Uint16(udp[4:]))
	if w.port == 0 || n < udpLen || n > len(udp) {
		w.st.dropped[dropMalformed].Add(1)
		x.release(d.Addr)
		return
	}
	f, ok := x.frame()
	if !ok {
		w.st.dropped[dropSendBuffer].Add(1)
		x.release(d.Addr)
		return
	}
	at := etherLen + ipLen + udpLen
	out := x.mem[f : f+frameSize : f+frameSize]
	w.canWait, w.unsignedYet, w.again = mayWait, false, !mayWait
	resp := w.handleInto(out[at:at], udp[udpLen:n], src, false)
	if w.unsignedYet {
		x.release(f)
		if len(x.later) == cap(x.later) {
			w.st.dropped[dropSigning].Add(1)
			x.release(d.Addr)
			return
		}
		x.later = append(x.later, d)
		return
	}
	if len(resp) > 0 && &resp[0] != &out[at] { // it outgrew the frame
		resp = resp[:copy(out[at:], resp)]
	}
	switch {
	case resp == nil:
		x.release(f)
	case !x.push(f, at+len(resp)):
		w.st.dropped[dropSendBuffer].Add(1)
		x.release(f)
	default:
		x.ipID++
		replyHeaders(out[:at+len(resp)], p, ipLen, x.ipID)
	}
	x.release(d.Addr)
}

// frameSource returns the source address of an Ethernet frame and the length of
// its IP header. 0: it is not IP, or the kernel would not have taken it either,
// because the header is damaged or nobody can have such an address.
func frameSource(p []byte) (netip.Addr, int) {
	if len(p) < etherLen+20 {
		return netip.Addr{}, 0
	}
	var src netip.Addr
	ipLen := 0
	switch binary.BigEndian.Uint16(p[12:]) {
	case unix.ETH_P_IP:
		if fold(sum(0, p[etherLen:etherLen+20])) == 0xffff {
			src, ipLen = netip.AddrFrom4([4]byte(p[26:30])), 20
		}
	case unix.ETH_P_IPV6:
		if len(p) >= etherLen+40 {
			src, ipLen = netip.AddrFrom16([16]byte(p[22:38])), 40
		}
	}
	if src.IsMulticast() || src.IsLoopback() || src.IsUnspecified() || src.Is4In6() || src == broadcast {
		return netip.Addr{}, 0
	}
	return src, ipLen
}

// replyHeaders writes the headers of out, a reply to the query in frame q. It
// goes back to where the query came from, also on Ethernet: no route is looked
// up, and no neighbour. Like the sockets, it lets routers fragment IPv4.
func replyHeaders(out, q []byte, ipLen int, id uint16) {
	copy(out[0:6], q[6:12])
	copy(out[6:12], q[0:6])
	copy(out[12:14], q[12:14])
	ip, udp := out[etherLen:etherLen+ipLen], out[etherLen+ipLen:]
	qip := q[etherLen:]
	pseudo := unix.IPPROTO_UDP + uint64(len(udp)) // the part of the UDP checksum that is not in the packet
	if ipLen == 20 {
		clear(ip)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp))) //nolint:gosec // less than a frame
		binary.BigEndian.PutUint16(ip[4:], id)
		ip[8], ip[9] = 64, unix.IPPROTO_UDP
		copy(ip[12:16], qip[16:20])
		copy(ip[16:20], qip[12:16])
		binary.BigEndian.PutUint16(ip[10:], ^fold(sum(0, ip)))
		pseudo = sum(pseudo, ip[12:20])
	} else {
		clear(ip[:8])
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(udp))) //nolint:gosec // less than a frame
		ip[6], ip[7] = unix.IPPROTO_UDP, 64
		copy(ip[8:24], qip[24:40])
		copy(ip[24:40], qip[8:24])
		pseudo = sum(pseudo, ip[8:40])
	}
	qudp := q[etherLen+ipLen:]
	copy(udp[0:2], qudp[2:4])
	copy(udp[2:4], qudp[0:2])
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp))) //nolint:gosec // less than a frame
	udp[6], udp[7] = 0, 0
	c := ^fold(sum(pseudo, udp))
	if c == 0 {
		c = 0xffff // 0 would say that there is no checksum
	}
	binary.BigEndian.PutUint16(udp[6:], c)
}

// sum adds b to s as RFC 1071 does, eight bytes at a time: the sum of 16-bit
// words with the carry added back is the same for any wider word.
func sum(s uint64, b []byte) uint64 {
	var carry uint64
	for ; len(b) >= 8; b = b[8:] {
		s, carry = bits.Add64(s, binary.BigEndian.Uint64(b), carry)
	}
	if len(b) > 0 {
		var last [8]byte
		copy(last[:], b)
		s, carry = bits.Add64(s, binary.BigEndian.Uint64(last[:]), carry)
	}
	s, carry = bits.Add64(s, 0, carry)
	return s + carry
}

func fold(s uint64) uint16 {
	s = s>>32 + s&0xffffffff
	s = s>>32 + s&0xffffffff
	s = s>>16 + s&0xffff
	s = s>>16 + s&0xffff
	return uint16(s) //nolint:gosec // folded
}
