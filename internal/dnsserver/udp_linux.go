//go:build linux

package dnsserver

import (
	"errors"
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// udpBatch is how many datagrams one recvmmsg/sendmmsg moves (gdnsd 3.x's
// udp_recv_width). Per-query CPU follows C(B) = a + b/B: measured on Linux
// with 2 saturated cores, a ~ 800 ns of per-packet kernel work and b ~ 400
// ns per recvmmsg+sendmmsg pair (B=1: 1204 ns, 16: 1020, 32: 853, 64: 809,
// 128: 814). 64 sits on the floor a; past it only kernel bypass helps.
const udpBatch = 64

// ctlWords is the control buffer per datagram, in 8-byte words so cmsg
// headers are aligned (checkptr in race builds rejects misaligned casts).
const ctlWords = 16 // PKTINFO (40 bytes for IPv6) plus a timestamp (32)

// mmsghdr is struct mmsghdr; x/sys/unix does not define it.
type mmsghdr struct {
	hdr unix.Msghdr
	len uint32
	_   [4]byte
}

// batch holds every buffer of one reader. Nothing is allocated per packet.
type batch struct {
	in    [udpBatch]mmsghdr
	inIov [udpBatch]unix.Iovec
	inCtl [udpBatch][ctlWords]uint64
	names [udpBatch]unix.RawSockaddrInet6 // large enough for IPv4 too
	reqs  [udpBatch][maxQuery]byte

	out    [udpBatch]mmsghdr
	outIov [udpBatch]unix.Iovec
	outCtl [udpBatch][ctlWords]uint64
	resps  [udpBatch][respCap]byte

	replies int // how many of out are to be sent
}

func newBatch() *batch {
	b := &batch{}
	for i := range b.in {
		b.inIov[i].Base = &b.reqs[i][0]
		b.inIov[i].SetLen(maxQuery)
		b.in[i].hdr.Iov = &b.inIov[i]
		b.in[i].hdr.SetIovlen(1)
		b.in[i].hdr.Name = (*byte)(unsafe.Pointer(&b.names[i]))
		b.out[i].hdr.Iov = &b.outIov[i]
		b.out[i].hdr.SetIovlen(1)
	}
	return b
}

// enablePktinfo asks the kernel to report each datagram's destination
// address, so replies on a wildcard socket can leave from it. A dual-stack
// socket reports IPv4 traffic as IPV6_PKTINFO with a v4-mapped address.
func (u *UDPSocket) enablePktinfo() error {
	if unix.SetsockoptInt(u.fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1) == nil {
		return nil
	}
	return unix.SetsockoptInt(u.fd, unix.IPPROTO_IP, unix.IP_PKTINFO, 1) // IPv4-only socket
}

// serveUDP is reader i of g. It receives with recvmmsg and answers with
// sendmmsg, both non-blocking. With pktinfo, each reply carries the
// destination address of its query as its source.
func (s *Server) serveUDP(g *readers, i int, w *worker, pktinfo bool) {
	defer s.udpWG.Done()
	r := g.all[i]
	r.pin()
	r.helped = &w.st.helped
	stamps := unix.SetsockoptInt(r.fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1) == nil // the receive time of each datagram
	control := pktinfo || stamps
	b := newBatch()
	defer runtime.KeepAlive(b)
	var direct *bypass // the one that r.wait has
	for turn := 0; !s.closing.Load(); turn++ {
		if by := r.bypass.Load(); by != nil {
			if by != direct {
				direct, r.wait = by, r.wait[:2]
				for _, x := range by.xs {
					r.wait = append(r.wait, unix.PollFd{Fd: int32(x.fd), Events: unix.POLLIN}) //nolint:gosec // a file descriptor
				}
			}
			if by.stop.Load() {
				direct, r.wait = nil, r.wait[:2]
				r.bypass.Store(nil) // before finish, because after it there may be a new one
				by.finish(w)
			} else if by.serve(w) && turn%16 != 0 {
				continue // look at the socket now and then, it gets the odd packet
			}
		}
		for i := range b.in {
			b.in[i].hdr.Namelen = uint32(unsafe.Sizeof(b.names[i]))
			if control {
				b.in[i].hdr.Control = (*byte)(unsafe.Pointer(&b.inCtl[i]))
				b.in[i].hdr.SetControllen(ctlWords * 8)
			}
		}
		if n := g.next(i, b.in[:]); n > 0 {
			w.answerBatch(b, n, stamps, pktinfo, &g.waiting)
			w.st.send(g, i, b.out[:b.replies])
		}
		// One signature, then back to the socket, see waiting.
		if n := g.takeWaiting(i, b); n > 0 {
			w.answerBatch(b, n, stamps, pktinfo, nil)
			w.st.send(g, i, b.out[:b.replies])
		}
	}
	if by := r.bypass.Load(); by != nil {
		by.finish(w)
	}
	for g.waiting.take(b) > 0 { // these are not in the socket any more
		w.answerBatch(b, 1, stamps, pktinfo, nil)
		w.st.send(g, i, b.out[:b.replies])
	}
}

// answerBatch answers the first n queries of b and leaves b.replies replies in
// b.out. A query whose answer needs a new signature goes to later, if that is
// not nil.
func (w *worker) answerBatch(b *batch, n int, stamps, pktinfo bool, later *waiting) {
	var now int64
	if stamps {
		now = time.Now().UnixNano() // one clock read per batch; SO_TIMESTAMPNS is CLOCK_REALTIME too
	}
	m := 0
	for i := range n {
		var ctl int
		var rx int64
		if stamps || pktinfo {
			ctl, rx = parseControl(&b.inCtl[i], int(b.in[i].hdr.Controllen), &b.outCtl[m])
		}
		if rx > 0 {
			// Queue delay: time spent in the kernel's socket buffer,
			// the leading indicator of overload.
			age := time.Duration(max(now-rx, 0))
			if later != nil { // else it was counted when it arrived
				w.qdelay.Record(age)
			}
			if w.srv.opts.ShedAfter > 0 && age > w.srv.opts.ShedAfter {
				w.st.dropped[dropStale].Add(1)
				continue
			}
		}
		req := b.reqs[i][:b.in[i].len]
		w.port = sockaddrPort(&b.names[i])
		if w.port == 0 { // nothing can be sent there
			w.st.dropped[dropMalformed].Add(1)
			continue
		}
		w.canWait, w.unsignedYet, w.again = later != nil, false, later == nil
		resp := w.handleInto(b.resps[m][:0], req, sockaddrAddr(&b.names[i]), false)
		if w.unsignedYet && !later.put(b, i) {
			w.st.dropped[dropSigning].Add(1)
		}
		if resp == nil {
			continue
		}
		out := &b.out[m].hdr
		out.Name = b.in[i].hdr.Name
		out.Namelen = b.in[i].hdr.Namelen
		b.outIov[m].Base = &resp[0] // in b.resps[m], unless a response outgrew it
		b.outIov[m].SetLen(len(resp))
		out.Control = nil
		out.SetControllen(0)
		if pktinfo && ctl > 0 {
			out.Control = (*byte)(unsafe.Pointer(&b.outCtl[m]))
			out.SetControllen(ctl)
		}
		m++
	}
	w.flushLog()
	b.replies = m
}

// send sends every reply of reader i that it can, and counts the others.
func (st *shard) send(g *readers, i int, out []mmsghdr) {
	r := g.all[i]
	fd, second := r.fd, false
	for len(out) > 0 {
		// Never wait for send buffer space. Replies the kernel cannot
		// transmit yet (e.g. queued behind neighbour resolution: an
		// attacker forging sources inside an on-link prefix fills the
		// ARP/ND cache, RFC 6583) hold the buffer for seconds; waiting
		// would stop this goroutine from receiving, and every query,
		// legitimate or not, would then overflow the receive buffer.
		// A reply the network cannot carry now is dropped and counted.
		k, err := mmsg(unix.SYS_SENDMMSG, fd, out)
		if errors.Is(err, unix.EAGAIN) && !second && len(g.all) > 1 {
			// All that a CPU receives goes through one socket, so the replies
			// that wait fill its buffer while others are empty. Any socket of
			// the group has the right source address. Take a different one
			// each time, so that they fill evenly.
			r.spare = (r.spare + 1) % (len(g.all) - 1)
			fd, second = g.all[(i+1+r.spare)%len(g.all)].fd, true
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			st.dropped[dropSendBuffer].Add(uint64(len(out)))
			return
		}
		if err != nil || k <= 0 {
			// The kernel stops at a reply it cannot send (no route, or a
			// firewall says no) and reports that when it is the first one.
			// The replies after it go to other clients.
			st.dropped[dropSendError].Add(1)
			k = 1
		}
		out = out[k:]
	}
}

// parseControl walks the control messages the kernel attached to a
// datagram. It writes the PKTINFO reply control message (so the reply
// leaves from the queried address) and returns its length, 0 if none, and
// the kernel receive time (SO_TIMESTAMPNS, Unix ns), 0 if none. The
// interface index is kept only for link-local addresses, as gdnsd does.
func parseControl(inWords *[ctlWords]uint64, inLen int, outWords *[ctlWords]uint64) (ctl int, rx int64) {
	in := unsafe.Slice((*byte)(unsafe.Pointer(inWords)), ctlWords*8)[:min(inLen, ctlWords*8)]
	out := unsafe.Slice((*byte)(unsafe.Pointer(outWords)), ctlWords*8)
	hdrLen := unix.CmsgLen(0)
	for len(in) >= hdrLen {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&in[0]))
		l := int(h.Len)
		if l < hdrLen || l > len(in) {
			return ctl, rx
		}
		data := in[hdrLen:l]
		oh := (*unix.Cmsghdr)(unsafe.Pointer(&out[0]))
		switch {
		case h.Level == unix.SOL_SOCKET && h.Type == unix.SCM_TIMESTAMPNS && len(data) >= int(unsafe.Sizeof(unix.Timespec{})):
			rx = (*unix.Timespec)(unsafe.Pointer(&data[0])).Nano()
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo:
			pi := *(*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0]))
			if linkLocal := pi.Addr[0] == 0xfe && pi.Addr[1]&0xc0 == 0x80; !linkLocal {
				pi.Ifindex = 0
			}
			*oh = unix.Cmsghdr{Level: unix.IPPROTO_IPV6, Type: unix.IPV6_PKTINFO}
			oh.SetLen(unix.CmsgLen(unix.SizeofInet6Pktinfo))
			*(*unix.Inet6Pktinfo)(unsafe.Pointer(&out[hdrLen])) = pi
			ctl = unix.CmsgSpace(unix.SizeofInet6Pktinfo)
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			pi := (*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0]))
			*oh = unix.Cmsghdr{Level: unix.IPPROTO_IP, Type: unix.IP_PKTINFO}
			oh.SetLen(unix.CmsgLen(unix.SizeofInet4Pktinfo))
			*(*unix.Inet4Pktinfo)(unsafe.Pointer(&out[hdrLen])) = unix.Inet4Pktinfo{Spec_dst: pi.Addr}
			ctl = unix.CmsgSpace(unix.SizeofInet4Pktinfo)
		}
		next := unix.CmsgSpace(l - hdrLen)
		if next > len(in) {
			return ctl, rx
		}
		in = in[next:]
	}
	return ctl, rx
}

// mmsg is one non-blocking recvmmsg or sendmmsg. It is a raw system call: a
// batch keeps the kernel busy for 20 to 100 us, the Go runtime takes that for
// a blocked thread, and its monitor would wake every 20 us to give the
// processor to another one. The socket outlives the call, because Close waits
// for the readers before it closes any.
func mmsg(trap uintptr, fd int, msgs []mmsghdr) (int, error) {
	n, _, errno := unix.RawSyscall6(trap, uintptr(fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)), unix.MSG_DONTWAIT, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// sockaddrAddr returns the address in a sockaddr filled in by the kernel.
// sockaddrPort returns the port of an AF_INET or AF_INET6 sockaddr, which
// both keep it in network byte order at the same offset.
func sockaddrPort(sa *unix.RawSockaddrInet6) uint16 {
	p := (*[2]byte)(unsafe.Pointer(&sa.Port))
	return uint16(p[0])<<8 | uint16(p[1])
}

func sockaddrAddr(sa *unix.RawSockaddrInet6) netip.Addr {
	switch sa.Family {
	case unix.AF_INET:
		return netip.AddrFrom4((*unix.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr)
	case unix.AF_INET6:
		return netip.AddrFrom16(sa.Addr).Unmap()
	}
	return netip.Addr{}
}
