// SPDX-License-Identifier: AGPL-3.0-or-later

package dnsserver

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// An AF_XDP socket and the kernel share a piece of memory that is cut into
// frames, and four rings that say who owns which frame. The kernel takes
// empty frames from fill, and returns them with a packet in them through rx. The
// reader puts replies into tx, and gets the frames back through done. Each ring
// has one writer and one reader, so none needs a lock.
// https://docs.kernel.org/networking/af_xdp.html
const (
	frameSize = 4096         // a page: some drivers take nothing else for zero-copy
	ringSize  = 2048         // packets that may wait for the reader, about as long as a full socket buffer
	frames    = 2 * ringSize // half to receive into, half for replies and queries that wait for a signature
)

type xsk struct {
	fd       int
	mem      []byte
	rx, tx   ring[unix.XDPDesc]
	fill     ring[uint64]
	done     ring[uint64]
	free     []uint64 // frames that are not in any ring
	lent     int      // frames the kernel holds to receive into, or returned with a packet nobody took yet
	zeroCopy bool

	got   [udpBatch]unix.XDPDesc // the batch being answered
	later []unix.XDPDesc         // queries that wait for a new signature, oldest first
	ipID  uint16
}

type ring[T any] struct {
	mapped             []byte
	producer, consumer *uint32
	flags              *uint32
	slots              []T
	mine               uint32 // our end: how many we ever put in or took out
}

// openXSK binds an AF_XDP socket to one receive queue of an interface. The kernel
// uses the driver's zero-copy mode if there is one, and else copies each packet.
// copyOnly: the program is not in the driver (generic mode). A driver may offer
// zero-copy all the same, and then never sends.
func openXSK(ifindex, queue int, copyOnly bool) (_ *xsk, err error) {
	x := &xsk{free: make([]uint64, 0, frames), later: make([]unix.XDPDesc, 0, ringSize/4)}
	if x.fd, err = unix.Socket(unix.AF_XDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err != nil {
		return nil, fmt.Errorf("AF_XDP socket (needs CAP_NET_RAW): %w", err)
	}
	defer func() {
		if err != nil {
			x.close()
		}
	}()
	if x.mem, err = unix.Mmap(-1, 0, frames*frameSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_POPULATE); err != nil {
		return nil, err
	}
	reg := unix.XDPUmemReg{Addr: uint64(uintptr(unsafe.Pointer(&x.mem[0]))), Len: uint64(len(x.mem)), Size: frameSize}
	if err := setsockopt(x.fd, unix.XDP_UMEM_REG, &reg); err != nil {
		return nil, fmt.Errorf("AF_XDP memory (needs CAP_IPC_LOCK or a higher memlock limit): %w", err)
	}
	for _, opt := range []int{unix.XDP_UMEM_FILL_RING, unix.XDP_UMEM_COMPLETION_RING, unix.XDP_RX_RING, unix.XDP_TX_RING} {
		if err := unix.SetsockoptInt(x.fd, unix.SOL_XDP, opt, ringSize); err != nil {
			return nil, err
		}
	}
	var off unix.XDPMmapOffsets
	size := uint32(unsafe.Sizeof(off))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(x.fd), unix.SOL_XDP, unix.XDP_MMAP_OFFSETS, uintptr(unsafe.Pointer(&off)), uintptr(unsafe.Pointer(&size)), 0); errno != 0 {
		return nil, errno
	}
	if err := errors.Join(
		x.fill.open(x.fd, unix.XDP_UMEM_PGOFF_FILL_RING, off.Fr), x.done.open(x.fd, unix.XDP_UMEM_PGOFF_COMPLETION_RING, off.Cr),
		x.rx.open(x.fd, unix.XDP_PGOFF_RX_RING, off.Rx), x.tx.open(x.fd, unix.XDP_PGOFF_TX_RING, off.Tx)); err != nil {
		return nil, err
	}
	for i := range uint64(frames) {
		x.free = append(x.free, i*frameSize)
	}
	x.refill()
	// Copy mode sends through socket buffers, charged to the socket, and at most
	// 32 for each call unless told otherwise (kernel 6.17).
	_ = unix.SetsockoptInt(x.fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 4<<20)
	_ = unix.SetsockoptInt(x.fd, unix.SOL_XDP, unix.XDP_MAX_TX_SKB_BUDGET, udpBatch)

	// The process before this one may have just left the queue. The kernel frees
	// it in an RCU callback, which can take 10 s where those are lazy
	// (CONFIG_RCU_LAZY). Until then the kernel's sockets get the queries.
	flags := uint16(unix.XDP_USE_NEED_WAKEUP)
	if copyOnly {
		flags |= unix.XDP_COPY
	}
	for deadline := time.Now().Add(15 * time.Second); ; {
		err = unix.Bind(x.fd, &unix.SockaddrXDP{Flags: flags, Ifindex: uint32(ifindex), QueueID: uint32(queue)}) //nolint:gosec // small and not negative
		if !errors.Is(err, unix.EBUSY) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return nil, fmt.Errorf("AF_XDP bind to queue %d: %w", queue, err)
	}
	opts, _ := unix.GetsockoptInt(x.fd, unix.SOL_XDP, unix.XDP_OPTIONS)
	x.zeroCopy = opts&unix.XDP_OPTIONS_ZEROCOPY != 0
	return x, nil
}

func setsockopt[T any](fd, opt int, v *T) error {
	if _, _, errno := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), unix.SOL_XDP, uintptr(opt), uintptr(unsafe.Pointer(v)), unsafe.Sizeof(*v), 0); errno != 0 {
		return errno
	}
	return nil
}

func (r *ring[T]) open(fd int, page int64, off unix.XDPRingOffset) (err error) {
	var slot T
	r.mapped, err = unix.Mmap(fd, page, int(off.Desc)+ringSize*int(unsafe.Sizeof(slot)), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE) //nolint:gosec // small
	if err != nil {
		return fmt.Errorf("AF_XDP ring: %w", err)
	}
	r.producer = (*uint32)(unsafe.Pointer(&r.mapped[off.Producer]))
	r.consumer = (*uint32)(unsafe.Pointer(&r.mapped[off.Consumer]))
	r.flags = (*uint32)(unsafe.Pointer(&r.mapped[off.Flags]))
	r.slots = unsafe.Slice((*T)(unsafe.Pointer(&r.mapped[off.Desc])), ringSize)
	return nil
}

// close releases everything. Replies that the kernel has taken still leave.
func (x *xsk) close() {
	for _, m := range [][]byte{x.rx.mapped, x.tx.mapped, x.fill.mapped, x.done.mapped} {
		if m != nil {
			_ = unix.Munmap(m)
		}
	}
	_ = unix.Close(x.fd)
	if x.mem != nil {
		_ = unix.Munmap(x.mem)
	}
}

// receive takes the packets that arrived, up to a batch.
func (x *xsk) receive() []unix.XDPDesc {
	r := &x.rx
	n := min(atomic.LoadUint32(r.producer)-r.mine, udpBatch)
	for i := range n {
		x.got[i] = r.slots[(r.mine+i)%ringSize]
	}
	if n > 0 {
		r.mine += n
		atomic.StoreUint32(r.consumer, r.mine)
		x.lent -= int(n)
	}
	return x.got[:n]
}

// release makes the frame that holds addr free again.
func (x *xsk) release(addr uint64) { x.free = append(x.free, addr&^(frameSize-1)) }

// refill gives the kernel frames to receive into, up to half of all. The others
// stay for replies, or a full receive ring would leave none.
func (x *xsk) refill() {
	n := min(ringSize-x.lent, len(x.free))
	if n <= 0 {
		return
	}
	r := &x.fill
	for i, f := range x.free[len(x.free)-n:] {
		r.slots[(r.mine+uint32(i))%ringSize] = f //nolint:gosec // at most ringSize
	}
	x.free = x.free[:len(x.free)-n]
	r.mine += uint32(n) //nolint:gosec // at most ringSize
	atomic.StoreUint32(r.producer, r.mine)
	x.lent += n
	if atomic.LoadUint32(r.flags)&unix.XDP_RING_NEED_WAKEUP != 0 { // zero-copy, and the driver ran out of frames
		_, _, _ = unix.RawSyscall6(unix.SYS_RECVFROM, uintptr(x.fd), 0, 0, unix.MSG_DONTWAIT, 0, 0)
	}
}

// frame returns a free frame for a reply. There is none when the network card
// does not get rid of the replies.
func (x *xsk) frame() (uint64, bool) {
	if len(x.free) == 0 {
		x.reap()
		if len(x.free) == 0 {
			return 0, false
		}
	}
	f := x.free[len(x.free)-1]
	x.free = x.free[:len(x.free)-1]
	return f, true
}

// reap takes back the frames of replies that have left.
func (x *xsk) reap() {
	r := &x.done
	n := atomic.LoadUint32(r.producer) - r.mine
	for i := range n {
		x.release(r.slots[(r.mine+i)%ringSize])
	}
	if n > 0 {
		r.mine += n
		atomic.StoreUint32(r.consumer, r.mine)
	}
}

// push queues a reply. flush sends it.
func (x *xsk) push(frame uint64, n int) bool {
	r := &x.tx
	if r.mine-atomic.LoadUint32(r.consumer) == ringSize {
		return false
	}
	r.slots[r.mine%ringSize] = unix.XDPDesc{Addr: frame, Len: uint32(n)} //nolint:gosec // less than a frame
	r.mine++
	return true
}

// flush hands the queued replies to the kernel and reports whether some are
// left, because the network card's own queue is full.
func (x *xsk) flush() (left bool) {
	r := &x.tx
	atomic.StoreUint32(r.producer, r.mine)
	for {
		at := atomic.LoadUint32(r.consumer)
		if at == r.mine {
			return false
		}
		if atomic.LoadUint32(r.flags)&unix.XDP_RING_NEED_WAKEUP == 0 {
			return false // the driver is sending and will see them
		}
		_, _, errno := unix.RawSyscall6(unix.SYS_SENDTO, uintptr(x.fd), 0, 0, unix.MSG_DONTWAIT, 0, 0)
		if x.zeroCopy {
			return errno != 0
		}
		if atomic.LoadUint32(r.consumer) == at { // with or without an error, for example when done is full
			return true
		}
	}
}

// sending reports whether the kernel still has replies.
func (x *xsk) sending() bool {
	left := x.flush()
	x.reap()
	return left || len(x.free)+x.lent < frames
}

// lost is how many packets the kernel dropped because the reader was too slow.
func (x *xsk) lost() uint64 {
	var st unix.XDPStatistics
	size := uint32(unsafe.Sizeof(st))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(x.fd), unix.SOL_XDP, unix.XDP_STATISTICS, uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&size)), 0); errno != 0 {
		return 0
	}
	return st.Rx_dropped + st.Rx_ring_full
}
