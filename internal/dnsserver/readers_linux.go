// SPDX-License-Identifier: AGPL-3.0-or-later

package dnsserver

import (
	"math/bits"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// UDPSocket is a bound UDP socket outside the Go runtime's poller. In it,
// every packet that arrives for a busy reader would wake the thread that waits
// for all other I/O of the process, only to find that nobody waits for it.
type UDPSocket struct {
	fd   int
	addr net.Addr
}

// NewUDPSocket takes over c.
func NewUDPSocket(c *net.UDPConn) (*UDPSocket, error) {
	defer func() { _ = c.Close() }() // removes it from the poller. The duplicate keeps the socket open.
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	u := &UDPSocket{addr: c.LocalAddr()}
	var derr error
	if err := rc.Control(func(fd uintptr) { u.fd, derr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0) }); err != nil {
		return nil, err
	}
	return u, derr
}

// LocalAddr is the address the socket is bound to.
func (u *UDPSocket) LocalAddr() net.Addr { return u.addr }

// Close closes the socket. No reader may still use it.
func (u *UDPSocket) Close() error { return unix.Close(u.fd) }

// File returns a duplicate, to be passed to another process.
func (u *UDPSocket) File() (*os.File, error) {
	fd, err := unix.FcntlInt(uintptr(u.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "udp"), nil //nolint:gosec // a file descriptor
}

func (u *UDPSocket) setReadBuffer(n int) {
	_ = unix.SetsockoptInt(u.fd, unix.SOL_SOCKET, unix.SO_RCVBUF, n)
}

// udpWorkers is how many UDP readers an address gets, one for each CPU that Go
// would use. It also gives Go one processor for each reader and one more. A busy
// reader occupies one all the time and a waiting one for up to 10 ms, and for
// that long a reader of another address, TCP clients and health checks would
// wait for one. Who gets the CPU is then up to the kernel, which knows who has
// slept.
func udpWorkers(addresses int) int {
	n := goCPUs()
	runtime.GOMAXPROCS(n*addresses + 1)
	return n
}

// goCPUs is how many CPUs Go would use, read before udpWorkers changes it.
var goCPUs = sync.OnceValue(func() int { return runtime.GOMAXPROCS(0) })

// readers are the UDP readers of one address. Two rules decide who answers a
// query, and neither needs tuning:
//
//   - The CPU that received a packet answers it. Its caches hold the packet
//     and no other CPU has to be woken (Pesterev et al., "Improving Network
//     Connection Locality on Multicore Systems", EuroSys 2012).
//   - A reader with nothing to do takes a batch from a reader that is behind,
//     so no CPU idles while queries wait. Without this the first rule would
//     lose where a NIC has fewer queues than the host has CPUs (Prekas et al.,
//     "ZygOS", SOSP 2017).
type readers struct {
	all    []*reader
	behind []word // bit i: reader i has more than it can take

	waiting waiting
}

type word struct {
	atomic.Uint64
	_ [120]byte // a cache line of its own, two on x86
}

type reader struct {
	fd     int
	wake   int           // an eventfd: ends the wait for a query
	cpu    int           // the CPU this reader stays on, -1: any
	full   bool          // the last batch from its own socket was full; only its goroutine uses it
	spare  int           // the socket that send took last when its own was full; the same
	wait   []unix.PollFd // its socket, wake and the bypass
	helped *atomic.Uint64
	bypass atomic.Pointer[bypass] // nil: none. Only its goroutine sets it back to nil
	_      [128]byte
	idle   atomic.Bool // written by others, so not on the line above
	_      [127]byte
}

// bypass is what a reader needs to answer past the kernel's network stack.
type bypass struct {
	xs    []*xsk
	more  bool // queries wait for a new signature, which no packet will announce
	retry bool // replies wait for room in the network card
	stop  atomic.Bool
	gone  chan struct{} // closed when the sockets are
}

// newReaders prepares perSocket readers for every socket of one address. With
// one socket for each CPU that gslbd may use, it also pins reader i to the i-th
// of them and has the kernel steer packets there. With fewer workers than CPUs
// (GOMAXPROCS or a container's CPU limit) nothing is pinned, because the
// scheduler then knows better which CPUs are free.
func newReaders(socks []*UDPSocket, perSocket int) (g *readers, steered bool, err error) {
	g = &readers{}
	for _, u := range socks {
		for range perSocket {
			ev, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
			if err != nil {
				g.close()
				return nil, false, err
			}
			g.all = append(g.all, &reader{fd: u.fd, wake: ev, cpu: -1, wait: []unix.PollFd{
				{Fd: int32(u.fd), Events: unix.POLLIN}, //nolint:gosec // a file descriptor
				{Fd: int32(ev), Events: unix.POLLIN},   //nolint:gosec // a file descriptor
			}})
		}
	}
	g.behind = make([]word, (len(g.all)+63)/64)

	cpus := allowedCPUs()
	if perSocket != 1 || len(socks) < 2 || len(cpus) != len(socks) || steer(socks[0].fd, cpus) != nil {
		return g, false, nil
	}
	for i, r := range g.all {
		r.cpu = cpus[i]
	}
	return g, true, nil
}

// wakeAll ends every wait, for Close.
func (g *readers) wakeAll() {
	for _, r := range g.all {
		r.signal()
	}
}

// close releases what newReaders opened, after the readers have ended.
func (g *readers) close() {
	for _, r := range g.all {
		_ = unix.Close(r.wake)
	}
}

func (r *reader) signal() { _, _ = unix.Write(r.wake, []byte{1, 0, 0, 0, 0, 0, 0, 0}) }

// pin keeps the calling goroutine on r's CPU. The thread is never unlocked, so
// it ends with the goroutine and no other goroutine inherits the CPU mask.
func (r *reader) pin() {
	if r.cpu < 0 {
		return
	}
	runtime.LockOSThread()
	var set unix.CPUSet
	set.Set(r.cpu)
	_ = unix.SchedSetaffinity(0, &set) // on failure the reader just runs anywhere
}

// next receives a batch for reader i, from its own socket or else from one that
// is behind. With neither it waits until a query arrives, a reader asks for
// help or Close wakes it. 0 means look again.
func (g *readers) next(i int, in []mmsghdr) int {
	r := g.all[i]
	n, err := mmsg(unix.SYS_RECVMMSG, r.fd, in)
	if err == nil {
		// One full batch is a burst. Two in a row mean that a queue as long
		// as a batch waited for the time a batch takes, which is about what
		// waking another reader costs. Waiting for exactly that long is
		// never more than twice as bad as knowing the future (Karlin et al.,
		// "Competitive Snoopy Caching", 1988).
		full := n == len(in)
		g.mark(i, full && r.full)
		if full && r.full {
			g.callHelp(i)
		}
		r.full = full
		return n
	}
	r.full = false
	if j := g.findBehind(i); j >= 0 {
		return g.help(i, j, in)
	}
	by := r.bypass.Load()
	if g.waiting.n.Load() > 0 || by != nil && by.more {
		return 0
	}
	r.idle.Store(true)
	// Look again: a reader may have fallen behind before it could see that
	// this one is idle. A signal from then on stays in the eventfd, so none is
	// lost, and neither is one from Close.
	if g.findBehind(i) < 0 && g.waiting.n.Load() == 0 {
		var timeout *unix.Timespec
		if by != nil && by.retry {
			by.retry, timeout = false, &unix.Timespec{Nsec: 100_000}
		}
		_, _ = unix.Ppoll(r.wait, timeout, nil)
		if r.wait[1].Revents != 0 {
			var count [8]byte
			_, _ = unix.Read(r.wake, count[:])
		}
	}
	r.idle.Store(false)
	return 0
}

// help takes a batch from the socket of reader j.
func (g *readers) help(i, j int, in []mmsghdr) int {
	n, err := mmsg(unix.SYS_RECVMMSG, g.all[j].fd, in)
	if err != nil {
		n = 0
	}
	g.mark(j, n == len(in))
	if n == len(in) {
		g.callHelp(i) // still behind with two readers on it
	}
	g.all[i].helped.Add(uint64(n)) //nolint:gosec // not negative
	return n
}

// takeWaiting gives reader i a query that waits for its signature. When more
// of them wait it wakes a reader for the next one, which does the same.
func (g *readers) takeWaiting(i int, b *batch) int {
	n := g.waiting.take(b)
	if n > 0 && g.waiting.n.Load() > 0 {
		g.callHelp(i)
	}
	return n
}

// mark records whether reader i is behind. The word is shared, so it is only
// written when it changes.
func (g *readers) mark(i int, behind bool) {
	w, bit := &g.behind[i/64], uint64(1)<<(i%64)
	switch is := w.Load()&bit != 0; {
	case behind && !is:
		w.Or(bit)
	case !behind && is:
		w.And(^bit)
	}
}

// findBehind returns a reader that is behind, or -1. It starts looking after
// reader i, so that helpers spread over the readers that need them.
func (g *readers) findBehind(i int) int {
	for k := range len(g.behind) + 1 {
		at := (i/64 + k) % len(g.behind)
		w := g.behind[at].Load()
		if k == 0 {
			w &= ^uint64(0) << (i % 64)
		}
		if w != 0 {
			return at*64 + bits.TrailingZeros64(w)
		}
	}
	return -1
}

// callHelp wakes one idle reader, if there is one.
func (g *readers) callHelp(i int) {
	for k := 1; k < len(g.all); k++ {
		r := g.all[(i+k)%len(g.all)]
		if r.idle.Load() && r.idle.CompareAndSwap(true, false) {
			r.signal()
			return
		}
	}
}

// allowedCPUs lists the CPUs this process may run on, in order.
func allowedCPUs() []int {
	var set unix.CPUSet
	if unix.SchedGetaffinity(0, &set) != nil {
		return nil
	}
	cpus := make([]int, 0, set.Count())
	for c := 0; len(cpus) < cap(cpus); c++ {
		if set.IsSet(c) {
			cpus = append(cpus, c)
		}
	}
	return cpus
}

// steer attaches steerProgram to fd's SO_REUSEPORT group.
func steer(fd int, cpus []int) error {
	prog := steerProgram(cpus)
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_REUSEPORT_CBPF,
		&unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}) //nolint:gosec // at most 5 for each of 1024 CPUs
}

// steerProgram hands a packet received on cpus[i] to socket i. For any other
// CPU the result is out of range, and the kernel falls back to its flow hash.
// It has five instructions for each run of consecutive CPUs.
func steerProgram(cpus []int) []unix.SockFilter {
	const skfAdCPU = 0xfffff000 + 36 // SKF_AD_OFF + SKF_AD_CPU: the CPU running the program
	prog := []unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: skfAdCPU}}
	for first := 0; first < len(cpus); {
		last := first
		for last+1 < len(cpus) && cpus[last+1] == cpus[last]+1 {
			last++
		}
		//nolint:gosec // CPU numbers are small and not negative
		prog = append(prog,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K, K: uint32(cpus[last]), Jt: 4}, // to the next run
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: uint32(cpus[first]), Jf: 2},
			unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_SUB | unix.BPF_K, K: uint32(cpus[first] - first)},
			unix.SockFilter{Code: unix.BPF_RET | unix.BPF_A},
			unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: ^uint32(0)})
		first = last + 1
	}
	return append(prog, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: ^uint32(0)})
}
