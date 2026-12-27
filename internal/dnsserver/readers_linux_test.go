// SPDX-License-Identifier: AGPL-3.0-or-later

package dnsserver

import (
	"net"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// onCPU runs f on a thread that stays on one CPU, so that a packet it sends
// over loopback is also received there.
func onCPU(t *testing.T, cpu int, f func()) {
	t.Helper()
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		var set unix.CPUSet
		set.Set(cpu)
		err := unix.SchedSetaffinity(0, &set)
		if err == nil {
			f()
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Skip("cannot stay on one CPU:", err)
	}
}

func group(t *testing.T, n int) (*readers, bool, *net.UDPAddr) {
	t.Helper()
	socks, err := listenUDP("127.0.0.1:0", n)
	if err != nil {
		t.Fatal(err)
	}
	g, steered, err := newReaders(socks, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range g.all {
		r.helped = new(atomic.Uint64)
	}
	t.Cleanup(func() {
		g.close()
		Sockets{UDP: socks}.close()
	})
	return g, steered, socks[0].LocalAddr().(*net.UDPAddr) //nolint:forcetypeassert // a UDP socket
}

func received(r *reader) int {
	b := newBatch()
	n, _ := mmsg(unix.SYS_RECVMMSG, r.fd, b.in[:])
	return n
}

// TestSteering: a packet goes to the reader of the CPU that received it, for
// every CPU and from many ports. With the kernel's flow hash instead, this
// fails for all but one port in as many as there are CPUs.
func TestSteering(t *testing.T) {
	cpus := allowedCPUs()
	if len(cpus) < 2 {
		t.Skip("one CPU")
	}
	g, steered, addr := group(t, len(cpus))
	if !steered {
		t.Fatal("one socket for each CPU, and no steering")
	}
	const ports = 20
	for i, cpu := range cpus {
		onCPU(t, cpu, func() {
			for range ports {
				c, err := net.DialUDP("udp", nil, addr)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = c.Write([]byte("x"))
				_ = c.Close()
			}
		})
		for j, r := range g.all {
			want := 0
			if i == j {
				want = ports
			}
			if got := received(r); got != want {
				t.Fatalf("sent on CPU %d: reader %d (CPU %d) has %d packets, want %d", cpu, j, r.cpu, got, want)
			}
		}
	}
}

// TestSteeringProgram runs the program for CPU sets with gaps. The kernel's
// interpreter is not reachable without a packet on each CPU, so this checks the
// program with a small one.
func TestSteeringProgram(t *testing.T) {
	run := func(prog []unix.SockFilter, cpu uint32) uint32 {
		var a uint32
		for pc := 0; ; pc++ {
			switch in := prog[pc]; in.Code {
			case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
				a = cpu
			case unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K:
				if a > in.K {
					pc += int(in.Jt)
				} else {
					pc += int(in.Jf)
				}
			case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
				if a >= in.K {
					pc += int(in.Jt)
				} else {
					pc += int(in.Jf)
				}
			case unix.BPF_ALU | unix.BPF_SUB | unix.BPF_K:
				a -= in.K
			case unix.BPF_RET | unix.BPF_A:
				return a
			case unix.BPF_RET | unix.BPF_K:
				return in.K
			default:
				t.Fatalf("instruction %d: unknown code %#x", pc, in.Code)
			}
		}
	}
	for _, cpus := range [][]int{{0, 1, 2, 3}, {4, 5, 6, 7}, {0, 2, 4}, {1, 2, 8, 9, 10, 31}, {3}} {
		prog := steerProgram(cpus)
		if runs := len(prog) / 5; len(prog) != 5*runs+2 || runs > len(cpus) {
			t.Errorf("%v: %d instructions", cpus, len(prog))
		}
		for cpu := range 40 {
			want := ^uint32(0) // out of range: the kernel falls back to its flow hash
			if i := slices.Index(cpus, cpu); i >= 0 {
				want = uint32(i) //nolint:gosec // small
			}
			if got := run(prog, uint32(cpu)); got != want { //nolint:gosec // small
				t.Errorf("CPUs %v: a packet on CPU %d goes to socket %d, want %d", cpus, cpu, int32(got), int32(want)) //nolint:gosec // -1 is easier to read
			}
		}
	}
}

// TestHelp: a reader that is idle, and one that has not looked yet, take over
// from a reader that is behind. A single full batch does not count.
func TestHelp(t *testing.T) {
	if len(allowedCPUs()) < 2 {
		t.Skip("one CPU")
	}
	g, _, addr := group(t, 2)
	b := newBatch()
	// All packets go to one socket, whichever that is.
	c, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	fill := func(n int) {
		for range n {
			_, _ = c.Write([]byte("x"))
		}
	}
	onCPU(t, allowedCPUs()[0], func() { fill(udpBatch) })
	i := 0
	if n, _ := unix.Poll(g.all[0].wait[:1], 0); n == 0 {
		i = 1 // next would wait for a packet on socket 0
	}
	if n := g.next(i, b.in[:]); n != udpBatch {
		t.Fatalf("batch of %d", n)
	}
	if g.findBehind(0) >= 0 {
		t.Fatal("one full batch, and the reader counts as behind")
	}

	other := 1 - i
	helped := make(chan int)
	go func() {
		b := newBatch()
		n := 0
		for n == 0 { // waits, is woken, helps
			n = g.next(other, b.in[:])
		}
		helped <- n
	}()
	for !g.all[other].idle.Load() {
		time.Sleep(time.Millisecond)
	}
	onCPU(t, allowedCPUs()[0], func() { fill(3*udpBatch - 1) })
	if n := g.next(i, b.in[:]); n != udpBatch {
		t.Fatalf("batch of %d", n)
	}
	select {
	case n := <-helped:
		if n != udpBatch {
			t.Fatalf("the idle reader took %d queries, want a batch", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the idle reader was not woken")
	}
	if got := g.all[other].helped.Load(); got != udpBatch {
		t.Fatalf("%d queries counted as helped, want %d", got, udpBatch)
	}
	if n := g.next(i, b.in[:]); n != udpBatch-1 || g.findBehind(0) >= 0 {
		t.Fatalf("last batch %d, want %d, and nobody behind", n, udpBatch-1)
	}
}

// TestSendAfterRefusal: a reply the kernel refuses costs that reply only. The
// others in the batch go to other clients.
func TestSendAfterRefusal(t *testing.T) {
	to, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = to.Close() }()
	g, _, _ := group(t, 1)
	b := newBatch()
	const n, refused = 20, 4
	for i := range n {
		sa := &unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: [4]byte{127, 0, 0, 1}}
		if i != 0 && i != 7 && i != 8 && i != n-1 { // these have port 0: EINVAL
			p := to.LocalAddr().(*net.UDPAddr).Port //nolint:forcetypeassert // a UDP socket
			*(*[2]byte)(unsafe.Pointer(&sa.Port)) = [2]byte{byte(p >> 8), byte(p)}
		}
		b.resps[i][0] = byte(i)
		b.outIov[i].Base = &b.resps[i][0]
		b.outIov[i].SetLen(1)
		b.out[i].hdr.Name = (*byte)(unsafe.Pointer(sa))
		b.out[i].hdr.Namelen = unix.SizeofSockaddrInet4
	}
	var st shard
	st.send(g, 0, b.out[:n])
	got := 0
	for buf := make([]byte, 8); got < n; got++ {
		_ = to.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := to.Read(buf); err != nil {
			break
		}
	}
	if d := st.dropped[dropSendError].Load(); got != n-refused || d != refused {
		t.Fatalf("%d of %d arrived, %d counted as refused", got, n-refused, d)
	}
}

// TestWaiting: a query comes out of the queue as it went in, in turn, and the
// queue does not grow without end.
func TestWaiting(t *testing.T) {
	var q waiting
	in, out := newBatch(), newBatch()
	fill := func(i, k int) {
		in.names[i].Port, in.names[i].Addr[15] = uint16(k), byte(k)
		in.in[i].hdr.Namelen = unix.SizeofSockaddrInet6 - uint32(k%2)
		in.in[i].hdr.SetControllen(8 * (k % ctlWords))
		in.inCtl[i][k%ctlWords] = uint64(k)
		in.in[i].len = uint32(12 + k%4000)
		in.reqs[i][11+k%4000] = byte(k)
	}
	if q.take(out) != 0 || q.q != nil {
		t.Fatal("an empty queue has something")
	}
	put, taken := 0, 0
	for ; put < waitingMax; put++ {
		fill(put%udpBatch, put)
		if !q.put(in, put%udpBatch) {
			t.Fatalf("full after %d", put)
		}
	}
	if q.put(in, 0) {
		t.Fatal("more fit than the limit")
	}
	for ; taken < waitingMax+10; taken++ { // past the end of the ring
		if q.take(out) != 1 {
			t.Fatalf("empty after %d", taken)
		}
		k, h := taken, &out.in[0]
		if out.names[0].Port != uint16(k) || out.names[0].Addr[15] != byte(k) || h.hdr.Namelen != unix.SizeofSockaddrInet6-uint32(k%2) ||
			int(h.hdr.Controllen) != 8*(k%ctlWords) || out.inCtl[0][k%ctlWords] != uint64(k) ||
			h.len != uint32(12+k%4000) || out.reqs[0][11+k%4000] != byte(k) {
			t.Fatalf("query %d changed in the queue", k)
		}
		if put < waitingMax+10 {
			fill(0, put)
			if !q.put(in, 0) {
				t.Fatalf("no room after %d were taken", taken+1)
			}
			put++
		}
	}
	if q.take(out) != 0 {
		t.Fatal("more came out than went in")
	}
}
