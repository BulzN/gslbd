//go:build !linux

package dnsserver

import (
	"errors"
	"net"
	"os"
	"runtime"
	"time"
)

// UDPSocket is a bound UDP socket.
type UDPSocket struct{ *net.UDPConn }

// NewUDPSocket takes over c.
func NewUDPSocket(c *net.UDPConn) (*UDPSocket, error) { return &UDPSocket{c}, nil }

func (u *UDPSocket) setReadBuffer(n int) { _ = u.SetReadBuffer(n) }

// enablePktinfo is Linux only; elsewhere wildcard binds keep the warning.
func (u *UDPSocket) enablePktinfo() error { return errors.ErrUnsupported }

func udpWorkers(int) int { return runtime.GOMAXPROCS(0) }

// readers are the UDP readers of one address.
type readers struct{ all []*UDPSocket }

func newReaders(socks []*UDPSocket, perSocket int) (g *readers, steered bool, err error) {
	g = &readers{}
	for _, c := range socks {
		for range perSocket {
			g.all = append(g.all, c)
		}
	}
	return g, false, nil
}

func (g *readers) wakeAll() {
	for _, c := range g.all {
		_ = c.SetReadDeadline(time.Now())
	}
}

func (g *readers) close() {}

// StartBypass is Linux only.
func (s *Server) StartBypass(int, int, bool, func(queue, fd int) error) (zeroCopy bool, err error) {
	return false, errors.ErrUnsupported
}

// StopBypass undoes StartBypass.
func (s *Server) StopBypass() {}

// serveUDP answers one datagram per syscall pair. Linux uses the batched
// loop in udp_linux.go.
func (s *Server) serveUDP(g *readers, i int, w *worker, _ bool) {
	c := g.all[i]
	defer s.udpWG.Done()
	for !s.closing.Load() {
		n, from, err := c.ReadFromUDPAddrPort(w.in)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
				return // closed, or the deadline Close sets
			}
			continue
		}
		w.port = from.Port()
		resp := w.handle(w.in[:n], from.Addr(), false)
		w.flushLog()
		if resp != nil {
			_, _ = c.WriteToUDPAddrPort(resp, from)
		}
	}
}
