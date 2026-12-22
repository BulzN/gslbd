//go:build !linux

package dnsserver

import (
	"errors"
	"net"
	"os"
)

// enablePktinfo is Linux only; elsewhere wildcard binds keep the warning.
func enablePktinfo(*net.UDPConn) error { return errors.ErrUnsupported }

// serveUDP answers one datagram per syscall pair. Linux uses the batched
// loop in udp_linux.go.
func (s *Server) serveUDP(c *net.UDPConn, w *worker, _ bool) {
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
