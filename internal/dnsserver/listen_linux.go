//go:build linux

package dnsserver

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// reusePort: one UDP socket per core, spread by the kernel's flow hash, so
// every core drains its own socket. (Upgrades do not re-bind: SIGUSR2 hands
// the existing sockets to the new process; see cmd/gslbd/upgrade.go.)
const reusePort = true

var listenConfig = net.ListenConfig{Control: func(network, _ string, rc syscall.RawConn) error {
	var serr error
	if err := rc.Control(func(fd uintptr) {
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); serr != nil {
			return
		}
		if network[:3] == "udp" {
			// RFC 9715 R2 / appendix C: never fragment UDP replies, but ignore
			// path MTU updates (ICMP can be spoofed to shrink them); fall back
			// to plain "don't fragment off" on kernels without OMIT.
			// Best effort: an option missing for the family is harmless.
			if unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_OMIT) != nil {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
			}
			if unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_OMIT) != nil {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DONT)
			}
			return
		}
		// RFC 10001 3.2: TCP MSS at most 1388, so replies avoid fragmentation
		// on tunnelled paths. Set on the listener, inherited by connections.
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1388)
	}); err != nil {
		return err
	}
	return serr
}}
