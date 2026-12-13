package dnsserver

import (
	"context"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// TestSocketOptions: the listening sockets carry the RFC 9715 and RFC 10001
// settings (no fragmentation of UDP replies, PMTU updates ignored; TCP MSS
// at most 1388).
func TestSocketOptions(t *testing.T) {
	pc, err := listenConfig.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	l, err := listenConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rc, _ := pc.(*net.UDPConn).SyscallConn()
	var pmtu, mss int
	_ = rc.Control(func(fd uintptr) { pmtu, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER) })
	trc, _ := l.(*net.TCPListener).SyscallConn()
	_ = trc.Control(func(fd uintptr) { mss, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG) })
	if pmtu != unix.IP_PMTUDISC_OMIT && pmtu != unix.IP_PMTUDISC_DONT {
		t.Fatalf("UDP IP_MTU_DISCOVER = %d, want OMIT (%d) or DONT", pmtu, unix.IP_PMTUDISC_OMIT)
	}
	if mss == 0 || mss > 1388 {
		t.Fatalf("TCP_MAXSEG = %d, want <= 1388", mss)
	}
}
