package anycast

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// TUN is the kernel side of anycast: a TUN device owned by this process and
// the routes to the prefixes through it, in one routing table.
type TUN struct {
	file     *os.File // the TUN; closing it deletes the device and its routes
	name     string
	ifindex  uint32
	table    uint32
	prefixes []netip.Prefix
}

var seq atomic.Uint32

// OpenTUN creates the device (gslb0, gslb1, ...: the kernel picks a free
// name, so an upgrading process gets its own next to the old one's) and
// brings it up. It announces nothing yet.
func OpenTUN(table uint32, prefixes []netip.Prefix) (*TUN, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("anycast: /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq("gslb%d")
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("anycast: create TUN device (needs CAP_NET_ADMIN): %w", err)
	}
	t := &TUN{file: os.NewFile(uintptr(fd), "/dev/net/tun"), name: ifr.Name(), table: table, prefixes: prefixes}
	if err := t.up(); err != nil {
		_ = t.file.Close()
		return nil, err
	}
	ifi, err := net.InterfaceByName(t.name)
	if err != nil {
		_ = t.file.Close()
		return nil, err
	}
	t.ifindex = uint32(ifi.Index) //nolint:gosec // interface indexes are positive int32
	return t, nil
}

// up sets IFF_UP. A route through a device that is down would be flagged
// linkdown, and a BGP daemon may not export it.
func (t *TUN) up() error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(s) }()
	ifr, err := unix.NewIfreq(t.name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("anycast: bring %s up: %w", t.name, err)
	}
	return nil
}

// Name is the device name.
func (t *TUN) Name() string { return t.name }

// Announce adds a route to every prefix through the device. The route is
// appended, so another process's route to the same prefix (the other half
// of a SIGUSR2 upgrade) stays, and the prefix is never withdrawn in between.
func (t *TUN) Announce() error {
	for _, p := range t.prefixes {
		if err := t.route(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_APPEND, p); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("add %s via %s table %d: %w", p, t.name, t.table, err)
		}
	}
	return nil
}

// Withdraw deletes this device's route to every prefix, and no other.
func (t *TUN) Withdraw() error {
	var errs []error
	for _, p := range t.prefixes {
		if err := t.route(unix.RTM_DELROUTE, 0, p); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("delete %s via %s table %d: %w", p, t.name, t.table, err))
		}
	}
	return errors.Join(errs...)
}

// Close withdraws and deletes the device.
func (t *TUN) Close() error {
	err := t.Withdraw()
	return errors.Join(err, t.file.Close())
}

// route sends one RTM_NEWROUTE or RTM_DELROUTE for p through the device and
// waits for the kernel's answer.
func (t *TUN) route(typ uint16, flags uint16, p netip.Prefix) error {
	family := byte(unix.AF_INET6)
	if p.Addr().Is4() {
		family = unix.AF_INET
	}
	rtm := unix.RtMsg{Family: family, Dst_len: uint8(p.Bits()), Table: unix.RT_TABLE_UNSPEC} //nolint:gosec // <= 128
	if typ == unix.RTM_NEWROUTE {
		rtm.Protocol, rtm.Scope, rtm.Type = unix.RTPROT_STATIC, unix.RT_SCOPE_LINK, unix.RTN_UNICAST
	} else {
		rtm.Scope = unix.RT_SCOPE_NOWHERE // match any scope, like ip route del
	}
	body := make([]byte, unix.SizeofRtMsg)
	body[0], body[1], body[4], body[5], body[6], body[7] = rtm.Family, rtm.Dst_len, rtm.Table, rtm.Protocol, rtm.Scope, rtm.Type
	body = attr(body, unix.RTA_DST, p.Addr().AsSlice())
	body = attr(body, unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, t.ifindex))
	body = attr(body, unix.RTA_TABLE, binary.NativeEndian.AppendUint32(nil, t.table))

	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(s) }()
	if err := unix.Bind(s, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	n := seq.Add(1)
	msg := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	binary.NativeEndian.PutUint32(msg[0:], uint32(unix.SizeofNlMsghdr+len(body))) //nolint:gosec // small
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	binary.NativeEndian.PutUint32(msg[8:], n)
	msg = append(msg, body...)
	if err := unix.Sendto(s, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		m, _, err := unix.Recvfrom(s, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:m])
		if err != nil {
			return err
		}
		for _, r := range msgs {
			if r.Header.Seq != n || r.Header.Type != unix.NLMSG_ERROR || len(r.Data) < 4 {
				continue
			}
			if code := int32(binary.NativeEndian.Uint32(r.Data)); code != 0 { //nolint:gosec // errno is an int32
				return unix.Errno(-code)
			}
			return nil
		}
	}
}

// attr appends one rtattr, padded to 4 bytes.
func attr(b []byte, typ uint16, v []byte) []byte {
	l := unix.SizeofRtAttr + len(v)
	b = binary.NativeEndian.AppendUint16(b, uint16(l)) //nolint:gosec // small
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
