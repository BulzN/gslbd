package xdpfilter

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// l3Interface reports whether an interface has no link-layer header:
// anything but Ethernet (ARPHRD_ETHER 1) and loopback (772), which XDP
// sees with a 14-byte Ethernet header.
func l3Interface(name string) bool {
	raw, err := os.ReadFile("/sys/class/net/" + name + "/type")
	if err != nil {
		return false
	}
	t, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	return t != 1 && t != 772
}

// socketQueues counts the receive queues that also have a send queue. An
// AF_XDP socket on another one receives, and the kernel never sends its replies.
func socketQueues(name string) int {
	rx, _ := filepath.Glob("/sys/class/net/" + name + "/queues/rx-*")
	tx, _ := filepath.Glob("/sys/class/net/" + name + "/queues/tx-*")
	return min(len(rx), len(tx))
}

// noBypass says why the bypass cannot work on an interface. The kernel would not
// complain, and lose the queries or the replies.
func noBypass(ifindex int, l3 bool) error {
	iface, err := net.InterfaceByIndex(ifindex)
	if err != nil {
		return err
	}
	if l3 || iface.MTU < 1500 {
		return fmt.Errorf("%s is not Ethernet with an MTU of 1500 or more", iface.Name)
	}
	dir := "/sys/class/net/" + iface.Name
	if _, err := os.Stat(dir + "/bonding"); err == nil {
		return fmt.Errorf("%s is a bond, and its packets belong to the queues of the interfaces in it", iface.Name)
	}
	uppers, _ := filepath.Glob(dir + "/upper_*")
	for _, u := range uppers {
		if kind, _ := os.ReadFile(u + "/uevent"); strings.Contains(string(kind), "DEVTYPE=vlan\n") {
			return fmt.Errorf("%s has VLAN interfaces, and a network card removes the tag before the program can see it", iface.Name)
		}
	}
	return nil
}

// Attachment returns a copy of the filter's hold on its interface.
func (f *Filter) Attachment() (*Attachment, error) {
	l, ok := f.link.(interface{ FD() int })
	if !ok {
		return nil, errors.New("xdp: not attached")
	}
	fd, err := unix.FcntlInt(uintptr(l.FD()), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &Attachment{File: os.NewFile(uintptr(fd), "xdp"), Mode: f.cfg.Mode}, nil //nolint:gosec // a file descriptor
}

// takeOver returns the link in a, if it can go on with the program of c. If not
// it is detached, because the interface has room for one.
func takeOver(a *Attachment, c Config, ifindex int) link.Link {
	fd, err := unix.FcntlInt(a.File.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	l, err := link.NewFromFD(fd)
	if err != nil {
		return nil
	}
	info, err := l.Info()
	if err == nil && info.XDP() != nil && int(info.XDP().Ifindex) == ifindex && a.Mode == c.Mode {
		return l
	}
	_ = l.Detach()
	_ = l.Close()
	return nil
}

// Attach loads the program and attaches it to c.Interface. It closes c.Old.
func Attach(c Config) (_ *Filter, err error) {
	var old link.Link
	defer func() {
		if err != nil && old != nil {
			_ = old.Close()
		}
	}()
	if c.Old != nil {
		defer c.Old.File.Close() //nolint:errcheck // takeOver has made a copy
	}
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return nil, err
	}
	c.L3 = l3Interface(c.Interface)
	copy(c.MAC[:], iface.HardwareAddr)
	var flags link.XDPAttachFlags
	switch c.Mode {
	case "native":
		flags = link.XDPDriverMode
	case "generic":
		flags = link.XDPGenericMode
	}
	if c.Old != nil {
		old = takeOver(c.Old, c, iface.Index)
		c.Old = nil
	}
	f, err := Load(c)
	if err != nil {
		return nil, err
	}
	first := f.attach(iface.Index, flags, old)
	if first == nil {
		return f, nil
	}
	if !f.frags {
		_ = f.Close()
		return nil, fmt.Errorf("attach XDP to %s (needs CAP_NET_ADMIN): %w", c.Interface, first)
	}
	// The fragment-aware program is refused by a driver without XDP
	// multi-buffer support. Most drivers took it only in 5.18+ and some
	// still lack it, and nobody asked for the flag, so retry once without
	// it. A non-frags program is accepted on the same interface as long as
	// the MTU fits one buffer.
	_ = f.Close()
	c.noFrags = true
	if f, err = Load(c); err != nil {
		return nil, errors.Join(first, err)
	}
	if err := f.attach(iface.Index, flags, old); err != nil {
		_ = f.Close()
		if c.Mode != "generic" && errors.Is(err, syscall.EINVAL) {
			err = fmt.Errorf("%w (%s)", err, refusedHint)
		}
		return nil, fmt.Errorf("attach XDP to %s (needs CAP_NET_ADMIN; with the fragment-aware program: %w): %w", c.Interface, first, err)
	}
	return f, nil
}

// refusedHint: a driver that has XDP but not for this NIC's settings answers
// with a bare EINVAL, its reason goes only to the kernel log, and the kernel
// does not fall back to generic mode. AWS's ena does this at its default
// jumbo MTU, and with more than half of its queues in use.
const refusedHint = "the driver refused it and the reason is in the kernel log (dmesg); usual causes: the MTU is too large for XDP (ip link set mtu), or too many queues are in use (ethtool -L); mode: generic works without either change, at a higher cost per packet"

// attach attaches the program, or puts it into old if that is not nil.
func (f *Filter) attach(ifindex int, flags link.XDPAttachFlags, old link.Link) (err error) {
	f.index = ifindex
	if old != nil {
		if err := old.Update(f.objs.DNSFilter); err != nil {
			return err
		}
		f.link = old
		return nil
	}
	f.link, err = link.AttachXDP(link.XDPOptions{Program: f.objs.DNSFilter, Interface: ifindex, Flags: flags})
	return err
}
