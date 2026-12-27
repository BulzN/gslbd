package xdpfilter

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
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

// Attach loads the program and attaches it to c.Interface.
func Attach(c Config) (*Filter, error) {
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return nil, err
	}
	c.L3 = l3Interface(c.Interface)
	var flags link.XDPAttachFlags
	switch c.Mode {
	case "native":
		flags = link.XDPDriverMode
	case "generic":
		flags = link.XDPGenericMode
	}
	f, err := Load(c)
	if err != nil {
		return nil, err
	}
	first := f.attach(iface.Index, flags)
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
	if err := f.attach(iface.Index, flags); err != nil {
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

func (f *Filter) attach(ifindex int, flags link.XDPAttachFlags) (err error) {
	f.link, err = link.AttachXDP(link.XDPOptions{Program: f.objs.DNSFilter, Interface: ifindex, Flags: flags})
	return err
}
