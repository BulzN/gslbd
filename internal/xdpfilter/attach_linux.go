package xdpfilter

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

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
	f, err := Load(c)
	if err != nil {
		return nil, err
	}
	var flags link.XDPAttachFlags
	switch c.Mode {
	case "native":
		flags = link.XDPDriverMode
	case "generic":
		flags = link.XDPGenericMode
	}
	if f.link, err = link.AttachXDP(link.XDPOptions{Program: f.objs.DnsFilter, Interface: iface.Index, Flags: flags}); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("attach XDP to %s (needs CAP_NET_ADMIN): %w", c.Interface, err)
	}
	return f, nil
}
