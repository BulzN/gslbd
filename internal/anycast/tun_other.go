//go:build !linux

package anycast

import (
	"errors"
	"net/netip"
)

// TUN is the kernel side of anycast. It needs Linux.
type TUN struct{}

// OpenTUN fails outside Linux.
func OpenTUN(uint32, []netip.Prefix) (*TUN, error) {
	return nil, errors.New("anycast needs Linux (a TUN device and netlink routes)")
}

// Name is the device name.
func (*TUN) Name() string { return "" }

// Announce is never reached.
func (*TUN) Announce() error { return nil }

// Withdraw is never reached.
func (*TUN) Withdraw() error { return nil }

// Close is never reached.
func (*TUN) Close() error { return nil }
