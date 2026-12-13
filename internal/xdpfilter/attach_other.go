//go:build !linux

package xdpfilter

import "errors"

// Attach: XDP is a Linux facility. (eBPF for Windows has an XDP hook, but
// with a different program model; it is not supported.)
func Attach(Config) (*Filter, error) { return nil, errors.New("xdp: Linux only") }
