//go:build !linux

package xdpfilter

// monotonicNow: XDP exists on Linux only; elsewhere loading fails first.
func monotonicNow() int64 { return 0 }
