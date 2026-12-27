//go:build !linux

package xdpfilter

import "errors"

// Attach: XDP is a Linux facility. (eBPF for Windows has an XDP hook, but
// with a different program model; it is not supported.)
func Attach(Config) (*Filter, error) { return nil, errors.New("xdp: Linux only") }

// Attachment returns a copy of the filter's hold on its interface.
func (f *Filter) Attachment() (*Attachment, error) { return nil, errors.New("xdp: Linux only") }

func noBypass(int, bool) error { return errors.New("xdp: Linux only") }

func socketQueues(string) int { return 1 }
