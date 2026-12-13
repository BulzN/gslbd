// Package xdpfilter loads and drives the XDP pre-filter (bpf/filter.c).
//
// The BPF object is compiled from bpf/filter.c by bpf2go and committed, so
// building gslbd needs no clang. To regenerate (Linux, clang >= 14,
// libbpf headers):
//
//	go generate ./internal/xdpfilter
package xdpfilter

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -mcpu=v3" -type settings -type key -type lpm4 -type lpm6 filter bpf/filter.c
