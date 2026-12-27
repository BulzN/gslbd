// Package xdpfilter loads and drives the XDP pre-filter (bpf/filter.c).
//
// The program is compiled with clang by "make bpf", and by the Dockerfile for a
// release. It is not in the repository, because nobody can review a binary.
// Without it gslbd builds and runs, and refuses a configuration that asks for
// the filter.
package xdpfilter

import (
	"bytes"
	"embed"
	"encoding/binary"
	"errors"
	"io/fs"
	"structs"

	"github.com/cilium/ebpf"
)

// The directory and not the objects in it, which would have to be there.
//
//go:embed bpf
var objects embed.FS

// ErrNoProgram is returned by Load when the program was not built in.
var ErrNoProgram = errors.New("this gslbd was built without the XDP program: run make bpf before go build, or use a release")

// program returns the compiled filter for this CPU's byte order.
func program() (*ebpf.CollectionSpec, error) {
	name := "bpf/filter_el.o"
	if binary.NativeEndian.Uint16([]byte{0, 1}) == 1 {
		name = "bpf/filter_eb.o"
	}
	elf, err := objects.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoProgram
	}
	if err != nil {
		return nil, err
	}
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(elf))
}

// loaded is the program and its maps in the kernel, by their names in filter.c.
type loaded struct {
	DNSFilter   *ebpf.Program `ebpf:"dns_filter"`
	SettingsMap *ebpf.Map     `ebpf:"settings_map"`
	Tat         *ebpf.Map     `ebpf:"tat"`
	UvTat       *ebpf.Map     `ebpf:"uv_tat"`
	Exempt4     *ebpf.Map     `ebpf:"exempt4"`
	Exempt6     *ebpf.Map     `ebpf:"exempt6"`
	Stats       *ebpf.Map     `ebpf:"stats"`
	Own         *ebpf.Map     `ebpf:"own"`
	Xsks        *ebpf.Map     `ebpf:"xsks"`
}

func (l *loaded) Close() error {
	return errors.Join(l.DNSFilter.Close(), l.SettingsMap.Close(), l.Tat.Close(), l.UvTat.Close(),
		l.Exempt4.Close(), l.Exempt6.Close(), l.Stats.Close(), l.Own.Close(), l.Xsks.Close())
}

// The structs that filter.c shares with this package, field by field.
// TestLayout compares them with the type information in the compiled program.

type settings struct {
	_            structs.HostLayout
	PeriodNs     uint64
	BurstNs      uint64
	UvPeriodNs   uint64
	UvBurstNs    uint64
	WallOffsetNs int64
	K0, K1       uint64
	Pk0, Pk1     uint64
	V6MaskHi     uint64
	V6MaskLo     uint64
	V4Mask       uint32
	L3           uint8
	Cookies      uint8
	HasPrev      uint8
	Bypass       uint8
	Ports        [4]uint16
	Mac          [3]uint16
	Pad          uint16
}

type lpm4 struct {
	_         structs.HostLayout
	Prefixlen uint32
	Addr      uint32
}

type addrPort struct {
	_    structs.HostLayout
	Addr [16]uint8
	Port [2]uint8
	Pad  uint16
}

type lpm6 struct {
	_         structs.HostLayout
	Prefixlen uint32
	Addr      [16]uint8
}
