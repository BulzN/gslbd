package xdpfilter

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// TestLayout compares the structs that Go writes into the program's maps with
// the ones the compiler saw, name, offset and size of every field. The kernel
// checks the size of the whole only, so two swapped fields would load, and the
// filter would then work with the wrong budget or key.
func TestLayout(t *testing.T) {
	spec, err := program()
	if errors.Is(err, ErrNoProgram) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		c btf.Type
		v any
	}{
		{spec.Maps["settings_map"].Value, settings{}},
		{spec.Maps["exempt4"].Key, lpm4{}},
		{spec.Maps["exempt6"].Key, lpm6{}},
		{spec.Maps["own"].Key, addrPort{}},
	} {
		s, ok := btf.As[*btf.Struct](c.c)
		if !ok {
			t.Fatalf("%v is no struct", c.c)
		}
		typ := reflect.TypeOf(c.v)
		if int(s.Size) != int(typ.Size()) {
			t.Errorf("%s: %d bytes in C, %d in Go", s.Name, s.Size, typ.Size())
		}
		var fields []reflect.StructField
		for _, f := range reflect.VisibleFields(typ) {
			if f.Name != "_" {
				fields = append(fields, f)
			}
		}
		if len(fields) != len(s.Members) {
			t.Fatalf("%s: %d fields in C, %d in Go", s.Name, len(s.Members), len(fields))
		}
		for i, m := range s.Members {
			f := fields[i]
			size, err := btf.Sizeof(m.Type)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.EqualFold(strings.ReplaceAll(m.Name, "_", ""), f.Name) || uintptr(m.Offset.Bytes()) != f.Offset || uintptr(size) != f.Type.Size() {
				t.Errorf("%s: %s at %d, %d bytes in C, and %s at %d, %d bytes in Go", s.Name, m.Name, m.Offset.Bytes(), size, f.Name, f.Offset, f.Type.Size())
			}
		}
	}
}
