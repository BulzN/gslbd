// Package geoiptest writes small MMDB files for tests, with MaxMind's own
// writer, so the reader is tested against an independent implementation.
// Only tests import it: mmdbwriter never reaches the gslbd binary.
package geoiptest

import (
	"fmt"
	"net"
	"os"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// Write writes an IPv6 database (IPv4 networks go in its IPv4 subtree, as
// in MaxMind's own databases) mapping each CIDR to its record. A record
// holds strings and maps of strings, such as
// {"country": {"iso_code": "DE"}, "continent": {"code": "EU"}}.
func Write(path string, records map[string]map[string]any) error {
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "gslbd-test", RecordSize: 24, IncludeReservedNetworks: true})
	if err != nil {
		return err
	}
	for cidr, rec := range records {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return err
		}
		v, err := value(rec)
		if err != nil {
			return err
		}
		if err := tree.Insert(n, v); err != nil {
			return fmt.Errorf("%s: %w", cidr, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := tree.WriteTo(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func value(v any) (mmdbtype.DataType, error) {
	switch v := v.(type) {
	case string:
		return mmdbtype.String(v), nil
	case map[string]any:
		m := mmdbtype.Map{}
		for k, e := range v {
			ev, err := value(e)
			if err != nil {
				return nil, err
			}
			m[mmdbtype.String(k)] = ev
		}
		return m, nil
	}
	return nil, fmt.Errorf("unsupported value %T", v)
}
