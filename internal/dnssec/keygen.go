package dnssec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Generate creates a key for zone in BIND format under dir and returns its
// path prefix. ksk sets the SEP flag (257). Timing fields of t that are set
// are written to the private file.
func Generate(dir, zone string, alg uint8, ksk bool, t Key) (string, error) {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: dns.ZONE, Protocol: 3, Algorithm: alg}
	if ksk {
		k.Flags |= dns.SEP
	}
	bits := map[uint8]int{dns.ECDSAP256SHA256: 256, dns.ECDSAP384SHA384: 384, dns.ED25519: 256, dns.RSASHA256: 2048}[alg]
	if bits == 0 {
		return "", fmt.Errorf("algorithm %d not supported", alg)
	}
	priv, err := k.Generate(bits)
	if err != nil {
		return "", err
	}
	prefix := filepath.Join(dir, fmt.Sprintf("K%s+%03d+%05d", dns.Fqdn(zone), alg, k.KeyTag()))
	now := time.Now().UTC().Format("20060102150405")
	pub := fmt.Sprintf("; This is a %s, keyid %d, for %s\n; Created: %s\n%s\n", map[bool]string{true: "key-signing key", false: "zone-signing key"}[ksk], k.KeyTag(), dns.Fqdn(zone), now, k.String())
	if err := os.WriteFile(prefix+".key", []byte(pub), 0o644); err != nil { //nolint:gosec // public key
		return "", err
	}
	private := k.PrivateKeyString(priv)
	private = strings.TrimRight(private, "\n") + "\nCreated: " + now + "\n"
	if err := os.WriteFile(prefix+".private", []byte(private), 0o600); err != nil {
		return "", err
	}
	t.File = prefix
	return prefix, WriteTiming(&t)
}
