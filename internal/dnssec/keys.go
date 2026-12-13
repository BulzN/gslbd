// Package dnssec signs gslbd's zones online (RFC 4033, 4034, 4035).
//
// Keys are BIND-format key pairs (K<zone>.+<alg>+<tag>.key and .private),
// so dnssec-keygen, dnssec-settime and gslbd -dnssec-keygen interoperate.
// The timing metadata in the private file (RFC 7583 terms: Publish,
// Activate, Inactive, Delete; SyncPublish and SyncDelete for CDS/CDNSKEY)
// drives every rollover: the state of each key is a pure function of its
// file and the clock, so all instances that share the key files change
// state at the same moment and publish identical DNSKEY, CDS and CDNSKEY
// sets, which is what parents check (RFC 9975).
//
// Everything that does not depend on health (SOA, NS, DNSKEY, CDS,
// CDNSKEY, the NSEC chain) is signed ahead of time. Address answers are
// signed once per distinct RRset and cached; with max_answers backends out
// of n there are at most n distinct sets per family and health state, so
// signing cost follows health changes, not the query rate.
package dnssec

import (
	"bufio"
	"crypto"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Key is one DNSSEC key with its timing (zero times: unset).
type Key struct {
	File   string // path prefix, without .key/.private
	DNSKEY *dns.DNSKEY
	Signer crypto.Signer
	Tag    uint16
	SEP    bool // flags 257: a key signing key (or a combined signing key)

	Publish, Activate, Inactive, Delete time.Time
	SyncPublish, SyncDelete             time.Time
}

// Supported algorithms (RFC 8624 MUST/RECOMMENDED for signing; RSA for
// zones that cannot move yet).
var algorithms = map[uint8]string{
	dns.RSASHA256: "RSASHA256", dns.ECDSAP256SHA256: "ECDSAP256SHA256",
	dns.ECDSAP384SHA384: "ECDSAP384SHA384", dns.ED25519: "ED25519",
}

// LoadKey reads prefix.key and prefix.private for zone (canonical name,
// no trailing dot).
func LoadKey(prefix, zone string) (*Key, error) {
	pub, err := os.ReadFile(prefix + ".key") //nolint:gosec // operator-configured path
	if err != nil {
		return nil, err
	}
	rr, err := dns.NewRR(stripComments(string(pub)))
	if err != nil {
		return nil, fmt.Errorf("%s.key: %w", prefix, err)
	}
	k, ok := rr.(*dns.DNSKEY)
	if !ok {
		return nil, fmt.Errorf("%s.key: not a DNSKEY record", prefix)
	}
	if !strings.EqualFold(strings.TrimSuffix(k.Hdr.Name, "."), zone) {
		return nil, fmt.Errorf("%s.key: key for %s, not for zone %s", prefix, k.Hdr.Name, zone)
	}
	if _, ok := algorithms[k.Algorithm]; !ok {
		return nil, fmt.Errorf("%s.key: algorithm %d not supported (use 13, ECDSAP256SHA256)", prefix, k.Algorithm)
	}
	if k.Flags&dns.ZONE == 0 || k.Protocol != 3 {
		return nil, fmt.Errorf("%s.key: not a zone key (flags %d, protocol %d)", prefix, k.Flags, k.Protocol)
	}
	f, err := os.Open(prefix + ".private") //nolint:gosec // operator-configured path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	priv, err := k.ReadPrivateKey(f, prefix+".private")
	if err != nil {
		return nil, fmt.Errorf("%s.private: %w", prefix, err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s.private: key cannot sign", prefix)
	}
	key := &Key{File: prefix, DNSKEY: k, Signer: signer, Tag: k.KeyTag(), SEP: k.Flags&dns.SEP != 0}
	if err := key.readTiming(prefix + ".private"); err != nil {
		return nil, err
	}
	return key, nil
}

func stripComments(s string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(s, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, ";") {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// timingFields are the BIND private-key metadata lines gslbd honours.
var timingFields = []string{"Publish", "Activate", "Inactive", "Delete", "SyncPublish", "SyncDelete"}

func (k *Key) field(name string) *time.Time {
	switch name {
	case "Publish":
		return &k.Publish
	case "Activate":
		return &k.Activate
	case "Inactive":
		return &k.Inactive
	case "Delete":
		return &k.Delete
	case "SyncPublish":
		return &k.SyncPublish
	case "SyncDelete":
		return &k.SyncDelete
	}
	return nil
}

// readTiming parses "Publish: 20261201000000" style lines (UTC, BIND's
// YYYYMMDDHHMMSS).
func (k *Key) readTiming(path string) error {
	f, err := os.Open(path) //nolint:gosec // operator-configured path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		if p := k.field(strings.TrimSpace(name)); p != nil {
			t, err := time.Parse("20060102150405", strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("%s: %s: %w", path, name, err)
			}
			*p = t.UTC()
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return k.checkOrder()
}

// checkOrder rejects timings that contradict themselves.
func (k *Key) checkOrder() error {
	after := func(a, b time.Time) bool { return !a.IsZero() && !b.IsZero() && a.Before(b) }
	switch {
	case after(k.Activate, k.Publish):
		return fmt.Errorf("%s: Activate before Publish", k.File)
	case after(k.Inactive, k.Activate):
		return fmt.Errorf("%s: Inactive before Activate", k.File)
	case after(k.Delete, k.Inactive), after(k.Delete, k.Publish):
		return fmt.Errorf("%s: Delete before Inactive or Publish", k.File)
	case after(k.SyncDelete, k.SyncPublish):
		return fmt.Errorf("%s: SyncDelete before SyncPublish", k.File)
	}
	return nil
}

func reached(t, now time.Time) bool { return !t.IsZero() && !now.Before(t) }

// Published: the DNSKEY is in the zone at now. Unset Publish means always.
func (k *Key) Published(now time.Time) bool {
	return (k.Publish.IsZero() || reached(k.Publish, now)) && !reached(k.Delete, now)
}

// Active: the key signs at now. Unset Activate means when published.
func (k *Key) Active(now time.Time) bool {
	return k.Published(now) && (k.Activate.IsZero() || reached(k.Activate, now)) && !reached(k.Inactive, now)
}

// Synced: CDS and CDNSKEY for the key are published at now (RFC 7344).
// Unset SyncPublish means while a key signing key is active.
func (k *Key) Synced(now time.Time) bool {
	if !k.SEP || !k.Published(now) || reached(k.SyncDelete, now) {
		return false
	}
	if k.SyncPublish.IsZero() {
		return k.Active(now)
	}
	return reached(k.SyncPublish, now)
}

// nextEvent is the first timing event strictly after now, or zero.
func (k *Key) nextEvent(now time.Time) time.Time {
	var next time.Time
	for _, f := range timingFields {
		t := *k.field(f)
		if t.After(now) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	return next
}

// State names the key's state at now, for logs and -check.
func (k *Key) State(now time.Time) string {
	switch {
	case !k.Published(now) && reached(k.Delete, now):
		return "removed"
	case !k.Published(now):
		return "scheduled"
	case k.Active(now):
		return "active"
	case reached(k.Inactive, now):
		return "retired" // published, no longer signing
	default:
		return "published" // pre-published, not yet signing
	}
}

// Role is ksk, zsk or csk given the key set it belongs to.
func (k *Key) Role(set []*Key) string {
	if !k.SEP {
		return "zsk"
	}
	for _, o := range set {
		if !o.SEP {
			return "ksk"
		}
	}
	return "csk"
}

// WriteTiming rewrites the timing lines of prefix.private (used by
// gslbd -dnssec-keygen -successor to retire the predecessor).
func WriteTiming(k *Key) error {
	path := k.File + ".private"
	raw, err := os.ReadFile(path) //nolint:gosec // operator-configured path
	if err != nil {
		return err
	}
	var out []string
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		name, _, _ := strings.Cut(line, ":")
		if k.field(strings.TrimSpace(name)) == nil {
			out = append(out, line)
		}
	}
	for _, f := range timingFields {
		if t := *k.field(f); !t.IsZero() {
			out = append(out, f+": "+t.UTC().Format("20060102150405"))
		}
	}
	return os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), 0o600)
}

// ErrNoActiveKey: a zone must have an active key at every moment.
var ErrNoActiveKey = errors.New("no active key")
