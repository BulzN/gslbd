package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnssec"
	"github.com/BulzN/gslbd/internal/state"
)

// keygenFlags are the -dnssec-keygen options.
type keygenFlags struct {
	zone, dir, successor *string
	alg                  *uint
	ksk                  *bool
	parentDSTTL, margin  *time.Duration
}

func addKeygenFlags() keygenFlags {
	return keygenFlags{
		zone:        flag.String("dnssec-keygen", "", "generate a DNSSEC key for this zone and exit"),
		dir:         flag.String("keydir", ".", "directory for -dnssec-keygen"),
		alg:         flag.Uint("alg", uint(dns.ECDSAP256SHA256), "algorithm: 13 ECDSAP256SHA256, 14 ECDSAP384SHA384, 15 ED25519, 8 RSASHA256"),
		ksk:         flag.Bool("ksk", false, "a key signing key (flags 257)"),
		successor:   flag.String("successor", "", "key prefix to roll over: schedule the new key and retire this one (RFC 7583)"),
		parentDSTTL: flag.Duration("parent-ds-ttl", 24*time.Hour, "TTL of the DS RRset at the parent, for KSK rollovers"),
		margin:      flag.Duration("margin", time.Hour, "safety margin added to every rollover interval (propagation to all instances)"),
	}
}

// keygen creates a key. With -successor it schedules a rollover after RFC
// 7583: a ZSK pre-publish rollover (the new key is published for the
// DNSKEY TTL plus margin before it signs; the old one stays published for
// the largest TTL plus margin after it stops signing) or a KSK double-DS
// rollover (the new key's CDS appears once its DNSKEY is cached; the old
// CDS stays until the parent's DS TTL has passed, then the old key goes).
func keygen(f keygenFlags, cfg *config.Config) error {
	var zc *config.Zone
	for i := range cfg.Zones {
		if cfg.Zones[i].Name == *f.zone {
			zc = &cfg.Zones[i]
		}
	}
	if zc == nil {
		return fmt.Errorf("zone %s is not in the configuration", *f.zone)
	}
	keyTTL, maxTTL := time.Duration(zc.TTL)*time.Second, time.Duration(zone(cfg, zc))*time.Second
	if zc.DNSSEC != nil {
		keyTTL = time.Duration(zc.DNSSEC.DNSKEYTTL) * time.Second
	}
	now := time.Now().UTC().Truncate(time.Second)
	var t dnssec.Key
	var old *dnssec.Key
	if *f.successor != "" {
		var err error
		if old, err = dnssec.LoadKey(*f.successor, zc.Name); err != nil {
			return err
		}
		if old.SEP != *f.ksk {
			return errors.New("-successor: the old key and the new one must have the same role (-ksk)")
		}
		t.Publish = now
		t.Activate = now.Add(keyTTL + *f.margin)
		old.Inactive = t.Activate
		if *f.ksk {
			t.SyncPublish = t.Activate
			old.SyncDelete = t.SyncPublish.Add(*f.parentDSTTL + *f.margin)
			old.Inactive = old.SyncDelete
			old.Delete = old.Inactive.Add(keyTTL + *f.margin)
		} else {
			old.Delete = old.Inactive.Add(maxTTL + *f.margin)
		}
	}
	prefix, err := dnssec.Generate(*f.dir, zc.Name, uint8(*f.alg), *f.ksk, t) //nolint:gosec // validated by Generate
	if err != nil {
		return err
	}
	fmt.Println(prefix)
	if old != nil {
		if err := dnssec.WriteTiming(old); err != nil {
			return err
		}
		fmt.Printf("rollover: %s publishes now and signs from %s; %s stops signing at %s and is removed at %s\n",
			prefix, t.Activate.Format(time.RFC3339), old.File, old.Inactive.Format(time.RFC3339), old.Delete.Format(time.RFC3339))
		fmt.Println("add the new key to dnssec.keys on every instance, then reload")
	}
	return nil
}

// zone returns the largest TTL of any record in the zone.
func zone(cfg *config.Config, zc *config.Zone) uint32 {
	m := max(zc.TTL, zc.Minimum)
	for _, d := range cfg.Domains {
		if cfg.ZoneOf(d.Name) == zc.Name {
			m = max(m, d.TTL)
		}
	}
	return m
}

// printDNSSEC reports, for -check, each signed zone's keys, their state
// and next event, the DS records to give the parent, and rollover timings
// that contradict RFC 7583.
func printDNSSEC(w io.Writer, cfg *config.Config) error {
	now := time.Now()
	for i := range cfg.Zones {
		zc := &cfg.Zones[i]
		d := zc.DNSSEC
		if d == nil {
			continue
		}
		var keys []*dnssec.Key
		for _, p := range d.Keys {
			k, err := dnssec.LoadKey(p, zc.Name)
			if err != nil {
				return fmt.Errorf("zone %s: %w", zc.Name, err)
			}
			keys = append(keys, k)
		}
		z := state.WireName(zc.Name)
		soa := append(append(append([]byte(nil), z...), z...), make([]byte, 20)...) // MNAME, RNAME, five counters: enough to sign
		if _, err := dnssec.NewZone(zc.Name, zc.TTL, min(zc.TTL, zc.Minimum), soa, [][]byte{z}, nil, keys,
			dnssec.Params{Validity: d.SignatureValidity.D(), Refresh: d.SignatureRefresh.D(), Inception: d.InceptionOffset.D(), DNSKEYTTL: d.DNSKEYTTL}, now); err != nil {
			return err
		}
		fmt.Fprintf(w, "dnssec zone %s: signatures valid %v, re-signed with %v left\n", zc.Name, d.SignatureValidity.D(), d.SignatureRefresh.D())
		keyTTL, maxTTL := time.Duration(d.DNSKEYTTL)*time.Second, time.Duration(zone(cfg, zc))*time.Second
		for _, k := range keys {
			fmt.Fprintf(w, "  key %5d %s %-15s %s\n", k.Tag, k.Role(keys), dns.AlgorithmToString[k.DNSKEY.Algorithm], k.State(now))
			if k.SEP && k.Published(now) {
				fmt.Fprintf(w, "    DS for the parent: %s\n", dnssec.DS(k))
			}
			if !k.Publish.IsZero() && !k.Activate.IsZero() && k.Activate.Sub(k.Publish) < keyTTL {
				fmt.Fprintf(w, "WARNING: key %d signs %v after it is published, less than the DNSKEY TTL (%v): resolvers may not have it yet (RFC 7583 3.2)\n", k.Tag, k.Activate.Sub(k.Publish), keyTTL)
			}
			if !k.Inactive.IsZero() && !k.Delete.IsZero() && !k.SEP && k.Delete.Sub(k.Inactive) < maxTTL {
				fmt.Fprintf(w, "WARNING: key %d is removed %v after it stops signing, less than the largest TTL in the zone (%v): cached signatures by it would fail (RFC 7583 3.2)\n", k.Tag, k.Delete.Sub(k.Inactive), maxTTL)
			}
		}
	}
	return nil
}

// dnssecLoop re-signs the current snapshot's zones when due: at the
// earliest signature refresh or key event, and at least every minute so a
// new snapshot is picked up. It logs every key state change.
func (d *daemon) dnssecLoop(stop <-chan struct{}) {
	states := map[string]string{}
	for {
		now := time.Now()
		s := d.snap.Load()
		next, err := s.RefreshDNSSEC(now)
		if err != nil {
			d.log.Error("dnssec: re-sign failed; the previous signatures stay in use", "err", err)
		}
		for _, z := range s.Zones {
			if z.Sec == nil {
				continue
			}
			for _, k := range z.Sec.Keys() {
				id := fmt.Sprintf("%s/%d", z.Name, k.Tag)
				if st := k.State(now); states[id] != st {
					if states[id] != "" {
						d.log.Info("dnssec key state", "zone", z.Name, "key", k.Tag, "role", k.Role(z.Sec.Keys()), "from", states[id], "to", st, "cds", k.Synced(now))
					}
					states[id] = st
				}
			}
		}
		wait := time.Minute
		if !next.IsZero() {
			wait = min(wait, max(time.Until(next), 10*time.Millisecond))
		}
		select {
		case <-time.After(wait):
		case <-d.resign:
		case <-stop:
			return
		}
	}
}
