package state

import (
	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnssec"
)

// Records is an RRset from the records section of the configuration.
type Records struct {
	dnssec.Set
	to [][]*Domain // the domains each record leads to; nil: none of them leads to one
}

// Records returns the RRset of type qtype at the lower-case wire-format name,
// or nil. For ANY it returns one of those at the name, which RFC 8482 4.1
// allows.
func (s *Snapshot) Records(name []byte, qtype uint16) *Records {
	for _, r := range s.records[string(name)] {
		if r.Type == qtype || qtype == 255 {
			return r
		}
	}
	return nil
}

// AgentLen returns the length of the RFC 9567 agent domain that name, in
// lower-case wire format, lies below, or 0.
func (s *Snapshot) AgentLen(name []byte, labels []uint8) int {
	if len(s.agents) == 0 {
		return 0
	}
	for _, off := range labels[min(1, len(labels)):] {
		if s.agents[string(name[off:])] {
			return len(name) - int(off)
		}
	}
	return 0
}

// Live returns the records to answer with, record i as bit i: those that do
// not lead to a domain here, and those that lead to one with a backend that is
// up. When that leaves none it returns all of them, as a domain fails open.
//
// It stops at the first backend that is up, so it costs one step a record
// unless backends are down.
func (r *Records) Live() uint64 {
	all := uint64(1)<<len(r.RRs) - 1 // 1<<64 is 0 in Go, so 64 records give all ones
	if r.to == nil {
		return all
	}
	live := uint64(0)
	for i, domains := range r.to {
		up := len(domains) == 0
		for j := 0; j < len(domains) && !up; j++ {
			up = domains[j].up()
		}
		if up {
			live |= 1 << i
		}
	}
	if live == 0 {
		return all
	}
	return live
}

// up reports whether any backend of the domain may be answered.
func (d *Domain) up() bool {
	for i := range d.V4 {
		if d.V4[i].Up() {
			return true
		}
	}
	for i := range d.V6 {
		if d.V6[i].Up() {
			return true
		}
	}
	return false
}

// addRecords compiles the records. s.domains must be complete.
func (s *Snapshot) addRecords(cfg *config.Config) {
	targets := map[string][]string{} // SRV owner -> the hosts it names
	for i := range cfg.Records {
		if r := &cfg.Records[i]; r.Code == typeSRV {
			targets[r.Name] = r.Targets
		}
	}
	for i := range cfg.Records {
		rc := &cfg.Records[i]
		owner := WireName(rc.Name)
		r := &Records{Set: dnssec.Set{Owner: owner, Type: rc.Code, TTL: rc.TTL, RRs: rc.RData}}
		for j, host := range rc.Targets {
			hosts := []string{host}
			// A NAPTR can lead to SRV records (flag "s", RFC 3958), and is
			// alive while one of the hosts behind them is.
			if via := targets[host]; rc.Code == typeNAPTR && via != nil {
				hosts = via
			}
			var domains []*Domain
			for _, h := range hosts {
				d := s.domains[string(WireName(h))]
				if d == nil { // a host this server knows nothing about: always answered
					domains = nil
					break
				}
				domains = append(domains, d)
			}
			if domains != nil && r.to == nil {
				r.to = make([][]*Domain, len(rc.Targets))
			}
			if domains != nil {
				r.to[j] = domains
			}
		}
		s.records[string(owner)] = append(s.records[string(owner)], r)
	}
}

const (
	typeSRV   = 33
	typeNAPTR = 35
)
