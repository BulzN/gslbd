package dnsserver

import (
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/state"
)

// This server is the monitoring agent of RFC 9567 for the agent domains that
// lie in its zones. A resolver that could not resolve or validate a name asks
// for TXT at _er.<type>.<name>.<error>._er.<agent domain>, and that query is
// the report. It is how an expired signature or a wrong DS shows up here
// before a user complains.

// Classes of reported errors, for metrics.
const (
	reportDNSSEC  = iota // the resolver could not validate
	reportNetwork        // it could not reach the servers
	reportOther
)

var reportNames = [...]string{"dnssec", "network", "other"}

// reportClass sorts the error codes of the IANA registry (RFC 8914).
func reportClass(ede uint16) int {
	switch ede {
	case 1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 25, 27:
		return reportDNSSEC
	case 22, 23:
		return reportNetwork
	}
	return reportOther
}

// reportText is the TXT RDATA of the answer. Its content has no meaning, a
// positive answer keeps the resolver from sending the same report again
// until its TTL has passed.
var reportText = append([]byte{byte(len("report received"))}, "report received"...)

// errorReport answers a query below an agent domain. name is the part in
// front of that domain. It is never NXDOMAIN, which would make a resolver
// stop reporting (RFC 9567 8.2): a query that is not a complete report, as a
// resolver that minimises names sends on the way to one, gets NODATA.
func (w *worker) errorReport(q *query, zone *state.Zone, name []byte, tcp bool) {
	qtype, about, ede, ok := parseReport(name)
	if !ok || q.qtype != typeTXT {
		w.negativeSOA(zone, w.apexOff)
		return
	}
	// Whoever forges a source address can forge a report. Over UDP the client
	// has to show a cookie of ours, else it is told to come back over TCP. That
	// response has no records, so RRL counts it for the zone and not for the
	// name, of which there is no end.
	if !tcp && !q.cookieOK {
		w.prove = true
		return
	}
	w.addRR(0xC000|headerLen, typeTXT, zone.TTL, reportText)
	w.an++
	class := reportClass(ede)
	w.st.reports[class].Add(1)
	// The name comes from the network, so it is logged escaped, and one line a
	// second is enough to find the zone.
	now, last := health.Mono(), w.srv.reportLogged.Load()
	if (last == 0 || now-last >= int64(time.Second)) && w.srv.reportLogged.CompareAndSwap(last, now) {
		who, _, err := dns.UnpackDomainName(append(append([]byte(nil), about...), 0), 0)
		if err == nil {
			w.srv.log.Warn("a resolver reports an error with a name", "name", who, "type", dns.Type(qtype).String(),
				"error", ede, "text", dns.ExtendedErrorCodeToString[ede], "resolver", w.src.Unmap())
		}
	}
}

// parseReport splits _er.<type>.<name>.<error>._er, in wire format without
// the agent domain, into its parts. about is the name without a root label.
func parseReport(name []byte) (qtype uint16, about []byte, ede uint16, ok bool) {
	var start [128]int
	n := 0
	for i := 0; i < len(name); i += 1 + int(name[i]) {
		start[n] = i
		n++
	}
	if n < 5 {
		return 0, nil, 0, false
	}
	label := func(i int) []byte { return name[start[i]+1 : start[i]+1+int(name[start[i]])] }
	if string(label(0)) != "_er" || string(label(n-1)) != "_er" {
		return 0, nil, 0, false
	}
	first, _, _ := strings.Cut(string(label(1)), "-") // "1-28" for a query with several types
	t, err := strconv.ParseUint(first, 10, 16)
	if err != nil {
		return 0, nil, 0, false
	}
	e, err := strconv.ParseUint(string(label(n-2)), 10, 16)
	if err != nil {
		return 0, nil, 0, false
	}
	return uint16(t), name[start[2]:start[n-2]], uint16(e), true //nolint:gosec // n >= 5
}
