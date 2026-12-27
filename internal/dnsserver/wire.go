package dnsserver

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnssec"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/querylog"
	"github.com/BulzN/gslbd/internal/rrl"
	"github.com/BulzN/gslbd/internal/state"
	"github.com/BulzN/gslbd/internal/telemetry"
)

// The hot path parses requests and writes responses directly in DNS wire
// format, in buffers owned by the calling goroutine. It does not allocate.
//
// Parsing is strict where it matters for safety (bounds, name length, label
// types) and lenient elsewhere (unknown EDNS options and extra records are
// skipped). Correctness is verified in tests against an independent DNS
// library, and the parser is fuzzed.

const (
	headerLen      = 12
	minUDP         = 512
	maxQuery       = 4096 // larger queries are not legitimate for this server
	respCap        = 4096 // 16 AAAA + SOA + OPT is ~1.3 KiB, records are at most 2 KiB; a longer response allocates
	optLen         = 11   // OPT RR without options
	optNSID        = 3    // RFC 5001
	optECS         = 8    // EDNS Client Subnet (RFC 7871)
	optCookie      = 10   // DNS Cookies (RFC 7873)
	optKeepalive   = 11   // edns-tcp-keepalive (RFC 7828)
	optEDE         = 15   // Extended DNS Errors (RFC 8914)
	optReport      = 18   // Report-Channel, the agent domain (RFC 9567)
	optZoneVersion = 19   // ZONEVERSION, RFC 9660. The query payload must be empty.

	typeNXNAME = 128 // RFC 9824 meta-type, never a valid query

	// Extended DNS Error info-codes (RFC 8914, IANA registry).
	edeOther            = 0
	edeNotAuthoritative = 20
	edeNotSupported     = 21
	edeInvalidQueryType = 30

	opQuery = 0

	typeA       = 1
	typeNS      = 2
	typeSOA     = 6
	typeTXT     = 16
	typeAAAA    = 28
	typeOPT     = 41
	typeRRSIG   = 46
	typeNSEC    = 47
	typeDNSKEY  = 48
	typeCDS     = 59
	typeCDNSKEY = 60
	typeCSYNC   = 62
	typeIXFR    = 251
	typeAXFR    = 252
	typeANY     = 255
	classIN     = 1

	rcodeSuccess   = 0
	rcodeFormErr   = 1
	rcodeServFail  = 2
	rcodeNXDomain  = 3
	rcodeNotImp    = 4
	rcodeRefused   = 5
	rcodeBadVers   = 16 // extended rcode, carried in the OPT record
	rcodeBadCookie = 23 // extended rcode (RFC 7873)
	rcodeMax       = rcodeBadCookie
)

// query is a parsed request. It lives in a worker and is reused.
type query struct {
	opcode      uint8
	rd, cd      bool
	qEnd        int // end of the question in the request; 0 when not parsed
	qtype       uint16
	qclass      uint16
	edns        bool
	ednsVer     uint8
	do          bool
	udpSize     uint16
	qd          uint16
	cookieOK    bool       // the server cookie is ours and fresh (RFC 9018)
	cookieRenew bool       // ... but older than 30 minutes
	cookieLen   int        // COOKIE option length; 0: none (RFC 7873)
	zonever     bool       // empty ZONEVERSION option present (RFC 9660)
	cookie      [40]byte   // client cookie (8) and server cookie (0 or 8..32)
	nsid        bool       // NSID requested (RFC 5001)
	keepalive   bool       // edns-tcp-keepalive present (RFC 7828)
	ecsLen      int        // ECS option length; 0: no ECS option
	ecs         [20]byte   // ECS option data: family, source, scope, address
	ecsAddr     netip.Addr // client network from ECS; invalid if none or /0
	nameLen     int
	nLabels     int
	name        [255]byte // lower-case wire-format qname
	labels      [128]uint8
}

// worker holds every buffer one goroutine needs to serve queries.
type worker struct {
	srv   *Server
	st    *shard
	q     query
	in    []byte // request buffer
	buf   []byte // 2-byte TCP length prefix followed by the response
	out   []byte // response being built, in the caller's buffer
	an    uint16
	ns    uint16
	addrs [config.MaxAnswersLimit]netip.Addr

	ede         int    // Extended DNS Error for this response; -1: none
	edeText     string // optional EXTRA-TEXT
	apexOff     int    // offset of the zone apex in the query name; -1: no zone
	zv          bool   // include ZONEVERSION (authoritative and the query asked)
	zvLab       byte   // labels in the zone name, root label not counted
	zvSerial    uint32
	report      []byte // agent domain for the Report-Channel option; nil: none
	canWait     bool   // set by the caller: put the query off if its answer needs a new signature
	unsignedYet bool   // that is what happened, so there is no response
	again       bool   // set by the caller: this query was put off before
	prove       bool   // the client has to prove its address: truncate, it comes back over TCP

	slips  int                  // RRL: limited responses since the last slip
	mono   int64                // monotonic clock, read once per batch
	qdelay *telemetry.HistShard // queue delay, UDP workers on Linux

	// Query log (VSL-style): records go to qbuf, a buffer this worker owns,
	// only while someone is reading; flushLog hands it over once per batch.
	src   netip.Addr
	first netip.Addr // first answered address
	req   []byte     // the query, for a dnstap exporter
	port  uint16     // the client's port, for a dnstap exporter; set by the caller
	qbuf  *[]byte
	now   int64 // clock read once per batch, on the first logged record
}

// flushLog hands the batch's records to the hub without blocking.
func (w *worker) flushLog() {
	if w.qbuf != nil && len(*w.qbuf) > 0 {
		w.srv.qlog.Submit(w.qbuf)
		w.qbuf = nil
	}
	w.now, w.mono = 0, 0
}

// logQuery records the response just built. Called only when the hub is
// active; it does not allocate.
func (w *worker) logQuery(q *query, rcode int, tc, tcp bool) {
	if w.qbuf == nil {
		w.qbuf = w.srv.qlog.Buffer()
	}
	if w.now == 0 {
		w.now = time.Now().UnixNano()
	}
	r := querylog.Record{
		Time: w.now, TCP: tcp, Rcode: uint8(rcode), Qtype: q.qtype, EDNS: q.edns, TC: tc, Cookie: q.cookieLen > 0, //nolint:gosec // rcode <= 23
		Answers: uint8(w.an), Client: w.src.Unmap(), Answer: w.first, QnameWire: q.name[:q.nameLen], //nolint:gosec // <= 16 answers
	}
	if q.ecsAddr.IsValid() {
		r.ECS = netip.PrefixFrom(q.ecsAddr, int(q.ecs[2]))
	}
	if w.srv.qlog.Raw() {
		r.Query, r.Response, r.ClientPort = w.req, w.out, w.port
	}
	if len(*w.qbuf)+querylog.Size(&r) > cap(*w.qbuf) {
		w.flushLog()
		w.qbuf = w.srv.qlog.Buffer()
	}
	*w.qbuf = querylog.Append(*w.qbuf, &r)
}

func newWorker(s *Server, st *shard) *worker {
	return &worker{srv: s, st: st, in: make([]byte, maxQuery), buf: make([]byte, 2+respCap)}
}

// handle returns the response to req from src, or nil when req must not be
// answered. The returned slice is only valid until the next call.
func (w *worker) handle(req []byte, src netip.Addr, tcp bool) []byte {
	return w.handleInto(w.buf[2:2], req, src, tcp)
}

// handleInto is handle writing the response into dst (capacity >= respCap),
// so a caller can keep several responses for one batched send.
func (w *worker) handleInto(dst, req []byte, src netip.Addr, tcp bool) []byte {
	w.out = dst[:0]
	w.src, w.first, w.req = src, netip.Addr{}, req
	// Too short to carry an ID, or a response: never answer. Answering
	// responses enables reflection loops between servers.
	if len(req) < headerLen {
		w.st.dropped[dropMalformed].Add(1)
		return nil
	}
	if req[2]&0x80 != 0 {
		w.st.dropped[dropResponse].Add(1)
		return nil
	}
	q := &w.q
	w.ede, w.edeText, w.apexOff = -1, "", -1
	w.zv, w.report, w.prove = false, nil, false
	rcode := q.parse(req)
	if q.cookieLen == clientCookieLen+serverCookieLen {
		q.cookieOK, q.cookieRenew = validCookieAny(&w.srv.opts.CookieSecret, &w.srv.opts.PrevCookieSecret, w.srv.opts.HasPrevCookie, q.cookie[:clientCookieLen], q.cookie[clientCookieLen:q.cookieLen], w.src.Unmap(), uint32(time.Now().Unix())) //nolint:gosec // RFC 1982 serial
	}
	switch {
	case rcode != rcodeSuccess:
		// RFC 6891 7: FORMERR keeps an OPT if the query's OPT was readable,
		// but echoes none of the options (one of them may be the problem).
		q.ecsLen, q.cookieLen, q.nsid, q.keepalive = 0, 0, false, false
	case q.opcode != opQuery:
		rcode, w.ede = rcodeNotImp, edeNotSupported // RFC 8906 3.1.4
	case q.edns && q.ednsVer != 0:
		rcode = rcodeBadVers // RFC 6891 6.1.3
	case q.qd == 0:
		// RFC 9619 4: QDCOUNT 0 is not malformed. RFC 7873 5.4: it is how
		// a client fetches a server cookie; answer with an empty message.
		rcode = rcodeSuccess
		if q.cookieLen > clientCookieLen && !q.cookieOK {
			rcode = rcodeBadCookie
		}
	case q.qclass != classIN:
		rcode, w.ede = rcodeRefused, edeNotSupported
	case q.qtype == typeNXNAME:
		rcode, w.ede = rcodeFormErr, edeInvalidQueryType // RFC 9824 3.5
	default:
		return w.answer(req, q, src, tcp)
	}
	w.begin(req, q)
	return w.finish(q, rcode, false, tcp)
}

// clock returns monotonic nanoseconds, read at most once per batch.
func (w *worker) clock() int64 {
	if w.mono == 0 {
		w.mono = health.Mono()
	}
	return w.mono
}

// rateLimit applies RRL to the response being finished. It reports whether
// to keep the response and whether to send it as a truncated slip; for a
// client that sent a client cookie the slip is BADCOOKIE instead.
func (w *worker) rateLimit(q *query, rcode *int) (keep, truncate bool) {
	class, name := uint8(rrl.ClassError), []byte(nil)
	switch {
	case *rcode == rcodeSuccess && w.an > 0:
		class, name = rrl.ClassAnswer, q.name[:q.nameLen]
	case (*rcode == rcodeSuccess || *rcode == rcodeNXDomain) && w.apexOff >= 0:
		class, name = rrl.ClassNegative, q.name[w.apexOff:q.nameLen] // the zone
	}
	switch w.srv.rrl.Decide(w.clock(), w.src.Unmap(), class, name, &w.slips) {
	case rrl.Drop:
		w.st.limited[limitDrop].Add(1)
		return false, false
	case rrl.Slip:
		if q.edns && q.cookieLen == clientCookieLen {
			// RFC 7873 5.2.3: BADCOOKIE plus a fresh server cookie; the
			// client retries with it and is then exempt.
			*rcode = rcodeBadCookie
			w.st.limited[limitBadCookie].Add(1)
			return true, false
		}
		w.st.limited[limitSlip].Add(1)
		return true, true
	}
	return true, false
}

func (w *worker) answer(req []byte, q *query, src netip.Addr, tcp bool) []byte {
	snap := w.srv.snap.Load()
	name := q.name[:q.nameLen]
	zone, apexOff := snap.Zone(name, q.labels[:q.nLabels])
	w.begin(req, q)

	// Outside our zones an authoritative-only server refuses. Zone transfers
	// are not implemented; an empty answer could be taken for an empty zone.
	if zone != nil {
		w.apexOff, w.report = apexOff, zone.ErrorReports
		if q.zonever {
			w.zv, w.zvLab, w.zvSerial = true, zoneLabels(q, apexOff), zone.Serial
		}
	}
	switch {
	case zone == nil:
		w.ede = edeNotAuthoritative // RFC 8914 4.21
		return w.finish(q, rcodeRefused, false, tcp)
	case q.qtype == typeAXFR || q.qtype == typeIXFR:
		w.ede = edeNotSupported
		return w.finish(q, rcodeRefused, false, tcp)
	}

	apex := apexOff == 0
	dom := snap.Domain(name)
	// DNSSEC (RFC 4035 3.1): with DO set, every RRset in a signed zone
	// carries its RRSIGs and negative answers carry NSEC proofs.
	var sec *dnssec.Signed
	if zone.Sec != nil {
		sec = zone.Sec.Current()
	}
	do := q.do && sec != nil
	apexPtr := uint16(0xC000 | (headerLen + apexOff))
	addresses := dom != nil && (q.qtype == typeA || q.qtype == typeAAAA || q.qtype == typeANY)
	var set *state.Records
	if !addresses {
		set = snap.Records(name, q.qtype)
	}
	switch {
	case addresses:
		// ANY gets the address records only, a subset permitted by RFC 8482.
		v6 := q.qtype == typeAAAA || q.qtype == typeANY && len(dom.V4) == 0
		if (!v6 && len(dom.V4) == 0) || (v6 && len(dom.V6) == 0) {
			w.noData(zone, apexOff, sec, do, name) // name exists, no data of this type
			break
		}
		c := state.Client{Addr: q.ecsAddr, Again: w.again}
		if !c.Addr.IsValid() {
			c.Addr = src.Unmap()
		}
		if dom.Geo {
			c.Regions = snap.RegionOrder(c.Addr)
		}
		addrs := dom.Select(w.addrs[:0], v6, c)
		if len(addrs) == 0 {
			w.st.allDown.Add(1)
			w.ede, w.edeText = edeOther, "no healthy backend"
			return w.finish(q, rcodeServFail, false, tcp)
		}
		if dom.ClientAware() && q.ecsAddr.IsValid() {
			// RFC 7871 7.2.1: valid for exactly the network the resolver
			// sent. Negative answers keep SCOPE 0 (7.4).
			q.ecs[3] = q.ecs[2]
		}
		for _, a := range addrs {
			w.addAddr(a, dom.TTL)
		}
		w.first = addrs[0]
		if do {
			var sigs [][]byte
			var err error
			if dom.Affinity && dom.MaxAnswers > 1 {
				// The client's network picks one of very many sets. Otherwise
				// a domain has no more sets than backends.
				sigs, err = zone.Sec.ClientSigs(name, dom.TTL, addrs, time.Now(), !w.canWait && !tcp)
				if tcp && errors.Is(err, dnssec.ErrNotSigned) {
					// One at a time for all connections, or they would take
					// the CPUs from the UDP readers.
					w.srv.tcpSigning.Lock()
					sigs, err = zone.Sec.ClientSigs(name, dom.TTL, addrs, time.Now(), true)
					w.srv.tcpSigning.Unlock()
				}
			} else {
				sigs, err = zone.Sec.AddrSigs(name, dom.TTL, addrs, time.Now())
			}
			if errors.Is(err, dnssec.ErrNotSigned) {
				w.unsignedYet = true
				return nil
			}
			if err != nil {
				return w.unsigned(q, tcp)
			}
			w.addSigs(0xC000|headerLen, dom.TTL, sigs, &w.an)
		}
	case apex && (q.qtype == typeSOA || q.qtype == typeANY):
		// ANY at the apex: the SOA RRset, a subset (RFC 8482 4.1).
		w.addRR(0xC000|headerLen, typeSOA, zone.TTL, zone.SOA)
		w.an++
		if do {
			w.addSigs(0xC000|headerLen, zone.TTL, sec.SOA.Sigs, &w.an)
		}
	case apex && q.qtype == typeNS:
		for _, ns := range zone.NS {
			w.addRR(0xC000|headerLen, typeNS, zone.TTL, ns)
			w.an++
		}
		if do {
			w.addSigs(0xC000|headerLen, zone.TTL, sec.NS.Sigs, &w.an)
		}
	case apex && sec != nil && w.keySet(q, sec) != nil:
		w.addSet(0xC000|headerLen, q.qtype, w.keySet(q, sec), do)
	case sec != nil && sec.Extra[string(name)][q.qtype] != nil:
		w.addSet(0xC000|headerLen, q.qtype, sec.Extra[string(name)][q.qtype], do) // RFC 9615 signal
	case set != nil:
		// No addresses of the targets in the additional section, which RFC
		// 2782 and RFC 9460 4.1 suggest: a steered address depends on the
		// client's network, and nothing in that section may (RFC 7871 7.3.1).
		live := set.Live()
		for i, rd := range set.RRs {
			if live>>i&1 == 1 {
				w.addRR(0xC000|headerLen, set.Type, set.TTL, rd)
				w.an++
			}
		}
		if do {
			sigs, err := zone.Sec.SetSigs(&set.Set, live, time.Now())
			if err != nil {
				return w.unsigned(q, tcp)
			}
			w.addSigs(0xC000|headerLen, set.TTL, sigs, &w.an)
		}
	case dom != nil || apex || snap.Exists(name) || sec != nil && sec.Exists(name):
		w.noData(zone, apexOff, sec, do, name) // NODATA (RFC 2308 2.2)
	default:
		if n := snap.AgentLen(name, q.labels[:q.nLabels]); n > 0 {
			w.errorReport(q, zone, name[:len(name)-n], tcp)
			break
		}
		w.negativeSOA(zone, apexOff) // NXDOMAIN (RFC 2308 2.1)
		if do {
			w.addSigs(apexPtr, zone.NegTTL, sec.SOA.Sigs, &w.ns)
			var proofs [2]*dnssec.NSEC
			for _, p := range proofs[:sec.NXDomain(name, &proofs)] {
				off := len(w.out)
				w.addOwnerRR(p.Owner, len(name)-apexOff, apexPtr, typeNSEC, zone.NegTTL, p.RData)
				w.ns++
				w.addSigs(uint16(0xC000|off), zone.NegTTL, p.Sigs, &w.ns) //nolint:gosec // response < 64 KiB
			}
		}
		return w.finish(q, rcodeNXDomain, true, tcp)
	}
	return w.finish(q, rcodeSuccess, true, tcp)
}

// unsigned answers SERVFAIL in place of data that could not be signed.
func (w *worker) unsigned(q *query, tcp bool) []byte {
	w.an, w.out = 0, w.out[:max(q.qEnd, headerLen)]
	w.ede, w.edeText = edeOther, "signing failed"
	return w.finish(q, rcodeServFail, false, tcp)
}

// keySet returns the apex DNSKEY, CDS or CDNSKEY RRset asked for, or nil
// when the zone has none (no CDS before a key is synced).
func (w *worker) keySet(q *query, sec *dnssec.Signed) *dnssec.RRset {
	var s *dnssec.RRset
	switch q.qtype {
	case typeDNSKEY:
		s = &sec.DNSKEY
	case typeCDS:
		s = &sec.CDS
	case typeCDNSKEY:
		s = &sec.CDNSKEY
	case typeCSYNC:
		s = &sec.CSYNC
	default:
		return nil
	}
	if len(s.RRs) == 0 {
		return nil
	}
	return s
}

// addSet adds a pre-encoded RRset, and its signatures with DO, to the answer.
func (w *worker) addSet(ptr, typ uint16, s *dnssec.RRset, do bool) {
	for _, rd := range s.RRs {
		w.addRR(ptr, typ, s.TTL, rd)
		w.an++
	}
	if do {
		w.addSigs(ptr, s.TTL, s.Sigs, &w.an)
	}
}

// addSigs appends RRSIG records owned by ptr, counting them in section.
func (w *worker) addSigs(ptr uint16, ttl uint32, sigs [][]byte, section *uint16) {
	for _, sig := range sigs {
		w.addRR(ptr, typeRRSIG, ttl, sig)
		*section++
	}
}

// noData is the NODATA response: SOA, and with DO its signatures and the
// NSEC at the name listing the types it does have (RFC 4035 3.1.3.1).
func (w *worker) noData(z *state.Zone, apexOff int, sec *dnssec.Signed, do bool, name []byte) {
	w.negativeSOA(z, apexOff)
	if !do {
		return
	}
	w.addSigs(uint16(0xC000|(headerLen+apexOff)), z.NegTTL, sec.SOA.Sigs, &w.ns)
	if n := sec.NoData(name); n != nil {
		w.addRR(0xC000|headerLen, typeNSEC, z.NegTTL, n.RData)
		w.ns++
		w.addSigs(0xC000|headerLen, z.NegTTL, n.Sigs, &w.ns)
	}
}

// addOwnerRR appends a record whose owner is a name in the zone: its labels
// below the apex, then a pointer to the apex inside the question.
// apexLen is the wire length of the apex.
func (w *worker) addOwnerRR(owner []byte, apexLen int, apexPtr, typ uint16, ttl uint32, rdata []byte) {
	w.out = append(w.out, owner[:len(owner)-apexLen]...)
	w.out = append(w.out, byte(apexPtr>>8), byte(apexPtr), byte(typ>>8), byte(typ), 0, classIN,
		byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl),
		byte(len(rdata)>>8), byte(len(rdata)))
	w.out = append(w.out, rdata...)
}

// begin starts the response: the request header (for the ID) and question.
func (w *worker) begin(req []byte, q *query) {
	w.out = append(w.out[:0], req[:headerLen]...)
	if q.qEnd > 0 {
		// Copied byte for byte, so the querier's case is echoed (0x20).
		w.out = append(w.out, req[headerLen:q.qEnd]...)
	}
	w.an, w.ns = 0, 0
}

// finish truncates if needed, appends OPT and writes the header.
func (w *worker) finish(q *query, rcode int, aa bool, tcp bool) []byte {
	slip := false
	if w.srv.rrl != nil && !tcp && !q.cookieOK {
		// RRL: TCP and clients with a valid cookie have proven their
		// address, so only spoofable UDP traffic is limited.
		var keep bool
		if keep, slip = w.rateLimit(q, &rcode); !keep {
			return nil
		}
		if rcode == rcodeBadCookie {
			w.an, w.ns, aa, w.ede = 0, 0, false, -1
			w.out = w.out[:max(q.qEnd, headerLen)]
		}
	}
	slip = slip || w.prove && rcode != rcodeBadCookie
	limit := 65535
	if !tcp {
		limit = minUDP
		if q.edns {
			limit = min(max(int(q.udpSize), minUDP), w.srv.opts.MaxUDPSize)
		}
		if n := w.srv.opts.MaxUDPNoCookie; n > 0 && !q.cookieOK {
			// The source address may be forged and the answer aimed at its
			// owner. A real client comes back over TCP, or, if it sent a
			// client cookie, with the server cookie this response carries.
			limit = min(limit, n)
		}
	}
	var cookie [serverCookieLen]byte
	haveCookie := q.edns && q.cookieLen > 0
	if haveCookie {
		w.serverCookie(q, &cookie)
	}
	extra := 0
	if q.edns {
		extra = optLen + w.optionsLen(q, haveCookie, tcp)
		if w.ede >= 0 && len(w.out)+extra > limit {
			extra -= 6 + len(w.edeText) // RFC 8914 3: drop EDE first when space is short
			w.ede = -1
		}
		if n := 4 + len(w.report); w.report != nil && len(w.out)+extra+n > limit {
			w.report = nil // never at the cost of the answer
		} else if w.report != nil {
			extra += n
		}
	}
	tc := false
	if slip || len(w.out)+extra > limit {
		// Drop every record; the client retries over TCP (RFC 2181 9).
		qEnd := q.qEnd
		if qEnd == 0 {
			qEnd = headerLen
		}
		w.out = w.out[:qEnd]
		w.an, w.ns, tc = 0, 0, true
		if !slip {
			w.st.truncated.Add(1)
		}
	}
	if q.edns {
		var flags byte
		if q.do {
			flags = 0x80 // RFC 3225: DO is copied
		}
		size := uint16(w.srv.opts.MaxUDPSize)
		rdlen := w.optionsLen(q, haveCookie, tcp)
		if w.report != nil {
			rdlen += 4 + len(w.report)
		}
		w.out = append(w.out, 0, 0, typeOPT, byte(size>>8), byte(size), byte(rcode>>4), 0, flags, 0, byte(rdlen>>8), byte(rdlen))
		if q.ecsLen > 0 {
			// RFC 7871 7.2.1: echo FAMILY, SOURCE PREFIX-LENGTH and ADDRESS,
			// with the SCOPE PREFIX-LENGTH this answer is valid for (0 unless
			// the answer depended on the client).
			w.out = appendOption(w.out, optECS, q.ecs[:q.ecsLen])
		}
		if haveCookie {
			w.out = append(w.out, 0, optCookie, 0, clientCookieLen+serverCookieLen)
			w.out = append(w.out, q.cookie[:clientCookieLen]...)
			w.out = append(w.out, cookie[:]...)
		}
		if q.nsid && len(w.srv.opts.NSID) > 0 {
			w.out = appendOption(w.out, optNSID, w.srv.opts.NSID) // RFC 5001: only when asked
		}
		if tcp && q.keepalive {
			// RFC 7828 3.3.2: the idle timeout, in units of 100 ms.
			t := w.srv.opts.TCPIdle / (100 * time.Millisecond)
			w.out = append(w.out, 0, optKeepalive, 0, 2, byte(t>>8), byte(t))
		}
		if w.zv {
			// RFC 9660: LABELCOUNT, TYPE 0 (SOA-SERIAL), SOA SERIAL.
			w.out = append(w.out, 0, optZoneVersion, 0, 6, w.zvLab, 0,
				byte(w.zvSerial>>24), byte(w.zvSerial>>16), byte(w.zvSerial>>8), byte(w.zvSerial))
		}
		if w.ede >= 0 {
			w.out = append(w.out, 0, optEDE, byte((2+len(w.edeText))>>8), byte(2+len(w.edeText)), byte(w.ede>>8), byte(w.ede))
			w.out = append(w.out, w.edeText...)
		}
		if w.report != nil {
			w.out = appendOption(w.out, optReport, w.report) // RFC 9567 6.2: unsolicited, once
		}
	}

	h := w.out[:headerLen]
	h[2] = 0x80 | q.opcode<<3 | bit(aa)<<2 | bit(tc)<<1 | bit(q.rd)
	h[3] = bit(q.cd)<<4 | byte(rcode&0xF)
	binary.BigEndian.PutUint16(h[4:], uint16(min(q.qEnd, 1)))
	binary.BigEndian.PutUint16(h[6:], w.an)
	binary.BigEndian.PutUint16(h[8:], w.ns)
	binary.BigEndian.PutUint16(h[10:], uint16(bit(q.edns)))

	w.st.rcodes[bit(tcp)][rcode].Add(1)
	if w.srv.qlog.Active() {
		w.logQuery(q, rcode, tc, tcp)
	}
	return w.out
}

func (w *worker) addAddr(a netip.Addr, ttl uint32) {
	if a.Is4() {
		b := a.As4()
		w.addRR(0xC000|headerLen, typeA, ttl, b[:])
	} else {
		b := a.As16()
		w.addRR(0xC000|headerLen, typeAAAA, ttl, b[:])
	}
	w.an++
}

// negativeSOA adds the zone SOA to the authority section. Its owner is a
// compression pointer to the apex inside the question name.
func (w *worker) negativeSOA(z *state.Zone, apexOff int) {
	w.addRR(uint16(0xC000|(headerLen+apexOff)), typeSOA, z.NegTTL, z.SOA)
	w.ns++
}

// addRR appends a class IN record whose owner is the compression pointer ptr.
func (w *worker) addRR(ptr, typ uint16, ttl uint32, rdata []byte) {
	w.out = append(w.out, byte(ptr>>8), byte(ptr), byte(typ>>8), byte(typ), 0, classIN,
		byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl),
		byte(len(rdata)>>8), byte(len(rdata)))
	w.out = append(w.out, rdata...)
}

// parse decodes req (at least headerLen bytes) into q and returns the rcode
// the request deserves on a parse error, else rcodeSuccess.
func (q *query) parse(req []byte) int {
	q.opcode = (req[2] >> 3) & 0xF
	q.rd = req[2]&0x01 != 0
	q.cd = req[3]&0x10 != 0
	q.qEnd, q.nameLen, q.nLabels = 0, 0, 0
	q.edns, q.ednsVer, q.do, q.udpSize = false, 0, false, 0
	q.ecsLen, q.ecsAddr = 0, netip.Addr{}

	q.cookieLen, q.nsid, q.keepalive, q.cookieOK, q.cookieRenew, q.zonever = 0, false, false, false, false, false
	qd, an, ns, ar := be16(req[4:]), be16(req[6:]), be16(req[8:]), be16(req[10:])
	q.qd = qd
	if qd > 1 {
		if q.opcode != opQuery {
			return rcodeNotImp
		}
		return rcodeFormErr // RFC 9619 4
	}

	off := headerLen
	for qd == 1 {
		if off >= len(req) {
			return rcodeFormErr
		}
		l := int(req[off])
		if l == 0 {
			off++
			break
		}
		// > 63 covers compression pointers and extended label types, neither
		// of which belongs in a question name.
		if l > 63 || off+1+l > len(req) || q.nameLen+l+2 > len(q.name) {
			return rcodeFormErr
		}
		q.labels[q.nLabels] = uint8(q.nameLen)
		q.nLabels++
		q.name[q.nameLen] = byte(l)
		for i := 1; i <= l; i++ {
			c := req[off+i]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			q.name[q.nameLen+i] = c
		}
		q.nameLen += 1 + l
		off += 1 + l
	}
	if qd == 1 {
		q.name[q.nameLen] = 0
		q.nameLen++
		if off+4 > len(req) {
			return rcodeFormErr
		}
		q.qtype, q.qclass = be16(req[off:]), be16(req[off+2:])
		off += 4
		q.qEnd = off
	}

	// Answer and authority records do not belong in a query; skip them.
	for range int(an) + int(ns) {
		if off = skipRR(req, off); off < 0 {
			return rcodeFormErr
		}
	}
	for range ar {
		start := off
		if off = skipName(req, off); off < 0 || off+10 > len(req) {
			return rcodeFormErr
		}
		end := off + 10 + int(be16(req[off+8:]))
		if end > len(req) {
			return rcodeFormErr
		}
		if be16(req[off:]) == typeOPT {
			// One OPT at most, owned by the root (RFC 6891 6.1.1).
			if q.edns || off != start+1 {
				return rcodeFormErr
			}
			q.edns = true
			q.udpSize = be16(req[off+2:])
			q.ednsVer = req[off+5]
			q.do = req[off+6]&0x80 != 0
			if !q.parseOptions(req[off+10 : end]) {
				return rcodeFormErr
			}
		}
		off = end
	}
	return rcodeSuccess
}

// parseOptions walks the EDNS options and keeps the ECS option.
func (q *query) parseOptions(b []byte) bool {
	for len(b) > 0 {
		if len(b) < 4 || len(b) < 4+int(be16(b[2:])) {
			return false
		}
		code, data := be16(b), b[4:4+int(be16(b[2:]))]
		b = b[4+len(data):]
		switch code {
		case optECS:
			if q.ecsLen > 0 || !q.parseECS(data) {
				return false
			}
		case optCookie:
			// RFC 7873 5.2.2: 8 (client only) or 16..40 octets, else FORMERR.
			// Only the first COOKIE option counts (5.2).
			if l := len(data); l != clientCookieLen && (l < 16 || l > 40) {
				return false
			}
			if q.cookieLen == 0 {
				q.cookieLen = copy(q.cookie[:], data)
			}
		case optNSID:
			q.nsid = true // any payload is ignored (RFC 5001 2.2)
		case optKeepalive:
			q.keepalive = true
		case optZoneVersion:
			// RFC 9660 3.2.1: the query option is empty, and there is only one.
			if len(data) != 0 || q.zonever {
				return false
			}
			q.zonever = true
		}
		// Other options are ignored (RFC 6891 6.1.2).
	}
	return true
}

// serverCookie returns the server cookie for the response: the client's
// own if it is valid and fresh (RFC 7873 5.2.5), else a new one.
func (w *worker) serverCookie(q *query, dst *[serverCookieLen]byte) {
	if q.cookieOK && !q.cookieRenew {
		copy(dst[:], q.cookie[clientCookieLen:q.cookieLen])
		return
	}
	serverCookie(dst, &w.srv.opts.CookieSecret, q.cookie[:clientCookieLen], w.src.Unmap(), uint32(time.Now().Unix())) //nolint:gosec // RFC 1982 serial
}

// zoneLabels is the RFC 9660 LABELCOUNT: labels of the zone name inside
// the question, not counting the root label.
func zoneLabels(q *query, apexOff int) byte {
	n := 0
	for i := range q.nLabels {
		if int(q.labels[i]) >= apexOff {
			n++
		}
	}
	return byte(n)
}

// optionsLen is the OPT RDATA length finish will write.
func (w *worker) optionsLen(q *query, cookie, tcp bool) int {
	n := 0
	if q.ecsLen > 0 {
		n += 4 + q.ecsLen
	}
	if cookie {
		n += 4 + clientCookieLen + serverCookieLen
	}
	if q.nsid && len(w.srv.opts.NSID) > 0 {
		n += 4 + len(w.srv.opts.NSID)
	}
	if tcp && q.keepalive {
		n += 6
	}
	if w.zv {
		n += 10 // option header plus 6 octets
	}
	if w.ede >= 0 {
		n += 6 + len(w.edeText)
	}
	return n
}

func appendOption(b []byte, code uint16, data []byte) []byte {
	b = append(b, byte(code>>8), byte(code), byte(len(data)>>8), byte(len(data)))
	return append(b, data...)
}

// parseECS validates an EDNS Client Subnet option (RFC 7871 6) and keeps it
// for the response. Malformed options get FORMERR (RFC 7871 7.1.1).
func (q *query) parseECS(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	family, source, addr := be16(b), int(b[2]), b[4:]
	var maxBits int
	switch family {
	case 1:
		maxBits = 32
	case 2:
		maxBits = 128
	default:
		return false
	}
	if source > maxBits || len(addr) != (source+7)/8 {
		return false
	}
	if rem := source % 8; rem != 0 && addr[len(addr)-1]&(0xFF>>rem) != 0 {
		return false // bits set beyond SOURCE PREFIX-LENGTH
	}
	q.ecsLen = copy(q.ecs[:], b)
	q.ecs[3] = 0    // response scope; set when the answer depends on the client
	if source > 0 { // /0 means the resolver withholds the client network
		var a [16]byte
		copy(a[:], addr)
		if family == 1 {
			q.ecsAddr = netip.AddrFrom4([4]byte(a[:4]))
		} else {
			q.ecsAddr = netip.AddrFrom16(a)
		}
	}
	return true
}

func skipName(b []byte, off int) int {
	for {
		if off >= len(b) {
			return -1
		}
		switch l := int(b[off]); {
		case l == 0:
			return off + 1
		case l&0xC0 == 0xC0:
			if off+2 > len(b) {
				return -1
			}
			return off + 2
		case l > 63:
			return -1
		default:
			off += 1 + l
		}
	}
}

func skipRR(b []byte, off int) int {
	if off = skipName(b, off); off < 0 || off+10 > len(b) {
		return -1
	}
	if end := off + 10 + int(be16(b[off+8:])); end <= len(b) {
		return end
	}
	return -1
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func bit(v bool) byte {
	if v {
		return 1
	}
	return 0
}
