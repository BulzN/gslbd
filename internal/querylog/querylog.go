// Package querylog is a live query log modelled on Vinyl Cache's shared
// memory log (VSL) and its query language.
//
// The properties that matter are VSL's:
//   - the query path never waits for a reader. Each DNS worker appends
//     fixed-layout binary records to a buffer it owns, and once per batch
//     hands the buffer over with a non-blocking channel send; if the hub
//     is behind, the batch is dropped and counted, never queued;
//   - nothing is recorded unless someone is reading (one atomic load per
//     query otherwise), so the log is always available and free when idle;
//   - readers select records with a small query language (see query.go),
//     evaluated off the query path.
package querylog

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BulzN/gslbd/internal/telemetry"
)

// Record is one answered query.
type Record struct {
	Time      int64 // Unix nanoseconds
	TCP       bool
	Rcode     uint8
	Qtype     uint16
	EDNS      bool
	TC        bool
	Cookie    bool
	Answers   uint8
	Client    netip.Addr
	ECS       netip.Prefix // invalid when the query had none
	Answer    netip.Addr   // first answered address, invalid if none
	QnameWire []byte       // lower-case wire format, root included
	// Query and Response are the messages as they were on the wire, and
	// ClientPort the client's port. They are kept only while a Tap is set
	// (see Hub.Raw), and are nil and 0 otherwise.
	Query, Response []byte
	ClientPort      uint16
}

// Layout: len u16 | time i64 | flags u8 | rcode u8 | qtype u16 | answers u8 |
// ecsBits u8 | client [16] | ecs [16] | answer [16] | nameLen u8 | name,
// then with raw messages: queryLen u16 | query | responseLen u16 | response |
// clientPort u16.
const headerLen = 2 + 8 + 1 + 1 + 2 + 1 + 1 + 16 + 16 + 16 + 1

// MaxMessage is the largest raw message a record keeps. A record whose
// messages are larger is logged without them.
const MaxMessage = 4096

// Size is the encoded length of r.
func Size(r *Record) int {
	n := headerLen + len(r.QnameWire)
	if r.Query != nil {
		n += 6 + len(r.Query) + len(r.Response)
	}
	return n
}

// Record flags, one byte.
const (
	flagTCP = 1 << iota
	flagEDNS
	flagTC
	flagCookie
	flagECS
	flagClient4
	flagAnswer
	flagAnswer4
)

// Append encodes r onto dst without allocating (dst has capacity).
func Append(dst []byte, r *Record) []byte {
	if len(r.Query) > MaxMessage || len(r.Response) > MaxMessage {
		r.Query, r.Response = nil, nil
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(Size(r))) //nolint:gosec // < 64 KiB
	dst = binary.BigEndian.AppendUint64(dst, uint64(r.Time))
	var f byte
	set := func(cond bool, bit byte) {
		if cond {
			f |= bit
		}
	}
	set(r.TCP, flagTCP)
	set(r.EDNS, flagEDNS)
	set(r.TC, flagTC)
	set(r.Cookie, flagCookie)
	set(r.ECS.IsValid(), flagECS)
	set(r.Client.Is4(), flagClient4)
	set(r.Answer.IsValid(), flagAnswer)
	set(r.Answer.Is4(), flagAnswer4)
	dst = append(dst, f, r.Rcode)
	dst = binary.BigEndian.AppendUint16(dst, r.Qtype)
	var ecsBits byte
	if r.ECS.IsValid() {
		ecsBits = byte(r.ECS.Bits()) //nolint:gosec // <= 128
	}
	dst = append(dst, r.Answers, ecsBits)
	c, e, a := r.Client.As16(), r.ECS.Addr().As16(), r.Answer.As16()
	dst = append(dst, c[:]...)
	dst = append(dst, e[:]...)
	dst = append(dst, a[:]...)
	dst = append(dst, byte(len(r.QnameWire))) //nolint:gosec // <= 255
	dst = append(dst, r.QnameWire...)
	if r.Query != nil {
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(r.Query))) //nolint:gosec // <= MaxMessage
		dst = append(dst, r.Query...)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(r.Response))) //nolint:gosec // <= MaxMessage
		dst = append(dst, r.Response...)
		dst = binary.BigEndian.AppendUint16(dst, r.ClientPort)
	}
	return dst
}

// decode reads the record at the start of b and returns its length.
func decode(b []byte, r *Record) int {
	if len(b) < headerLen {
		return 0
	}
	n := int(binary.BigEndian.Uint16(b))
	if n < headerLen || n > len(b) {
		return 0
	}
	f := b[10]
	r.Time = int64(binary.BigEndian.Uint64(b[2:])) //nolint:gosec // round trip
	r.TCP, r.EDNS, r.TC, r.Cookie = f&flagTCP != 0, f&flagEDNS != 0, f&flagTC != 0, f&flagCookie != 0
	r.Rcode, r.Qtype, r.Answers = b[11], binary.BigEndian.Uint16(b[12:]), b[14]
	addr := func(raw []byte, v4 bool) netip.Addr {
		a := netip.AddrFrom16([16]byte(raw))
		if v4 {
			return a.Unmap()
		}
		return a
	}
	r.Client = addr(b[16:32], f&flagClient4 != 0)
	r.ECS = netip.Prefix{}
	if f&flagECS != 0 {
		ecs := netip.AddrFrom16([16]byte(b[32:48]))
		if ecs.Is4In6() {
			ecs = ecs.Unmap()
		}
		r.ECS = netip.PrefixFrom(ecs, int(b[15]))
	}
	r.Answer = netip.Addr{}
	if f&flagAnswer != 0 {
		r.Answer = addr(b[48:64], f&flagAnswer4 != 0)
	}
	end := min(headerLen+int(b[64]), n)
	r.QnameWire = b[65:end]
	r.Query, r.Response, r.ClientPort = nil, nil, 0
	if raw := b[end:n]; len(raw) >= 2 {
		ql := int(binary.BigEndian.Uint16(raw))
		if 2+ql+2 <= len(raw) {
			r.Query = raw[2 : 2+ql]
			raw = raw[2+ql:]
			if rl := int(binary.BigEndian.Uint16(raw)); 2+rl+2 <= len(raw) {
				r.Response = raw[2 : 2+rl]
				r.ClientPort = binary.BigEndian.Uint16(raw[2+rl:])
			}
		}
	}
	return n
}

// Qname returns the name in presentation format with a trailing dot.
func (r *Record) Qname() string {
	b := make([]byte, 0, len(r.QnameWire)+1)
	for i := 0; i < len(r.QnameWire); {
		l := int(r.QnameWire[i])
		if l == 0 || i+1+l > len(r.QnameWire) {
			break
		}
		b = append(b, r.QnameWire[i+1:i+1+l]...)
		b = append(b, '.')
		i += 1 + l
	}
	if len(b) == 0 {
		return "."
	}
	return string(b)
}

// JSON renders the record as one NDJSON line.
func (r *Record) JSON() []byte {
	b := make([]byte, 0, 256)
	b = append(b, `{"ts":"`...)
	b = time.Unix(0, r.Time).UTC().AppendFormat(b, time.RFC3339Nano)
	b = append(b, `","transport":"`...)
	b = append(b, transportName(r.TCP)...)
	b = append(b, `","client":"`...)
	b = r.Client.AppendTo(b)
	b = append(b, `","qname":`...)
	b = strconv.AppendQuote(b, r.Qname())
	b = append(b, `,"qtype":"`...)
	b = append(b, TypeName(r.Qtype)...)
	b = append(b, `","rcode":"`...)
	b = append(b, RcodeName(r.Rcode)...)
	b = append(b, `","answers":`...)
	b = strconv.AppendUint(b, uint64(r.Answers), 10)
	if r.Answer.IsValid() {
		b = append(b, `,"answer":"`...)
		b = r.Answer.AppendTo(b)
		b = append(b, '"')
	}
	if r.ECS.IsValid() {
		b = append(b, `,"ecs":"`...)
		b = r.ECS.AppendTo(b)
		b = append(b, '"')
	}
	b = append(b, `,"edns":`...)
	b = strconv.AppendBool(b, r.EDNS)
	b = append(b, `,"tc":`...)
	b = strconv.AppendBool(b, r.TC)
	b = append(b, `,"cookie":`...)
	b = strconv.AppendBool(b, r.Cookie)
	return append(b, "}\n"...)
}

func transportName(tcp bool) string {
	if tcp {
		return "tcp"
	}
	return "udp"
}

// Hub collects record batches from workers and fans them out to readers,
// and to a Tap when one is set.
type Hub struct {
	active  atomic.Bool
	tap     Tap
	ch      chan *[]byte
	pool    sync.Pool
	mu      sync.Mutex
	subs    map[*Sub]struct{}
	dropped [2]atomic.Uint64 // batches the hub could not take, lines a reader could not take
	done    chan struct{}
	once    sync.Once
}

// Sub is one reader.
type Sub struct {
	q   *Query
	out chan []byte
}

// Lines delivers matching records as NDJSON lines.
func (s *Sub) Lines() <-chan []byte { return s.out }

// MaxRecord is the largest encoded record without raw messages (a 255-byte
// name), and MaxRawRecord the largest with them.
const (
	MaxRecord    = headerLen + 255
	MaxRawRecord = MaxRecord + 6 + 2*MaxMessage
)

// BatchCap is the buffer size handed to workers: a full UDP batch of
// records with maximum-length names fits, and so does the largest record
// with raw messages.
const BatchCap = 64 * MaxRecord

// NewHub starts a hub.
func NewHub() *Hub {
	h := &Hub{ch: make(chan *[]byte, 256), subs: map[*Sub]struct{}{}, done: make(chan struct{})}
	h.pool.New = func() any { b := make([]byte, 0, BatchCap); return &b }
	go h.run()
	return h
}

// Tap receives every record, with raw messages, on the hub's goroutine. It
// must not block: Add encodes, Flush hands what a batch produced to its own
// writer.
type Tap interface {
	Add(r *Record)
	Flush()
}

// SetTap sets the tap. Call it before the first query is logged.
func (h *Hub) SetTap(t Tap) {
	h.mu.Lock()
	h.tap = t
	h.active.Store(true)
	h.mu.Unlock()
}

// Active reports whether anyone is reading. Workers record only then.
func (h *Hub) Active() bool { return h.active.Load() }

// Raw reports whether records must carry the raw messages, which is when a
// tap is set. It does not change after the server starts.
func (h *Hub) Raw() bool { return h.tap != nil }

// Buffer returns an empty batch buffer.
func (h *Hub) Buffer() *[]byte {
	b := h.pool.Get().(*[]byte) //nolint:forcetypeassert // pool holds *[]byte
	*b = (*b)[:0]
	return b
}

// Submit hands a batch to the hub without ever blocking.
func (h *Hub) Submit(b *[]byte) {
	select {
	case h.ch <- b:
	default:
		h.dropped[0].Add(1)
		h.pool.Put(b)
	}
}

// Subscribe registers a reader; buffer is the number of lines it may lag.
func (h *Hub) Subscribe(q *Query, buffer int) *Sub {
	s := &Sub{q: q, out: make(chan []byte, buffer)}
	h.mu.Lock()
	h.subs[s] = struct{}{}
	h.active.Store(true)
	h.mu.Unlock()
	return s
}

// Unsubscribe removes a reader.
func (h *Hub) Unsubscribe(s *Sub) {
	h.mu.Lock()
	delete(h.subs, s)
	h.active.Store(len(h.subs) > 0 || h.tap != nil)
	h.mu.Unlock()
}

// Close stops the hub.
func (h *Hub) Close() {
	h.once.Do(func() { close(h.ch) })
	<-h.done
}

func (h *Hub) run() {
	defer close(h.done)
	var r Record
	for b := range h.ch {
		h.mu.Lock()
		for buf := *b; len(buf) > 0; {
			n := decode(buf, &r)
			if n == 0 {
				break
			}
			buf = buf[n:]
			if h.tap != nil {
				h.tap.Add(&r)
			}
			for s := range h.subs {
				if !s.q.Match(&r) {
					continue
				}
				select {
				case s.out <- r.JSON():
				default:
					h.dropped[1].Add(1) // a slow reader loses lines, nobody waits
				}
			}
		}
		if h.tap != nil {
			h.tap.Flush()
		}
		h.mu.Unlock()
		h.pool.Put(b)
	}
}

// Collect reports the log's own health (fixed cardinality: 3 series).
func (h *Hub) Collect(add func(telemetry.Metric)) {
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	add(telemetry.Metric{Name: "gslb.querylog.readers", Unit: "{reader}", Help: "Live query log readers.", Kind: telemetry.Gauge, Points: []telemetry.Point{{Value: int64(n)}}})
	add(telemetry.Metric{Name: "gslb.querylog.dropped", Unit: "{item}", Help: "Query log batches the hub could not take, and lines a reader could not take.", Kind: telemetry.Sum, Points: []telemetry.Point{
		{Attrs: []telemetry.Attr{{Key: "stage", Value: "batch"}}, Value: int64(h.dropped[0].Load())}, //nolint:gosec // counters fit
		{Attrs: []telemetry.Attr{{Key: "stage", Value: "line"}}, Value: int64(h.dropped[1].Load())},  //nolint:gosec // counters fit
	}})
}

var typeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
	35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 64: "SVCB",
	65: "HTTPS", 251: "IXFR", 252: "AXFR", 255: "ANY", 257: "CAA",
}

var rcodeNames = map[uint8]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 16: "BADVERS", 23: "BADCOOKIE"}

// TypeName returns the mnemonic of a query type, or TYPEnnn (RFC 3597).
func TypeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// RcodeName returns the mnemonic of a response code.
func RcodeName(c uint8) string {
	if n, ok := rcodeNames[c]; ok {
		return n
	}
	return "RCODE" + strconv.Itoa(int(c))
}
