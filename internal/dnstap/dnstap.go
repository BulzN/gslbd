// Package dnstap exports the query log as dnstap (https://dnstap.info):
// each answered query becomes an AUTH_QUERY and an AUTH_RESPONSE message
// with both DNS messages as they were on the wire, sent over Frame Streams
// to a collector's unix or TCP socket (fstrm_capture, dnscollector,
// dnstap-read's input, and so on).
//
// It never slows the DNS path. Workers hand records to the query log hub,
// which never blocks; the Writer encodes them on the hub's goroutine and
// hands each batch to its own goroutine for the socket, dropping (and
// counting) what a slow or absent collector cannot take.
//
// The protobuf and Frame Streams encodings are written out here: both are a
// few fields, and the generated code and fstrm library would be more code
// than the encoder.
package dnstap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/BulzN/gslbd/internal/querylog"
	"github.com/BulzN/gslbd/internal/telemetry"
)

// ContentType is the Frame Streams content type of dnstap.
const ContentType = "protobuf:dnstap.Dnstap"

// Frame Streams control frame types and the content-type field.
const (
	ctrlAccept      = 1
	ctrlStart       = 2
	ctrlStop        = 3
	ctrlReady       = 4
	ctrlFinish      = 5
	ctrlContentType = 1
)

// dnstap.proto field numbers and enum values.
const (
	dnstapIdentity = 1
	dnstapVersion  = 2
	dnstapMessage  = 14
	dnstapType     = 15
	typeMessage    = 1

	msgType             = 1
	msgSocketFamily     = 2
	msgSocketProtocol   = 3
	msgQueryAddress     = 4
	msgQueryPort        = 6
	msgQueryTimeSec     = 8
	msgQueryTimeNsec    = 9
	msgQueryMessage     = 10
	msgResponseTimeSec  = 12
	msgResponseTimeNsec = 13
	msgResponseMessage  = 14

	authQuery    = 1
	authResponse = 2
	familyINET   = 1
	familyINET6  = 2
	protoUDP     = 1
	protoTCP     = 2
)

// batchCap is the size of one batch buffer, and queued the batches that may
// wait for the socket.
const (
	batchCap = 64 << 10
	queued   = 64
)

// Writer is a querylog.Tap that sends dnstap to one collector.
type Writer struct {
	addr              string // a path for a unix socket, else host:port over TCP
	identity, version []byte
	log               *slog.Logger

	buf    []byte // frames since the last Flush, hub goroutine only
	n      uint64 // frames in buf
	msg    []byte // scratch for one Message, hub goroutine only
	frames chan batch
	free   chan []byte

	connected atomic.Bool
	sent      atomic.Uint64
	dropped   atomic.Uint64
	stop      chan struct{}
	done      chan struct{}
}

type batch struct {
	b []byte
	n uint64
}

// New starts a Writer that connects to addr, and reconnects whenever the
// collector goes away. identity and version fill the dnstap fields of the
// same names; identity "" leaves it out.
func New(addr, identity, version string, log *slog.Logger) *Writer {
	w := &Writer{
		addr: addr, identity: []byte(identity), version: []byte(version), log: log,
		buf: make([]byte, 0, batchCap), frames: make(chan batch, queued), free: make(chan []byte, queued+1),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go w.run()
	return w
}

// Add encodes r as two frames. Without a collector it only counts them.
func (w *Writer) Add(r *querylog.Record) {
	if !w.connected.Load() || r.Query == nil {
		w.dropped.Add(2)
		return
	}
	if len(w.buf)+2*(4+len(w.identity)+len(w.version)+64+querylog.MaxMessage) > cap(w.buf) {
		w.Flush()
	}
	w.buf = w.frame(w.buf, r, authQuery, r.Query)
	w.buf = w.frame(w.buf, r, authResponse, r.Response)
	w.n += 2
}

// Flush hands the frames added since the last Flush to the socket goroutine.
func (w *Writer) Flush() {
	if w.n == 0 {
		return
	}
	select {
	case w.frames <- batch{w.buf, w.n}:
		select {
		case w.buf = <-w.free:
			w.buf = w.buf[:0]
		default:
			w.buf = make([]byte, 0, batchCap)
		}
	default:
		w.dropped.Add(w.n)
		w.buf = w.buf[:0]
	}
	w.n = 0
}

// frame appends one Frame Streams data frame holding a Dnstap message.
func (w *Writer) frame(dst []byte, r *querylog.Record, typ uint64, dnsMsg []byte) []byte {
	m := w.msg[:0]
	m = protowire.AppendTag(m, msgType, protowire.VarintType)
	m = protowire.AppendVarint(m, typ)
	family, addr := uint64(familyINET6), r.Client.AsSlice()
	if r.Client.Is4() {
		family = familyINET
	}
	m = protowire.AppendTag(m, msgSocketFamily, protowire.VarintType)
	m = protowire.AppendVarint(m, family)
	proto := uint64(protoUDP)
	if r.TCP {
		proto = protoTCP
	}
	m = protowire.AppendTag(m, msgSocketProtocol, protowire.VarintType)
	m = protowire.AppendVarint(m, proto)
	m = protowire.AppendTag(m, msgQueryAddress, protowire.BytesType)
	m = protowire.AppendBytes(m, addr)
	if r.ClientPort != 0 {
		m = protowire.AppendTag(m, msgQueryPort, protowire.VarintType)
		m = protowire.AppendVarint(m, uint64(r.ClientPort))
	}
	sec, nsec := uint64(r.Time/1e9), uint32(r.Time%1e9) //nolint:gosec // Unix time after 1970
	m = protowire.AppendTag(m, msgQueryTimeSec, protowire.VarintType)
	m = protowire.AppendVarint(m, sec)
	m = protowire.AppendTag(m, msgQueryTimeNsec, protowire.Fixed32Type)
	m = protowire.AppendFixed32(m, nsec)
	if typ == authQuery {
		m = protowire.AppendTag(m, msgQueryMessage, protowire.BytesType)
		m = protowire.AppendBytes(m, dnsMsg)
	} else {
		// One clock read per batch serves both times: gslbd answers a query
		// in microseconds, below what a batch clock can tell apart.
		m = protowire.AppendTag(m, msgResponseTimeSec, protowire.VarintType)
		m = protowire.AppendVarint(m, sec)
		m = protowire.AppendTag(m, msgResponseTimeNsec, protowire.Fixed32Type)
		m = protowire.AppendFixed32(m, nsec)
		m = protowire.AppendTag(m, msgResponseMessage, protowire.BytesType)
		m = protowire.AppendBytes(m, dnsMsg)
	}
	w.msg = m

	start := len(dst)
	dst = append(dst, 0, 0, 0, 0) // frame length, filled in below
	if len(w.identity) > 0 {
		dst = protowire.AppendTag(dst, dnstapIdentity, protowire.BytesType)
		dst = protowire.AppendBytes(dst, w.identity)
	}
	if len(w.version) > 0 {
		dst = protowire.AppendTag(dst, dnstapVersion, protowire.BytesType)
		dst = protowire.AppendBytes(dst, w.version)
	}
	dst = protowire.AppendTag(dst, dnstapMessage, protowire.BytesType)
	dst = protowire.AppendBytes(dst, m)
	dst = protowire.AppendTag(dst, dnstapType, protowire.VarintType)
	dst = protowire.AppendVarint(dst, typeMessage)
	binary.BigEndian.PutUint32(dst[start:], uint32(len(dst)-start-4)) //nolint:gosec // < batchCap
	return dst
}

// Close sends what is queued, ends the stream with STOP, waits briefly for
// the collector's FINISH, and stops the Writer.
func (w *Writer) Close() {
	close(w.stop)
	<-w.done
}

func (w *Writer) run() {
	defer close(w.done)
	backoff := time.Second
	var lastErr string
	for {
		conn, err := w.connect()
		if err == nil {
			w.log.Info("dnstap connected", "address", w.addr)
			lastErr, backoff = "", time.Second
			w.connected.Store(true)
			err = w.serve(conn)
			w.connected.Store(false)
			_ = conn.Close()
			if err == nil {
				return // stopped
			}
		}
		if err.Error() != lastErr { // log a changed error, not every retry
			w.log.Warn("dnstap collector unavailable, dropping messages until it is back", "address", w.addr, "err", err)
			lastErr = err.Error()
		}
		w.discard()
		select {
		case <-w.stop:
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}

// discard drops the queued batches, counting their frames.
func (w *Writer) discard() {
	for {
		select {
		case b := <-w.frames:
			w.dropped.Add(b.n)
			w.recycle(b.b)
		default:
			return
		}
	}
}

func (w *Writer) recycle(b []byte) {
	select {
	case w.free <- b:
	default:
	}
}

// connect dials the collector and runs the bidirectional Frame Streams
// handshake: READY, the collector's ACCEPT, then START.
func (w *Writer) connect() (net.Conn, error) {
	network := "tcp"
	if strings.HasPrefix(w.addr, "/") {
		network = "unix"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, network, w.addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(control(ctrlReady, ContentType)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	typ, ct, err := readControl(conn)
	if err == nil && (typ != ctrlAccept || (ct != "" && ct != ContentType)) {
		err = fmt.Errorf("collector answered control frame %d content type %q, want ACCEPT %q", typ, ct, ContentType)
	}
	if err == nil {
		_, err = conn.Write(control(ctrlStart, ContentType))
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// serve writes batches until the connection fails (an error) or the Writer
// stops (nil, after STOP and FINISH).
func (w *Writer) serve(conn net.Conn) error {
	write := func(b batch) error {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := conn.Write(b.b)
		if err != nil {
			w.dropped.Add(b.n)
		} else {
			w.sent.Add(b.n)
		}
		w.recycle(b.b)
		return err
	}
	for {
		select {
		case b := <-w.frames:
			if err := write(b); err != nil {
				return err
			}
		case <-w.stop:
			// The hub is closed before the Writer, so what is queued is all
			// there will be.
			for drained := false; !drained; {
				select {
				case b := <-w.frames:
					if write(b) != nil {
						return nil
					}
				default:
					drained = true
				}
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := conn.Write(control(ctrlStop, "")); err == nil {
				_, _, _ = readControl(conn) // FINISH; a collector that never sends it is not waited for
			}
			return nil
		}
	}
}

// control encodes a control frame, with a content type field unless ct is "".
func control(typ uint32, ct string) []byte {
	body := binary.BigEndian.AppendUint32(nil, typ)
	if ct != "" {
		body = binary.BigEndian.AppendUint32(body, ctrlContentType)
		body = binary.BigEndian.AppendUint32(body, uint32(len(ct))) //nolint:gosec // short constant
		body = append(body, ct...)
	}
	b := binary.BigEndian.AppendUint32(nil, 0)              // escape: a control frame follows
	b = binary.BigEndian.AppendUint32(b, uint32(len(body))) //nolint:gosec // short
	return append(b, body...)
}

// readControl reads one control frame and returns its type and content type.
func readControl(r io.Reader) (uint32, string, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	if binary.BigEndian.Uint32(hdr[:4]) != 0 {
		return 0, "", errors.New("expected a control frame")
	}
	n := binary.BigEndian.Uint32(hdr[4:])
	if n < 4 || n > 512 {
		return 0, "", fmt.Errorf("control frame of %d bytes", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, "", err
	}
	typ, ct := binary.BigEndian.Uint32(body), ""
	for f := body[4:]; len(f) >= 8; {
		ft, fl := binary.BigEndian.Uint32(f), binary.BigEndian.Uint32(f[4:])
		if uint32(len(f)-8) < fl {
			return 0, "", errors.New("truncated control field")
		}
		if ft == ctrlContentType && ct == "" {
			ct = string(bytes.Clone(f[8 : 8+fl]))
		}
		f = f[8+fl:]
	}
	return typ, ct, nil
}

// Collect reports the exporter's health (fixed cardinality: 3 series).
func (w *Writer) Collect(add func(telemetry.Metric)) {
	connected := int64(0)
	if w.connected.Load() {
		connected = 1
	}
	add(telemetry.Metric{Name: "gslb.dnstap.connected", Unit: "1", Help: "1 while the dnstap collector is connected.", Kind: telemetry.Gauge, Points: []telemetry.Point{{Value: connected}}})
	add(telemetry.Metric{Name: "gslb.dnstap.frames", Unit: "{frame}", Help: "dnstap messages sent to the collector, and dropped because it was absent or slow.", Kind: telemetry.Sum, Points: []telemetry.Point{
		{Attrs: []telemetry.Attr{{Key: "result", Value: "sent"}}, Value: int64(w.sent.Load())},       //nolint:gosec // counters fit
		{Attrs: []telemetry.Attr{{Key: "result", Value: "dropped"}}, Value: int64(w.dropped.Load())}, //nolint:gosec // counters fit
	}})
}
