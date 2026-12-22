package dnstap

import (
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/BulzN/gslbd/internal/querylog"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// collector is the reader side of a bidirectional Frame Streams connection.
// It sends every data frame on frames, and true on stopped after STOP.
type collector struct {
	ln      net.Listener
	frames  chan []byte
	stopped chan bool
}

func newCollector(t *testing.T, addr string) *collector {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{ln: ln, frames: make(chan []byte, 1024), stopped: make(chan bool, 1)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if typ, ct, err := readControl(conn); err != nil || typ != ctrlReady || ct != ContentType {
			t.Errorf("READY: %d %q %v", typ, ct, err)
			return
		}
		_, _ = conn.Write(control(ctrlAccept, ContentType))
		if typ, ct, err := readControl(conn); err != nil || typ != ctrlStart || ct != ContentType {
			t.Errorf("START: %d %q %v", typ, ct, err)
			return
		}
		for {
			var l [4]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(l[:])
			if n == 0 { // escape: STOP
				var hdr [4]byte
				_, _ = io.ReadFull(conn, hdr[:])
				body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
				_, _ = io.ReadFull(conn, body)
				if binary.BigEndian.Uint32(body) == ctrlStop {
					_, _ = conn.Write(control(ctrlFinish, ""))
					c.stopped <- true
				}
				return
			}
			f := make([]byte, n)
			if _, err := io.ReadFull(conn, f); err != nil {
				return
			}
			c.frames <- f
		}
	}()
	return c
}

// fields decodes one protobuf message into field number -> raw values.
func fields(t *testing.T, b []byte) map[protowire.Number][]any {
	t.Helper()
	m := map[protowire.Number][]any{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			t.Fatalf("bad tag: %v", protowire.ParseError(n))
		}
		b = b[n:]
		var v any
		switch typ {
		case protowire.VarintType:
			v, n = protowire.ConsumeVarint(b)
		case protowire.Fixed32Type:
			v, n = protowire.ConsumeFixed32(b)
		case protowire.BytesType:
			v, n = protowire.ConsumeBytes(b)
		default:
			t.Fatalf("unexpected wire type %d", typ)
		}
		if n < 0 {
			t.Fatalf("bad field %d: %v", num, protowire.ParseError(n))
		}
		m[num] = append(m[num], v)
		b = b[n:]
	}
	return m
}

func record(client string, tcp bool) *querylog.Record {
	return &querylog.Record{
		Time: 1700000000123456789, TCP: tcp, Client: netip.MustParseAddr(client),
		QnameWire: []byte("\x03api\x04test\x00"), Query: []byte("the query"), Response: []byte("the response"), ClientPort: 40053,
	}
}

func waitConnected(t *testing.T, w *Writer) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !w.connected.Load(); {
		if time.Now().After(deadline) {
			t.Fatal("never connected")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWriterFrames(t *testing.T) {
	c := newCollector(t, "127.0.0.1:0")
	w := New(c.ln.Addr().String(), "ns1", "gslbd test", quiet)
	waitConnected(t, w)
	w.Add(record("192.0.2.7", false))
	w.Add(record("2001:db8::7", true))
	w.Flush()
	w.Close()
	if !<-c.stopped {
		t.Fatal("no STOP")
	}
	want := []struct {
		typ, family, proto uint64
		addr               string
		msgField           protowire.Number
		msg                string
	}{
		{authQuery, familyINET, protoUDP, "192.0.2.7", msgQueryMessage, "the query"},
		{authResponse, familyINET, protoUDP, "192.0.2.7", msgResponseMessage, "the response"},
		{authQuery, familyINET6, protoTCP, "2001:db8::7", msgQueryMessage, "the query"},
		{authResponse, familyINET6, protoTCP, "2001:db8::7", msgResponseMessage, "the response"},
	}
	for i, wt := range want {
		var f []byte
		select {
		case f = <-c.frames:
		default:
			t.Fatalf("frame %d missing", i)
		}
		top := fields(t, f)
		if string(top[dnstapIdentity][0].([]byte)) != "ns1" || string(top[dnstapVersion][0].([]byte)) != "gslbd test" || top[dnstapType][0].(uint64) != typeMessage {
			t.Fatalf("frame %d: dnstap fields %v", i, top)
		}
		m := fields(t, top[dnstapMessage][0].([]byte))
		addr, _ := netip.AddrFromSlice(m[msgQueryAddress][0].([]byte))
		if m[msgType][0].(uint64) != wt.typ || m[msgSocketFamily][0].(uint64) != wt.family || m[msgSocketProtocol][0].(uint64) != wt.proto ||
			addr.String() != wt.addr || m[msgQueryPort][0].(uint64) != 40053 || string(m[wt.msgField][0].([]byte)) != wt.msg ||
			m[msgQueryTimeSec][0].(uint64) != 1700000000 || m[msgQueryTimeNsec][0].(uint32) != 123456789 {
			t.Fatalf("frame %d: message %v", i, m)
		}
	}
	if w.sent.Load() != 4 || w.dropped.Load() != 0 {
		t.Fatalf("sent %d dropped %d", w.sent.Load(), w.dropped.Load())
	}
}

// Without a collector the Writer drops and counts, and it connects when one
// appears, without anyone restarting it.
func TestWriterReconnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	w := New(addr, "", "", quiet)
	defer w.Close()
	w.Add(record("192.0.2.7", false))
	w.Flush()
	if w.dropped.Load() != 2 {
		t.Fatalf("dropped %d, want 2", w.dropped.Load())
	}
	c := newCollector(t, addr)
	waitConnected(t, w)
	w.Add(record("192.0.2.8", false))
	w.Flush()
	select {
	case f := <-c.frames:
		if _, ok := fields(t, f)[dnstapIdentity]; ok {
			t.Fatal("empty identity was sent")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no frame after the collector came up")
	}
}
