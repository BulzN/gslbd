package telemetry

import (
	"context"
	"io"
	"log/slog"
	"math"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

// LogHandler writes one JSON object per record in the OpenTelemetry log
// data model: Timestamp (Unix nanoseconds, string), SeverityText,
// SeverityNumber (DEBUG 5, INFO 9, WARN 13, ERROR 17), Body, Attributes
// and Resource. An OpenTelemetry Collector's filelog receiver maps it 1:1,
// and logging never waits on the network.
//
// Records are encoded into pooled buffers with no reflection. gslbd never
// logs on the query path, and repetitive events are rate limited at the
// source, so the log volume stays bounded even when backends flap.
type LogHandler struct {
	w        io.Writer
	mu       *sync.Mutex
	level    slog.Leveler
	resource []byte // pre-encoded "Resource":{...}
	attrs    []byte // pre-encoded attributes from WithAttrs
	prefix   string // group prefix, "a.b."
}

// NewLogHandler returns a handler writing to w with the given resource
// attributes (service.name, service.version, ...).
func NewLogHandler(w io.Writer, level slog.Leveler, resource []Attr) *LogHandler {
	var b []byte
	b = append(b, `"Resource":{`...)
	for i, a := range resource {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendString(b, a.Key)
		b = append(b, ':')
		b = appendString(b, a.Value)
	}
	b = append(b, '}')
	return &LogHandler{w: w, mu: &sync.Mutex{}, level: level, resource: b}
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 0, 512); return &b }}

// Enabled implements slog.Handler.
func (h *LogHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

// Handle implements slog.Handler.
func (h *LogHandler) Handle(_ context.Context, r slog.Record) error {
	bp := bufPool.Get().(*[]byte) //nolint:forcetypeassert // pool holds *[]byte
	b := (*bp)[:0]
	b = append(b, `{"Timestamp":"`...)
	b = strconv.AppendInt(b, r.Time.UnixNano(), 10)
	b = append(b, `","SeverityText":`...)
	b = appendString(b, severityText(r.Level))
	b = append(b, `,"SeverityNumber":`...)
	b = strconv.AppendInt(b, int64(severityNumber(r.Level)), 10)
	b = append(b, `,"Body":`...)
	b = appendString(b, r.Message)
	b = append(b, ',')
	b = append(b, h.resource...)
	b = append(b, `,"Attributes":{`...)
	b = append(b, h.attrs...)
	first := len(h.attrs) == 0
	r.Attrs(func(a slog.Attr) bool {
		b = appendAttr(b, h.prefix, a, &first)
		return true
	})
	b = append(b, "}}\n"...)
	h.mu.Lock()
	_, err := h.w.Write(b)
	h.mu.Unlock()
	*bp = b
	bufPool.Put(bp)
	return err
}

// WithAttrs implements slog.Handler.
func (h *LogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append([]byte(nil), h.attrs...)
	first := len(c.attrs) == 0
	for _, a := range attrs {
		c.attrs = appendAttr(c.attrs, h.prefix, a, &first)
	}
	return &c
}

// WithGroup implements slog.Handler; groups become dotted key prefixes, as
// in OpenTelemetry attribute names.
func (h *LogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.prefix = h.prefix + name + "."
	return &c
}

func appendAttr(b []byte, prefix string, a slog.Attr, first *bool) []byte {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return b
	}
	if a.Value.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, ga := range a.Value.Group() {
			b = appendAttr(b, p, ga, first)
		}
		return b
	}
	if !*first {
		b = append(b, ',')
	}
	*first = false
	b = appendString(b, prefix+a.Key)
	b = append(b, ':')
	v := a.Value
	switch v.Kind() {
	case slog.KindString:
		return appendString(b, v.String())
	case slog.KindInt64:
		return strconv.AppendInt(b, v.Int64(), 10)
	case slog.KindUint64:
		return strconv.AppendUint(b, v.Uint64(), 10)
	case slog.KindFloat64:
		if f := v.Float64(); !math.IsNaN(f) && !math.IsInf(f, 0) {
			return strconv.AppendFloat(b, f, 'g', -1, 64)
		}
		return appendString(b, v.String())
	case slog.KindBool:
		return strconv.AppendBool(b, v.Bool())
	case slog.KindDuration:
		return appendString(b, v.Duration().String())
	case slog.KindTime:
		return appendString(b, v.Time().Format(time.RFC3339Nano))
	default:
		if err, ok := v.Any().(error); ok {
			return appendString(b, err.Error())
		}
		return appendString(b, v.String())
	}
}

func severityText(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "ERROR"
	case l >= slog.LevelWarn:
		return "WARN"
	case l >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}

// severityNumber maps slog levels onto the OpenTelemetry severity range:
// slog's levels are 4 apart, like OTel's, with INFO at 0 versus 9.
func severityNumber(l slog.Level) int {
	return min(max(int(l)+9, 1), 24)
}

// appendString appends s as a JSON string.
func appendString(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' && c < utf8.RuneSelf {
			b = append(b, c)
			i++
			continue
		}
		if c < utf8.RuneSelf {
			switch c {
			case '"', '\\':
				b = append(b, '\\', c)
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, `\u00`...)
				b = append(b, "0123456789abcdef"[c>>4], "0123456789abcdef"[c&0xf])
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b = append(b, `�`...)
		} else {
			b = append(b, s[i:i+size]...)
		}
		i += size
	}
	return append(b, '"')
}
