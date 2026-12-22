package health

// The tcp send/expect, udp and dns checks follow the semantics of Seesaw's
// healthcheck package (github.com/google/seesaw, Apache-2.0): a udp check
// sends a payload and wants a datagram back, a dns check asks one question
// and wants an answer record of that name and type. The code is gslbd's own.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// maxRead bounds what a check reads from a backend, as for http bodies.
const maxRead = 4 << 10

// streamCheck connects (tcp) or binds a connected socket (udp), writes send,
// and when expect is set reads until expect has appeared. A udp check always
// waits for one datagram: without an answer, a udp "check" proves nothing.
// A connected udp socket also learns of an ICMP port unreachable, so a closed
// port fails at once instead of at the timeout.
func streamCheck(dial dialFunc, network, addr, send, expect string) checkFunc {
	return func(ctx context.Context) error {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if dl, ok := ctx.Deadline(); ok {
			if err := conn.SetDeadline(dl); err != nil {
				return err
			}
		}
		if send != "" || network == "udp" {
			if _, err := conn.Write([]byte(send)); err != nil {
				return fmt.Errorf("send: %w", err)
			}
		}
		if expect == "" && network == "tcp" {
			return nil
		}
		buf := make([]byte, 0, maxRead)
		for {
			n, err := conn.Read(buf[len(buf):cap(buf)])
			buf = buf[:len(buf)+n]
			if err == nil || n > 0 { // for udp, one datagram, maybe empty
				switch {
				case bytes.Contains(buf, []byte(expect)):
					return nil
				case network == "udp":
					return fmt.Errorf("answer does not contain %q", expect)
				case len(buf) == cap(buf):
					return fmt.Errorf("%q not in the first %d bytes", expect, maxRead)
				}
			}
			if err != nil && len(buf) > 0 {
				return fmt.Errorf("%q not in what the backend sent: %w", expect, err)
			}
			if err != nil {
				return fmt.Errorf("read: %w", err)
			}
		}
	}
}

// dnsCheck asks the backend for name/qtype over udp, and over tcp when the
// answer is truncated. It wants NOERROR and a record of that name and type,
// and when expect is set, one whose data (presentation format, as dig shows
// it) contains expect.
func dnsCheck(dial dialFunc, addr, name string, qtype uint16, expect string) checkFunc {
	return func(ctx context.Context) error {
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		q.SetEdns0(1232, false) // RFC 9715: no fragmentation
		r, err := dnsExchange(ctx, dial, "udp", addr, q)
		if err == nil && r.Truncated {
			r, err = dnsExchange(ctx, dial, "tcp", addr, q)
		}
		if err != nil {
			return err
		}
		if r.Rcode != dns.RcodeSuccess {
			return fmt.Errorf("rcode %s", dns.RcodeToString[r.Rcode])
		}
		for _, rr := range r.Answer {
			h := rr.Header()
			if h.Rrtype != qtype || !strings.EqualFold(h.Name, name) {
				continue
			}
			if expect == "" || strings.Contains(strings.TrimPrefix(rr.String(), h.String()), expect) {
				return nil
			}
		}
		if expect != "" {
			return fmt.Errorf("no %s record of %s contains %q", dns.TypeToString[qtype], name, expect)
		}
		return fmt.Errorf("no %s record of %s in the answer", dns.TypeToString[qtype], name)
	}
}

func dnsExchange(ctx context.Context, dial dialFunc, network, addr string, q *dns.Msg) (*dns.Msg, error) {
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return nil, err
		}
	}
	c := &dns.Conn{Conn: conn, UDPSize: 1232}
	if err := c.WriteMsg(q); err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}
	for {
		r, err := c.ReadMsg()
		if err != nil {
			return nil, fmt.Errorf("read: %w", err)
		}
		// A connected socket only hears from the backend, but a late answer
		// to an earlier probe would carry another ID.
		if r.Id == q.Id && r.Response {
			return r, nil
		}
		if network == "tcp" {
			return nil, errors.New("answer to another query")
		}
	}
}
