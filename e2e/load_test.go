package e2e

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// udpCounters reads the kernel's UDP drop counters for this network
// namespace (client and server sockets alike): any non-zero delta is a lost
// packet somewhere on the host.
func udpCounters(t *testing.T) map[string]int64 {
	t.Helper()
	raw, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		t.Fatal(err)
	}
	var names, values []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "Udp: "); ok {
			if names == nil {
				names = strings.Fields(rest)
			} else {
				values = strings.Fields(rest)
			}
		}
	}
	out := map[string]int64{}
	for i, n := range names {
		if i < len(values) {
			out[n], _ = strconv.ParseInt(values[i], 10, 64)
		}
	}
	return out
}

// TestLoadZeroErrors runs closed-loop load against the real binary and
// requires zero errors end to end: no timeouts, no wrong answers, no server
// drops, no kernel UDP buffer drops. E2E_LOAD_SECONDS sets the duration.
func TestLoadZeroErrors(t *testing.T) {
	d := startDaemon(t, zone+"domains:\n  - name: app.gslb.test\n    backends: [{addr: 192.0.2.1}, {addr: 192.0.2.2}]\n")
	seconds := 5
	if v, err := strconv.Atoi(os.Getenv("E2E_LOAD_SECONDS")); err == nil && v > 0 {
		seconds = v
	}
	m := q("app.gslb.test", dns.TypeA)
	m.SetEdns0(1232, false)
	query, _ := m.Pack()

	before := udpCounters(t)
	var ok, bad atomic.Int64
	var mu sync.Mutex
	firstErr := ""
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	var wg sync.WaitGroup
	for w := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("udp", d.DNS)
			if err != nil {
				panic(err)
			}
			defer conn.Close()
			req := bytes.Clone(query)
			buf := make([]byte, 1500)
			var r dns.Msg
			for i := 0; time.Now().Before(deadline); i++ {
				id := uint16(w<<10 | i&1023) //nolint:gosec // wraps on purpose
				binary.BigEndian.PutUint16(req, id)
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_, err := conn.Write(req)
				var n int
				if err == nil {
					n, err = conn.Read(buf)
				}
				if err == nil {
					if err = r.Unpack(buf[:n]); err == nil && (r.Id != id || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1) {
						err = fmt.Errorf("bad answer id=%d want %d: %v", r.Id, id, &r)
					}
				}
				if err != nil {
					bad.Add(1)
					mu.Lock()
					if firstErr == "" {
						firstErr = err.Error()
					}
					mu.Unlock()
					continue
				}
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	after := udpCounters(t)

	t.Logf("%d queries in %ds = %.0f q/s, %d errors (binary built with -race unless E2E_NORACE=1)",
		ok.Load(), seconds, float64(ok.Load())/float64(seconds), bad.Load())
	if bad.Load() != 0 {
		t.Fatalf("%d failed queries; first: %s", bad.Load(), firstErr)
	}
	for _, k := range []string{"RcvbufErrors", "SndbufErrors", "InErrors"} {
		if delta := after[k] - before[k]; delta != 0 {
			t.Fatalf("kernel UDP %s grew by %d during the run", k, delta)
		}
	}
	if v := d.metric("gslb_dns_dropped_total"); v != 0 {
		t.Fatalf("gslb_dns_dropped_total = %v", v)
	}
	if got := int64(d.metric("gslb_dns_queries_total")); got != ok.Load() {
		t.Fatalf("server counted %d queries, client got %d answers", got, ok.Load())
	}
	d.stop(5 * time.Second)
}
