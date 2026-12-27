// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestSteeringAndHelp: gslbd steers a packet to the reader of the CPU that
// received it, and readers with nothing to do take over when that one is
// behind. Every query here is sent, and so received, on one CPU. That is what a
// NIC with too few queues does, and without help one reader would answer all.
func TestSteeringAndHelp(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("one CPU")
	}
	d := startDaemon(t, zone+"rate_limit: {responses_per_second: 0}\ndomains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n")
	if !strings.Contains(d.logs.String(), `"cpu_steering":true`) {
		t.Fatal("one reader for each CPU, and no steering")
	}
	const helped = "gslb_dns_helped_total"
	if v := d.metric(helped); v != 0 {
		t.Fatalf("%s = %v before any load", helped, v)
	}

	sent, answered := 0, 0
	stayOnCPU(t, func() {
		c, err := net.Dial("udp", d.DNS) //nolint:noctx // loopback
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.(*net.UDPConn).SetReadBuffer(1 << 20)
		raw := pack(t, q("app.gslb.test", dns.TypeA))
		buf := make([]byte, 512)
		for start := time.Now(); time.Since(start) < 10*time.Second && d.metric(helped) == 0; {
			// Almost five batches. The default receive buffer of the client holds
			// 199 answers, and twice that is all it may ask for.
			const burst = 300
			for range burst {
				_, _ = c.Write(raw)
			}
			sent += burst
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			for range burst {
				if _, err := c.Read(buf); err != nil {
					break
				}
				answered++
			}
		}
	})
	if t.Failed() {
		return
	}
	if v := d.metric(helped); v == 0 {
		t.Fatalf("%d queries on one CPU, and no reader helped", sent)
	}
	if answered != sent {
		t.Fatalf("%d of %d queries answered", answered, sent)
	}
	t.Logf("%d queries sent on one CPU, all answered, %v of them by other readers", sent, d.metric(helped))
}
