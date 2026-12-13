package e2e

import (
	"strings"
	"testing"
	"time"
)

// TestChaosNeighborExhaustion: sources forged inside the server's on-link
// prefix make every reply wait for ARP/ND resolution (RFC 6583, Operational
// Neighbor Discovery Problems). The kernel holds those replies for up to
// 3 s (3 solicitations, 1 s apart: RFC 4861), charged to the socket's send
// buffer, and its neighbour table thrashes.
//
// Without the filter, gslbd must not wait for send buffer space: a reply
// that finds the buffer full is dropped and counted, and the readers keep
// receiving. Before that fix they blocked in sendmmsg; gslbd processed 2%
// of the queries and the rest overflowed the receive buffer. Legitimate
// replies still compete with the forged ones (service degrades, reported),
// and service is fully back within the 3 s neighbour timeout. (A larger
// send buffer was measured and is worse: it admits every forged reply into
// neighbour resolution, whose forced garbage collection serialises all
// readers on the table lock.)
//
// With the XDP cookie check, forged queries beyond the unverified budget
// are never answered, so no reply waits for a neighbour, and a resolver
// with DNS cookies sees no failures. The budget itself must respect the
// neighbour table when forged sources can be on-link: every admitted
// forged reply holds an entry for T = 3 s, so B x T must stay below
// gc_thresh3 (1024): B < ~340/s in total. At 1000/s per CPU the table
// thrashes and the cookie resolver fails (measured); the test uses 50/s. Network-level defences (uRPF, BCP 38/84; neighbour-cache
// limits) remain the operator's.
func TestChaosNeighborExhaustion(t *testing.T) {
	requireXDP(t)
	env := vethEnv(t)
	sh(t, "ip", "-n", "gslb-xdp", "route", "replace", "default", "dev", "gx1") // forged sources are "on-link"
	base := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"

	d := env.start(t, base)
	legit := startLoadFrom(d.DNS, env.legit, 4)
	sent := spoofFlood(t, d.DNS, env.spoof, 1, 4*time.Second)
	close(legit.stop)
	legit.wg.Wait()
	answered := d.metric("gslb_dns_queries_total")
	full := d.metric(`gslb_dns_dropped_total{reason="send_buffer"}`)
	t.Logf("no filter: %d forged packets in 4 s, %.0f queries processed, %.0f replies met a full send buffer; legitimate client %d ok, %d failed",
		sent, answered, full, legit.ok.Load(), legit.failed.Load())
	if full == 0 {
		t.Fatal("no reply met a full send buffer: the scenario did not reproduce")
	}
	if answered < float64(sent)/2 {
		t.Fatalf("gslbd stalled: it processed %.0f of %d queries", answered, sent)
	}
	time.Sleep(3500 * time.Millisecond) // neighbour entries fail after 3 x 1 s
	after := startLoadFrom(d.DNS, env.legit, 4)
	time.Sleep(2 * time.Second)
	close(after.stop)
	after.wg.Wait()
	if after.failed.Load() != 0 || after.ok.Load() == 0 {
		t.Fatalf("3.5 s after the flood: %d ok, %d failed; first: %s", after.ok.Load(), after.failed.Load(), after.first)
	}
	d.stop(5 * time.Second)

	d = env.start(t, base+strings.TrimSuffix(env.xdp, "}\n")+", unverified_queries_per_second_per_cpu: 50}\n")
	cc := newCookieClient(env.cookieSrc)
	if err := cc.query(d.DNS); err != nil {
		t.Fatal(err)
	}
	cc.run(d.DNS)
	sent = spoofFlood(t, d.DNS, env.spoof, 1, 4*time.Second)
	cc.halt()
	t.Logf("cookie check: %d forged packets in 4 s, %.0f dropped in the kernel; cookie resolver %d ok, %d failed",
		sent, d.metric(`gslb_xdp_packets_total{action="drop_unverified"}`), cc.ok.Load(), cc.failed.Load())
	if cc.failed.Load() != 0 {
		t.Fatalf("cookie resolver failed %d times; first: %s", cc.failed.Load(), cc.first)
	}
	d.stop(5 * time.Second)
}
