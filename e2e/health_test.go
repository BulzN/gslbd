package e2e

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// detectBound is the worst case from a backend failing to the answers
// changing: fall (2) probes at interval (100ms) +10% jitter, the probe
// timeout, plus scheduling slack under the race detector.
const detectBound = 1500 * time.Millisecond

// TestHealthFailover drives answers through real HTTP health checks:
// failure, failover across priorities, recovery, and all-down behaviour.
func TestHealthFailover(t *testing.T) {
	p1, p2, standby, strict := newBackend(t, "127.0.0.11"), newBackend(t, "127.0.0.12"), newBackend(t, "127.0.0.13"), newBackend(t, "127.0.0.14")
	d := startDaemon(t, zone+fastCheck+fmt.Sprintf(`domains:
  - name: app.gslb.test
    check: web
    backends: [%s, %s, %s]
  - name: strict.gslb.test
    check: web
    on_all_down: servfail
    backends: [%s]
`, p1.yaml("priority: 0"), p2.yaml("priority: 0"), standby.yaml("priority: 1"), strict.yaml("")))
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }

	d.waitAnswers(5*time.Second, app, p1.IP, p2.IP)

	p1.setStatus(http.StatusServiceUnavailable)
	if took := d.waitAnswers(5*time.Second, app, p2.IP); took > detectBound {
		t.Errorf("failover took %v, bound %v", took, detectBound)
	}
	p2.kill() // connection refused, not an HTTP error
	if took := d.waitAnswers(5*time.Second, app, standby.IP); took > detectBound {
		t.Errorf("failover to standby took %v, bound %v", took, detectBound)
	}

	st := d.status()
	for _, dom := range st.Domains {
		if dom.Name != "app.gslb.test" {
			continue
		}
		for _, b := range dom.Backends {
			wantUp := b.Addr == standby.IP
			if b.Up != wantUp || (!wantUp && (b.Health == nil || b.Health.Error == "")) {
				t.Fatalf("status API: %s up=%v health=%+v", b.Addr, b.Up, b.Health)
			}
			if b.Addr == p1.IP && !strings.Contains(b.Health.Error, "503") {
				t.Fatalf("status API should name the 503: %q", b.Health.Error)
			}
		}
	}

	p1.setStatus(http.StatusOK) // recovers after rise (2) passes
	d.waitAnswers(5*time.Second, app, p1.IP)

	strict.setStatus(http.StatusInternalServerError)
	eventually(t, 5*time.Second, "SERVFAIL when the only backend is down", func() error {
		if r := d.query("udp", q("strict.gslb.test", dns.TypeA)); r.Rcode != dns.RcodeServerFailure {
			return fmt.Errorf("rcode %s", dns.RcodeToString[r.Rcode])
		}
		return nil
	})
	if v := d.metric("gslb_dns_no_backend_total"); v < 1 {
		t.Fatalf("gslb_dns_no_backend_total = %v", v)
	}
	d.stop(5 * time.Second)
}

// TestSteering covers geo steering with ECS, ordered fallback regions,
// up_threshold degradation and client affinity, all through health checks.
func TestSteering(t *testing.T) {
	eu1, eu2, eu3 := newBackend(t, "127.0.0.21"), newBackend(t, "127.0.0.22"), newBackend(t, "127.0.0.23")
	us1, other := newBackend(t, "127.0.0.31"), newBackend(t, "127.0.0.41")
	var sticky []*backend
	var stickyYAML []string
	for i := range 4 {
		b := newBackend(t, fmt.Sprintf("127.0.0.%d", 51+i))
		sticky = append(sticky, b)
		stickyYAML = append(stickyYAML, b.yaml(""))
	}
	d := startDaemon(t, zone+fastCheck+fmt.Sprintf(`topology:
  eu: {networks: [192.0.2.0/24], fallback: [us]}
  us: {networks: [198.51.100.0/24]}
domains:
  - name: geo.gslb.test
    check: web
    backends: [%s, %s, %s, %s, %s]
  - name: sticky.gslb.test
    check: web
    affinity: client
    backends: [%s]
`, eu1.yaml("region: eu"), eu2.yaml("region: eu"), eu3.yaml("region: eu"), us1.yaml("region: us"), other.yaml(""),
		strings.Join(stickyYAML, ", ")))

	geo := func(cidr string) func() *dns.Msg {
		return func() *dns.Msg { return withECS(q("geo.gslb.test", dns.TypeA), cidr) }
	}
	d.waitAnswers(5*time.Second, geo("192.0.2.0/24"), eu1.IP, eu2.IP, eu3.IP)
	d.waitAnswers(time.Second, geo("198.51.100.0/24"), us1.IP)
	d.waitAnswers(time.Second, geo("203.0.113.0/24"), eu1.IP, eu2.IP, eu3.IP, us1.IP, other.IP)

	r := d.query("udp", geo("192.0.2.0/24")())
	if ecs := r.IsEdns0(); ecs == nil || len(ecs.Option) != 1 || ecs.Option[0].(*dns.EDNS0_SUBNET).SourceScope != 24 {
		t.Fatalf("geo answer must carry ECS scope 24: %v", r)
	}

	// 1 of 3 EU backends up is below up_threshold 0.5: EU clients go to the
	// fallback region rather than piling onto the survivor.
	eu1.setStatus(http.StatusServiceUnavailable)
	eu2.setStatus(http.StatusServiceUnavailable)
	d.waitAnswers(5*time.Second, geo("192.0.2.0/24"), us1.IP)

	// Fallback down too: nothing passes the threshold anywhere, so the
	// healthy survivors of the client's own region serve.
	us1.setStatus(http.StatusServiceUnavailable)
	d.waitAnswers(5*time.Second, geo("192.0.2.0/24"), eu3.IP)

	// Affinity: each client network keeps its backend; a failure only moves
	// the failed backend's clients, and they return when it recovers.
	owner := func(i int) string {
		a := addrs(d.query("udp", withECS(q("sticky.gslb.test", dns.TypeA), fmt.Sprintf("10.%d.%d.0/24", i/250, i%250))))
		return a[0]
	}
	before := map[int]string{}
	spread := map[string]int{}
	d.waitUp(5*time.Second, true, sticky[0].IP, sticky[1].IP, sticky[2].IP, sticky[3].IP)
	for i := range 200 {
		before[i] = owner(i)
		if owner(i) != before[i] {
			t.Fatalf("client %d not sticky", i)
		}
		spread[before[i]]++
	}
	if len(spread) != 4 {
		t.Fatalf("200 client networks should use all 4 backends: %v", spread)
	}
	sticky[0].setStatus(http.StatusServiceUnavailable)
	eventually(t, 5*time.Second, "affinity failover", func() error {
		for i, was := range before {
			now := owner(i)
			if now == sticky[0].IP {
				return fmt.Errorf("client %d still on the failed backend", i)
			}
			if was != sticky[0].IP && now != was {
				t.Fatalf("client %d moved from healthy %s to %s", i, was, now)
			}
		}
		return nil
	})
	sticky[0].setStatus(http.StatusOK)
	eventually(t, 5*time.Second, "affinity recovery", func() error {
		for i, was := range before {
			if now := owner(i); now != was {
				return fmt.Errorf("client %d on %s, want %s back", i, now, was)
			}
		}
		return nil
	})
	d.stop(5 * time.Second)
}

// TestHealthExpectBody: an endpoint that answers 200 with a body saying it
// is not ready is down, and comes back when the body does.
func TestHealthExpectBody(t *testing.T) {
	a, b := newBackend(t, "127.0.0.71"), newBackend(t, "127.0.0.72")
	a.setBody("status: ready")
	b.setBody("status: warming up")
	d := startDaemon(t, zone+`checks: {web: {type: http, path: /health, interval: 100ms, timeout: 80ms, rise: 2, fall: 2, expect_body: ready}}
domains:
  - name: app.gslb.test
    check: web
    on_all_down: servfail
    max_answers: 2
    backends: [`+a.yaml("")+", "+b.yaml("")+`]
`)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, a.IP)

	b.setBody("ready")
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)
	a.setBody("degraded") // still 200
	d.waitAnswers(5*time.Second, app, b.IP)
	for _, dom := range d.status().Domains {
		for _, be := range dom.Backends {
			if be.Addr == a.IP && (be.Health == nil || !strings.Contains(be.Health.Error, "body does not contain")) {
				t.Fatalf("status API should say why %s is down: %+v", a.IP, be.Health)
			}
		}
	}
	d.stop(5 * time.Second)
}

// TestHealthFastInterval: two identical checks with a 1 s interval and fall
// 3, one with fast_interval. After the same failure the fast one is marked
// down in about one interval, the other in about three.
func TestHealthFastInterval(t *testing.T) {
	f1, f2 := newBackend(t, "127.0.0.73"), newBackend(t, "127.0.0.74")
	s1, s2 := newBackend(t, "127.0.0.75"), newBackend(t, "127.0.0.76")
	d := startDaemon(t, zone+`checks:
  fast: {type: http, path: /health, interval: 1s, timeout: 80ms, rise: 2, fall: 3, fast_interval: 50ms}
  slow: {type: http, path: /health, interval: 1s, timeout: 80ms, rise: 2, fall: 3}
domains:
  - name: fast.gslb.test
    check: fast
    backends: [`+f1.yaml("priority: 0")+", "+f2.yaml("priority: 1")+`]
  - name: slow.gslb.test
    check: slow
    backends: [`+s1.yaml("priority: 0")+", "+s2.yaml("priority: 1")+`]
`)
	fastQ := func() *dns.Msg { return q("fast.gslb.test", dns.TypeA) }
	slowQ := func() *dns.Msg { return q("slow.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, fastQ, f1.IP)
	d.waitAnswers(5*time.Second, slowQ, s1.IP)
	time.Sleep(1200 * time.Millisecond) // both probe loops are in steady state

	f1.kill()
	s1.kill()
	start := time.Now()
	took := func(mk func() *dns.Msg, want string) time.Duration {
		eventually(t, 10*time.Second, "failover to "+want, func() error {
			if got := d.answerSet(5, mk); len(got) != 1 || got[want] == 0 {
				return fmt.Errorf("got %v", got)
			}
			return nil
		})
		return time.Since(start)
	}
	fast := took(fastQ, f2.IP)
	slow := took(slowQ, s2.IP)
	t.Logf("detection: %v with fast_interval, %v without", fast, slow)
	// One gap of up to 1.1 s plus two of 55 ms and the probe timeouts.
	if fast > 1500*time.Millisecond {
		t.Errorf("with fast_interval, failover took %v, want about one interval", fast)
	}
	// One gap plus two full ones, never less than 2 x 0.9 s.
	if slow < 1700*time.Millisecond {
		t.Errorf("without fast_interval, failover took %v, want about three intervals", slow)
	}
	d.stop(5 * time.Second)
}
