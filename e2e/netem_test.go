package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Network chaos with tc netem on the loopback interface: everything the
// test talks over (DNS clients, health probes, backends) suffers it. Needs
// CAP_NET_ADMIN and iproute2; `make chaos` provides both, elsewhere these
// tests skip.

func netem(t *testing.T, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("tc"); err != nil {
		t.Skip("tc not installed (run: make chaos)")
	}
	out, err := exec.Command("tc", append([]string{"qdisc", "replace", "dev", "lo", "root", "netem"}, args...)...).CombinedOutput()
	if err != nil {
		t.Skipf("tc netem not permitted (needs CAP_NET_ADMIN; run: make chaos): %v %s", err, out)
	}
	t.Cleanup(func() { netemOff() })
}

func netemOff() { _ = exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run() }

var shortHTTP = &http.Client{Timeout: 500 * time.Millisecond}

// upCount reads the status API with a short timeout (it may fail while the
// network is broken) and counts backends up.
func upCount(d *daemon) (int, error) {
	resp, err := shortHTTP.Get("http://" + d.Admin + "/api/v1/status")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var s statusDoc
	if err := jsonDecode(resp.Body, &s); err != nil {
		return 0, err
	}
	n := 0
	for _, dom := range s.Domains {
		for _, b := range dom.Backends {
			if b.Up {
				n++
			}
		}
	}
	return n, nil
}

// exchangeRetry is a resolver-like client: a few tries with a short timeout.
func exchangeRetry(addr string, tries int, timeout time.Duration) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: timeout}
	var err error
	for range tries {
		var r *dns.Msg
		if r, _, err = c.Exchange(q("app.gslb.test", dns.TypeA), addr); err == nil {
			return r, nil
		}
	}
	return nil, err
}

// TestChaosNetemLossyNetwork: 10% loss, 30 ms +-15 ms delay, 5% reordering
// and 2% duplication on every packet, probes included, for 5 s. A resolver
// with 4 tries succeeds >= 99% of the time; every answer is a configured
// address; no goroutines leak; once the network heals, every backend is up
// within rise x interval.
func TestChaosNetemLossyNetwork(t *testing.T) {
	var ys []string
	allowed := map[string]bool{}
	for i := range 3 {
		b := newBackend(t, fmt.Sprintf("127.0.50.%d", i+1))
		ys = append(ys, b.yaml(""))
		allowed[b.IP] = true
	}
	d := startDaemon(t, zone+"checks: {web: {type: http, path: /h, interval: 500ms, timeout: 400ms, rise: 2, fall: 4}}\n"+
		"domains:\n  - name: app.gslb.test\n    check: web\n    backends: ["+strings.Join(ys, ", ")+"]\n")
	goroutines := d.metric("go_goroutine_count")

	netem(t, "loss", "10%", "delay", "30ms", "15ms", "reorder", "5%", "50%", "duplicate", "2%")
	ok, fail, wrong := 0, 0, 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r, err := exchangeRetry(d.DNS, 4, 400*time.Millisecond)
		switch {
		case err != nil:
			fail++
		case len(r.Answer) != 1 || !allowed[addrs(r)[0]]:
			wrong++
		default:
			ok++
		}
	}
	netemOff()
	t.Logf("lossy network: %d answered, %d failed after 4 tries, %d wrong", ok, fail, wrong)
	if wrong != 0 {
		t.Fatalf("%d wrong answers", wrong)
	}
	if rate := float64(ok) / float64(ok+fail); rate < 0.99 {
		t.Fatalf("success %.3f with 4 tries, want >= 0.99", rate)
	}
	eventually(t, 5*time.Second, "all backends up after healing", func() error {
		if n, err := upCount(d); err != nil || n != 3 {
			return fmt.Errorf("%d up (%w)", n, err)
		}
		return nil
	})
	settled(t, d, goroutines)
	d.stop(5 * time.Second)
}

// TestChaosNetemPartition: 100% loss for 3 s, a full partition. Every probe
// fails, so every backend goes down (from here they are unreachable), then
// the network heals: DNS answers within 1 s, backends are back within
// rise x interval, and nothing piled up (probe count, goroutines).
func TestChaosNetemPartition(t *testing.T) {
	var ys []string
	for i := range 3 {
		ys = append(ys, newBackend(t, fmt.Sprintf("127.0.51.%d", i+1)).yaml(""))
	}
	d := startDaemon(t, zone+"checks: {web: {type: http, path: /h, interval: 200ms, timeout: 150ms, rise: 2, fall: 2}}\n"+
		"domains:\n  - name: app.gslb.test\n    check: web\n    backends: ["+strings.Join(ys, ", ")+"]\n")
	goroutines := d.metric("go_goroutine_count")
	eventually(t, 5*time.Second, "backends up", func() error {
		if n, err := upCount(d); err != nil || n != 3 {
			return fmt.Errorf("%d up (%w)", n, err)
		}
		return nil
	})

	netem(t, "loss", "100%")
	time.Sleep(3 * time.Second)
	netemOff()
	healed := time.Now()

	if _, err := exchangeRetry(d.DNS, 10, 100*time.Millisecond); err != nil {
		t.Fatalf("no DNS answer within 1 s of healing: %v", err)
	}
	t.Logf("DNS answering %v after healing", time.Since(healed))
	if !strings.Contains(d.logs.String(), `"up":false`) {
		t.Fatal("a 3 s partition should have taken the backends down (fall 2 x 200 ms)")
	}
	eventually(t, 3*time.Second, "backends back after healing", func() error {
		if n, err := upCount(d); err != nil || n != 3 {
			return fmt.Errorf("%d up (%w)", n, err)
		}
		return nil
	})
	t.Logf("all backends up %v after healing", time.Since(healed))
	if v := d.metric("gslb_health_targets"); v != 3 {
		t.Fatalf("probe targets %v after the partition", v)
	}
	settled(t, d, goroutines)
	d.stop(5 * time.Second)
}

// settled requires the goroutine count to return near its baseline within
// a few seconds (connections and timers from the fault need a moment to
// wind down); a count that stays high is a leak, dumped for diagnosis.
func settled(t *testing.T, d *daemon, baseline float64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		g := d.metric("go_goroutine_count")
		if g <= baseline+10 {
			t.Logf("goroutines %v -> %v", baseline, g)
			return
		}
		if time.Now().After(deadline) {
			if resp, err := httpClient.Get("http://" + d.Admin + "/debug/pprof/goroutine?debug=1"); err == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				t.Logf("goroutines:\n%s", b)
			}
			t.Fatalf("goroutines %v -> %v and not settling: leak", baseline, g)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
