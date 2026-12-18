package e2e

import (
	"fmt"
	"math"
	"os/exec"
	"testing"
	"time"

	"github.com/BulzN/gslbd/internal/qos"
)

// netemTo loses a share of the packets sent to one address on the loopback
// interface, and nothing else: DNS, the admin API and the other backends are
// not touched. It is a prio qdisc whose third band has the netem loss, and a
// filter that sends packets for ip to that band. Needs CAP_NET_ADMIN and
// iproute2, like netem above, and skips without them.
func netemTo(t *testing.T, ip, loss string) {
	t.Helper()
	if _, err := exec.LookPath("tc"); err != nil {
		t.Skip("tc not installed (run: make chaos)")
	}
	netemOff() // a run before this one may have left its qdisc behind
	steps := [][]string{
		{"qdisc", "replace", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3", "priomap", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"},
		{"qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "loss", loss},
		{"filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", ip + "/32", "flowid", "1:3"},
	}
	for _, s := range steps {
		if out, err := exec.Command("tc", s...).CombinedOutput(); err != nil {
			netemOff()
			t.Skipf("tc %v not permitted (needs CAP_NET_ADMIN; run: make chaos): %v %s", s, err, out)
		}
	}
	t.Cleanup(netemOff)
}

// grayRun probes one backend whose packets are lost on the way, with the
// given detector, for the given time. It returns the share of the time the
// verdict was up and the share of probes that failed.
func grayRun(t *testing.T, ip, checkYAML string, d time.Duration) (up, loss float64) {
	t.Helper()
	b := newBackend(t, ip)
	netemTo(t, ip, "15%")
	dm := startDaemon(t, zone+checkYAML+fmt.Sprintf(`domains:
  - name: gray.gslb.test
    check: web
    backends: [%s]
`, b.yaml("")))
	time.Sleep(time.Second)
	var upN, n int
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		n++
		if dm.status().Domains[0].Backends[0].Up {
			upN++
		}
	}
	fail := dm.metric(`gslb_health_checks_total{result="failure"}`)
	ok := dm.metric(`gslb_health_checks_total{result="success"}`)
	dm.stop(5 * time.Second)
	netemOff()
	return float64(upN) / float64(n), fail / (fail + ok)
}

// TestChaosGrayFailure: a backend that works but loses packets, with real
// packet loss from tc netem on the path to it. The consecutive detector, three
// failures in a row, keeps serving it nearly all the time, which is
// what makes gray failures hard. The cusum detector takes it out. Both must
// match what internal/qos predicts from the loss that the probes actually saw.
func TestChaosGrayFailure(t *testing.T) {
	const run = 60 * time.Second
	base := "interval: 60ms, timeout: 50ms"
	consUp, consLoss := grayRun(t, "127.0.0.221", "checks: {web: {type: http, path: /health, "+base+", rise: 2, fall: 3}}\n", run)
	cusUp, cusLoss := grayRun(t, "127.0.0.222", "checks: {web: {type: http, path: /health, "+base+", detector: cusum, false_down_every: 1h}}\n", run)
	t.Logf("consecutive: probe loss %.2f, served %.2f of the time", consLoss, consUp)
	t.Logf("cusum:       probe loss %.2f, served %.2f of the time", cusLoss, cusUp)

	wantCons := qos.DutyConsecutive(qos.Independent(consLoss), 2, 3)
	cu := qos.NewCusum(0.01, 0.25, float64(time.Hour/(60*time.Millisecond)))
	wantCus := cu.Duty(qos.Independent(cusLoss), 9)
	t.Logf("chain says: consecutive %.2f, cusum %.2f", wantCons, wantCus)

	// TCP retransmission correlates the losses a little, and 60 s holds only a
	// handful of cycles, so the bounds are wide. They still separate the two.
	if math.Abs(consUp-wantCons) > 0.15 {
		t.Errorf("consecutive served %.2f, chain says %.2f", consUp, wantCons)
	}
	if math.Abs(cusUp-wantCus) > 0.2 {
		t.Errorf("cusum served %.2f, chain says %.2f", cusUp, wantCus)
	}
	if consUp-cusUp < 0.3 {
		t.Errorf("the cusum served %.2f and the consecutive detector %.2f: not far enough apart", cusUp, consUp)
	}
}
