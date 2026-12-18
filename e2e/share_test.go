package e2e

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestAffinityShare: with affinity the split of the answers follows the
// weights only when the clients are many and similar in size. The status API
// shows both numbers, so an operator can see when it does not. Many equal
// client networks give about the weights, and one network that sends most of
// the queries drags its backend's share far from its weight.
func TestAffinityShare(t *testing.T) {
	a, b := newBackend(t, "127.0.0.91"), newBackend(t, "127.0.0.92")
	cfg := zone + fmt.Sprintf(`domains:
  - name: sticky.gslb.test
    affinity: client
    backends: [%s, %s]
`, a.yaml("weight: 1"), b.yaml("weight: 1"))
	r := rand.New(rand.NewPCG(5, 6))
	shares := func(d *daemon) (map[string]float64, map[string]float64) {
		ans, want := map[string]float64{}, map[string]float64{}
		for _, dom := range d.status().Domains {
			for _, be := range dom.Backends {
				ans[be.Addr], want[be.Addr] = be.AnswerShare, be.WeightShare
			}
		}
		return ans, want
	}
	ask := func(d *daemon, cidr string) {
		d.query("udp", withECS(q("sticky.gslb.test", dns.TypeA), cidr))
	}

	// 500 equal networks, 16 queries each: 8000 queries, about 500 counted.
	d := startDaemon(t, cfg)
	nets := make([]string, 500)
	for i := range nets {
		nets[i] = fmt.Sprintf("%d.%d.%d.0/24", 11+r.IntN(200), r.IntN(256), r.IntN(256))
	}
	for range 16 {
		for _, n := range nets {
			ask(d, n)
		}
	}
	ans, want := shares(d)
	t.Logf("500 equal networks: answer shares %v, weight shares %v", ans, want)
	for addr, w := range want {
		if w != 0.5 || math.Abs(ans[addr]-0.5) > 0.12 {
			t.Errorf("%s: answer share %.2f, weight share %.2f, want both near 0.5", addr, ans[addr], w)
		}
	}
	d.stop(5 * time.Second)

	// One network sends 80% of the queries.
	d = startDaemon(t, cfg)
	for i := range 8000 {
		if i%5 != 0 {
			ask(d, "198.51.100.0/24")
		} else {
			ask(d, nets[i%len(nets)])
		}
	}
	ans, want = shares(d)
	t.Logf("one network sending 80%%: answer shares %v, weight shares %v", ans, want)
	hi := 0.0
	for _, s := range ans {
		hi = max(hi, s)
	}
	if hi < 0.7 {
		t.Errorf("the busy network's backend has share %.2f, want 0.7 or more (it sends 80%% of the queries)", hi)
	}
	for addr, w := range want {
		if w != 0.5 {
			t.Errorf("%s: weight share %.2f, want 0.5", addr, w)
		}
	}
	d.stop(5 * time.Second)
}
