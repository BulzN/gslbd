package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BulzN/gslbd/internal/admin"
	"github.com/miekg/dns"
)

// peer is a stand-in for another gslbd's admin API: it answers the votes
// endpoint, or, set as old, only the status of a 0.1 release.
type peer struct {
	srv   *httptest.Server
	down  atomic.Value // string: the address this peer's probe sees down, "" none
	old   atomic.Bool  // answer 404 on /api/v1/votes, like a 0.1 peer
	forged atomic.Bool // send an invalid Gslbd-Proof header
	reads atomic.Int64
}

func newPeer(t *testing.T, known ...string) *peer {
	p := &peer{}
	p.down.Store("")
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.reads.Add(1)
		down := p.down.Load().(string)
		switch {
		case r.URL.Path == "/api/v1/votes" && !p.old.Load():
			votes := map[string]bool{}
			for _, a := range known {
				votes[a] = a != down
			}
			body, _ := json.Marshal(votes)
			w.Header().Set("Content-Type", "application/json")
			if p.forged.Load() {
				w.Header().Set(admin.ProofHeader, strings.Repeat("0", 64))
			} else if nonce := r.URL.Query().Get("nonce"); nonce != "" {
				w.Header().Set(admin.ProofHeader, admin.Proof(e2eAdminToken, nonce, body))
			}
			_, _ = w.Write(body)
		case r.URL.Path == "/api/v1/status" && p.old.Load():
			// A 0.1 peer with a large configuration: 6,000 backends of its
			// own, about 1.5 MiB, more than 0.2's reader took before it read
			// /api/v1/votes. Ours come last.
			var b strings.Builder
			b.WriteString(`{"pid":1,"domains":[`)
			for i := range 6000 {
				fmt.Fprintf(&b, `{"name":"pad%d.test","backends":[{"addr":"10.%d.%d.1","checked":true,"local_up":true,"up":true,"weight":1,"priority":0,"weight_percent":100,"health":{"up":true,"checked":true}}]},`, i, i/256, i%256)
			}
			b.WriteString(`{"name":"app.gslb.test","backends":[`)
			for i, a := range known {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, `{"addr":%q,"checked":true,"local_up":%t}`, a, a != down)
			}
			b.WriteString("]}]}\n")
			_, _ = w.Write([]byte(b.String()))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// TestQuorumPeers runs multi-vantage health against two stand-in peers: a
// backend this node sees up is withdrawn when both peers vote it down (2 of
// 3) and not when one does (1 of 3), a peer that stops answering or lacks
// the shared token abstains, is counted and logged, and a 0.1 peer with a
// status over 1 MiB is still read, from /api/v1/status.
func TestQuorumPeers(t *testing.T) {
	a, b := newBackend(t, "127.0.0.86"), newBackend(t, "127.0.0.87")
	p1, p2 := newPeer(t, a.IP, b.IP), newPeer(t, a.IP, b.IP)
	cfg := zone + fastCheck + fmt.Sprintf(`health: {peers: [%q, %q]}
domains:
  - name: app.gslb.test
    check: web
    max_answers: 4
    backends: [%s, %s]
`, p1.srv.URL, p2.srv.URL, a.yaml(""), b.yaml(""))
	d := startDaemon(t, cfg)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)

	// One peer of three says down: no majority, still answered.
	p1.down.Store(a.IP)
	time.Sleep(2500 * time.Millisecond) // two vote rounds
	d.waitAnswers(time.Second, app, a.IP, b.IP)

	// Both peers: 2 of 3, withdrawn, though this node's own probe passes.
	p2.down.Store(a.IP)
	took := d.waitAnswers(5*time.Second, app, b.IP)
	t.Logf("withdrawn %v after the second down vote", took)

	// One peer stops answering: it abstains, which is not a down vote.
	p2.srv.Close()
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)
	eventually(t, 5*time.Second, "a failed peer read counted and logged", func() error {
		if d.metric(`gslb_quorum_peer_reads_total{result="failed"}`) == 0 {
			return fmt.Errorf("no failed read counted")
		}
		if !strings.Contains(d.logs.String(), "quorum: peer does not answer") {
			return fmt.Errorf("no log line")
		}
		return nil
	})
	if n := strings.Count(d.logs.String(), "quorum: peer does not answer"); n != 1 {
		t.Fatalf("a peer that keeps failing is logged %d times, want once", n)
	}

	// A 0.1 peer (no votes endpoint, a status over 1 MiB) still votes:
	// with p1, 2 of 3 down again.
	p3 := newPeer(t, a.IP, b.IP)
	p3.old.Store(true)
	p3.down.Store(a.IP)
	cfg3 := strings.Replace(cfg, p2.srv.URL, p3.srv.URL, 1)
	d.reload(cfg3)
	d.waitAnswers(10*time.Second, app, b.IP)
	if p3.reads.Load() == 0 {
		t.Fatal("the 0.1 peer was never read")
	}
	if ok := d.metric(`gslb_quorum_peer_reads_total{result="ok"}`); ok == 0 {
		t.Fatal("no successful peer read counted")
	}

	// A peer whose proof does not match the shared token is refused and
	// abstains, so a man-in-the-middle cannot cast its vote.
	p1.forged.Store(true)
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)
	if !strings.Contains(d.logs.String(), "admin token is not the one of this node") {
		t.Fatal("forged vote proof was not logged")
	}
	p1.forged.Store(false)
	d.waitAnswers(5*time.Second, app, b.IP)
}

// TestQuorumSlowPeers: peers that hang (each read waits out the 500 ms
// client timeout) do not slow the reads of the others. Every peer is read
// in the same round, at once, so a round takes the slowest read, not their
// sum: with three hanging peers, read one after another, a round would take
// 1.5 s and the answering peer would be read about every 1.5 s instead of
// every second. Eight seconds is long enough that those two cadences
// cannot be confused by one missed tick.
func TestQuorumSlowPeers(t *testing.T) {
	a := newBackend(t, "127.0.0.88")
	fast := newPeer(t, a.IP)
	var hangs []string
	for range 3 {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		}))
		t.Cleanup(srv.Close)
		hangs = append(hangs, srv.URL)
	}
	cfg := zone + fastCheck + fmt.Sprintf(`health: {peers: [%q, %q, %q, %q]}
domains:
  - name: slow.gslb.test
    check: web
    backends: [%s]
`, hangs[0], hangs[1], hangs[2], fast.srv.URL, a.yaml(""))
	d := startDaemon(t, cfg)
	d.waitAnswers(5*time.Second, func() *dns.Msg { return q("slow.gslb.test", dns.TypeA) }, a.IP)

	start := fast.reads.Load()
	time.Sleep(8 * time.Second)
	n := fast.reads.Load() - start
	t.Logf("the answering peer was read %d times in 8 s, next to 3 hanging ones", n)
	if n < 6 {
		t.Fatalf("the answering peer was read %d times in 8 s: the hanging peers hold up the round", n)
	}
}

// TestQuorumSameAddrTwoPorts: one IP on two ports is two probes. Peers that
// vote one port down withdraw that name only. Keyed by IP, the two probes
// would share one vote and both names would move together.
func TestQuorumSameAddrTwoPorts(t *testing.T) {
	web, api := newBackend(t, "127.0.0.90"), newBackend(t, "127.0.0.90")
	webKey := fmt.Sprintf("%s:%d", web.IP, web.Port)
	apiKey := fmt.Sprintf("%s:%d", api.IP, api.Port)
	p1, p2 := newPeer(t, webKey, apiKey), newPeer(t, webKey, apiKey)
	cfg := zone + fastCheck + fmt.Sprintf(`health: {peers: [%q, %q]}
domains:
  - name: web.gslb.test
    check: web
    on_all_down: servfail
    backends: [%s]
  - name: api.gslb.test
    check: web
    on_all_down: servfail
    backends: [%s]
`, p1.srv.URL, p2.srv.URL, web.yaml(""), api.yaml(""))
	d := startDaemon(t, cfg)
	webQ := func() *dns.Msg { return q("web.gslb.test", dns.TypeA) }
	apiQ := func() *dns.Msg { return q("api.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, webQ, web.IP)
	d.waitAnswers(5*time.Second, apiQ, api.IP)

	p1.down.Store(webKey)
	p2.down.Store(webKey)
	d.waitAnswers(5*time.Second, webQ) // withdrawn: SERVFAIL, no address
	d.waitAnswers(time.Second, apiQ, api.IP)

	resp, err := http.Get("http://" + d.Admin + "/api/v1/votes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var votes map[string]bool
	if err := json.NewDecoder(resp.Body).Decode(&votes); err != nil {
		t.Fatal(err)
	}
	if _, ok := votes[webKey]; !ok {
		t.Fatalf("votes lack %s: %v", webKey, votes)
	}
	if _, ok := votes[apiKey]; !ok {
		t.Fatalf("votes lack %s: %v", apiKey, votes)
	}
	if _, ok := votes[web.IP]; ok {
		t.Fatalf("votes still keyed by IP alone: %v", votes)
	}
}
