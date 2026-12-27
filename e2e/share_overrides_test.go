package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestSharedOverrides runs three nodes in a chain, A - B - C, so A and C only
// hear of each other through B. What an operator does on one holds on all, a
// node that was away has it before its first answer, and somebody who answers
// in a peer's place without the token changes nothing.
func TestSharedOverrides(t *testing.T) {
	x, y := newBackend(t, "127.0.13.1"), newBackend(t, "127.0.13.2")
	var dnsAddr, admin [3]string
	for i := range 3 {
		dnsAddr[i] = fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
		admin[i] = fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	}
	start := func(i int, peers ...string) *daemon {
		t.Helper()
		return startDaemonAt(t, zone+fastCheck+fmt.Sprintf("health: {share_overrides: true, peers: [\"http://%s\"]}\n", strings.Join(peers, `", "http://`))+
			`domains:
  - {name: app.gslb.test, check: web, max_answers: 2, backends: [`+x.yaml("")+", "+y.yaml("")+"]}\n", dnsAddr[i], admin[i])
	}
	a, c := start(0, admin[1]), start(2, admin[1])
	b := start(1, admin[0], admin[2])
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	all := func(want ...string) {
		t.Helper()
		for _, d := range []*daemon{a, b, c} {
			d.waitAnswers(6*time.Second, app, want...)
		}
	}
	set := func(d *daemon, state string) {
		t.Helper()
		if code, body := d.pin(x.IP, state); code != http.StatusOK {
			t.Fatalf("pin %s: %d %s", state, code, body)
		}
	}
	all(x.IP, y.IP)
	set(a, "drain")
	all(y.IP)
	if !strings.Contains(c.logs.String(), "override taken over") {
		t.Fatal("no trace of it in the log of the node it reached")
	}

	// B restarts and keeps no file: its first answer already obeys.
	b.stop(5 * time.Second)
	b = start(1, admin[0], admin[2])
	for range 20 {
		if got := addrs(b.query("udp", app())); len(got) != 1 || got[0] != y.IP {
			t.Fatalf("a node that came back answers %v", got)
		}
	}

	// The same over a long way: the peer takes longer than a normal read may.
	b.stop(5 * time.Second)
	far := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Second)
		httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: admin[0]}).ServeHTTP(w, r)
	}))
	defer far.Close()
	b = start(1, strings.TrimPrefix(far.URL, "http://"))
	if got := addrs(b.query("udp", app())); len(got) != 1 || got[0] != y.IP {
		t.Fatalf("a node far from its peer answers %v", got)
	}
	b.stop(5 * time.Second)
	b = start(1, admin[0], admin[2])

	// Taken back on another node than the one it was set on.
	set(c, "auto")
	all(x.IP, y.IP)
	time.Sleep(2500 * time.Millisecond) // more rounds do not bring it back
	all(x.IP, y.IP)
	if b.metric(`gslb_override_peer_reads_total{result="ok"}`) == 0 {
		t.Fatal("no reads counted")
	}

	// An impostor: the right format, and no token.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/shared" {
			http.NotFound(w, r)
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "" || strings.Contains(r.URL.String(), e2eAdminToken) {
			t.Error("the token was sent to a peer")
		}
		w.Header().Set("Gslbd-Proof", strings.Repeat("0", 64))
		_, _ = fmt.Fprintf(w, `{%q: {"state": "drain", "weight": 100, "at": %d}}`, y.IP, time.Now().Add(time.Hour).UnixMicro())
	}))
	defer fake.Close()
	d := startDaemon(t, zone+fastCheck+fmt.Sprintf("health: {share_overrides: true, peers: [%q]}\n", fake.URL)+
		`domains:
  - {name: app.gslb.test, check: web, max_answers: 2, backends: [`+x.yaml("")+", "+y.yaml("")+"]}\n")
	eventually(t, 5*time.Second, "the impostor refused, and said so", func() error {
		if d.metric(`gslb_override_peer_reads_total{result="failed"}`) < 2 || !strings.Contains(d.logs.String(), "admin token is not the one of this node") {
			return fmt.Errorf("not yet")
		}
		return nil
	})
	d.waitAnswers(2*time.Second, app, x.IP, y.IP)

	// A short token could be guessed from the proofs: refused at start.
	cmd := exec.Command(gslbdBin, "-config", d.cfgPath)
	cmd.Env = []string{"GSLBD_ADMIN_TOKEN=short"}
	d.stop(5 * time.Second)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "at least 32 characters") {
		t.Fatalf("started with a short token: %v\n%s", err, out)
	}
	for _, d := range []*daemon{a, b, c} {
		d.stop(5 * time.Second)
	}
}
