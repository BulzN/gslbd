package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// pin calls PUT /api/v1/pins/<addr>?state=<state> and returns the status code
// and the body.
func (d *daemon) pin(addr, state string) (int, string) {
	d.t.Helper()
	req, err := http.NewRequest(http.MethodPut, "http://"+d.Admin+"/api/v1/pins/"+addr+"?state="+state, nil)
	if err != nil {
		d.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// TestBackendPins covers the operator's override of a backend at run time,
// through the real admin API: drain, up, auto, bad requests, the effect on
// answers at once (no probe has to notice), fail-open not undoing a drain,
// and the pins surviving a reload and a restart.
func TestBackendPins(t *testing.T) {
	a, b := newBackend(t, "127.0.0.61"), newBackend(t, "127.0.0.62")
	solo := newBackend(t, "127.0.0.63")
	file := filepath.Join(t.TempDir(), "pins.json")
	cfg := zone + fastCheck + fmt.Sprintf(`lifecycle: {pins_file: %q}
domains:
  - name: app.gslb.test
    check: web
    max_answers: 4
    backends: [%s, %s]
  - name: solo.gslb.test
    check: web
    on_all_down: servfail
    backends: [%s]
`, file, a.yaml(""), b.yaml(""), solo.yaml(""))
	d := startDaemon(t, cfg)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	soloQ := func() *dns.Msg { return q("solo.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)

	// Drain takes effect on the next query, with no probe in between.
	if code, body := d.pin(a.IP, "drain"); code != http.StatusOK || !strings.Contains(body, `"`+a.IP+`": "drain"`) {
		t.Fatalf("drain: %d %s", code, body)
	}
	if got := d.answerSet(100, app); len(got) != 1 || got[b.IP] != 100 {
		t.Fatalf("after drain, answers = %v, want only %s", got, b.IP)
	}
	if v := d.metric(`gslb_backends_pinned{state="drain"}`); v != 1 {
		t.Fatalf("gslb_backends_pinned drain = %v", v)
	}
	var pinned string
	for _, dom := range d.status().Domains {
		for _, be := range dom.Backends {
			if be.Addr == a.IP {
				pinned = be.Pin
			}
		}
	}
	if pinned != "drain" {
		t.Fatalf("status API pin = %q", pinned)
	}

	// Everything the probes see goes down: the domain fails open, and the
	// drained backend still must not come back.
	b.kill()
	d.waitUp(5*time.Second, false, b.IP)
	for range 3 {
		if got := d.answerSet(60, app); got[a.IP] != 0 || got[b.IP] == 0 {
			t.Fatalf("failing open, answers = %v: want %s only", got, b.IP)
		}
	}

	// Pin up: answered although the probe fails. Auto returns to the probe.
	solo.kill()
	d.waitUp(5*time.Second, false, solo.IP)
	if r := d.query("udp", soloQ()); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("dead solo backend: rcode %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
	}
	if code, body := d.pin(solo.IP, "up"); code != http.StatusOK {
		t.Fatalf("pin up: %d %s", code, body)
	}
	if got := addrs(d.query("udp", soloQ())); len(got) != 1 || got[0] != solo.IP {
		t.Fatalf("pinned up, answers = %v", got)
	}
	if code, _ := d.pin(solo.IP, "auto"); code != http.StatusOK {
		t.Fatal("pin auto failed")
	}
	if r := d.query("udp", soloQ()); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("pin auto: rcode %s, want SERVFAIL again", dns.RcodeToString[r.Rcode])
	}

	// Bad requests change nothing.
	if code, _ := d.pin(a.IP, "maint"); code != http.StatusBadRequest {
		t.Errorf("unknown state: %d, want 400", code)
	}
	if code, _ := d.pin("not-an-address", "drain"); code != http.StatusBadRequest {
		t.Errorf("bad address: %d, want 400", code)
	}
	if code, _ := d.pin("192.0.2.99", "drain"); code != http.StatusNotFound {
		t.Errorf("unlisted address: %d, want 404", code)
	}

	// The file holds exactly the drain, and survives a reload and a restart.
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk map[string]string
	if err := json.Unmarshal(raw, &onDisk); err != nil || len(onDisk) != 1 || onDisk[a.IP] != "drain" {
		t.Fatalf("pins file = %s (%v)", raw, err)
	}
	d.reload(cfg + "\n# reloaded\n")
	eventually(t, 5*time.Second, "reload applied", func() error {
		if d.status().Generation < 2 {
			return fmt.Errorf("generation %d", d.status().Generation)
		}
		return nil
	})
	if got := d.answerSet(100, app); got[a.IP] != 0 {
		t.Fatalf("drain lost on reload: %v", got)
	}
	d.stop(5 * time.Second)

	a2 := startDaemon(t, cfg)
	if got := a2.answerSet(100, app); got[a.IP] != 0 || got[b.IP] == 0 {
		t.Fatalf("drain lost on restart: %v", got)
	}
	// Undrain through the API: the restarted daemon answers a again, which
	// is the only backend left alive.
	if code, _ := a2.pin(a.IP, "auto"); code != http.StatusOK {
		t.Fatal("undrain failed")
	}
	a2.waitAnswers(5*time.Second, app, a.IP)
}
