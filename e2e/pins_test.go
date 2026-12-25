package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// pin calls PUT /api/v1/pins/<addr>?state=<state> and returns the status code
// and the body.
func (d *daemon) pin(addr, state string) (int, string) {
	d.t.Helper()
	return d.override(addr, "state="+state)
}

// override calls PUT /api/v1/pins/<addr>?<args> with the given header
// name/value pairs ("Host" sets the request's Host) and returns the status
// code and the body.
func (d *daemon) override(addr, args string, header ...string) (int, string) {
	d.t.Helper()
	wasState, wasWeight := "auto", "100"
	if cur, ok := d.pins()[addr]; ok {
		wasState, wasWeight = cur.State, strconv.Itoa(cur.Weight)
	}
	if args != "" {
		args += "&"
	}
	req, err := http.NewRequest(http.MethodPut, "http://"+d.Admin+"/api/v1/pins/"+addr+"?"+args+"was_state="+wasState+"&was_weight="+wasWeight, nil)
	if err != nil {
		d.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e2eAdminToken)
	for i := 0; i+1 < len(header); i += 2 {
		if header[i] == "Host" {
			req.Host = header[i+1]
		} else {
			req.Header.Set(header[i], header[i+1])
		}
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
	if code, body := d.pin(a.IP, "drain"); code != http.StatusOK || !strings.Contains(body, `"`+a.IP+`": {`) || !strings.Contains(body, `"state": "drain"`) {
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

// TestBackendOverrides covers the rest of the write API through the real
// binary: a weight override and its effect on the answer split, a down pin
// that answers like a real outage (fail-open brings it back, unlike drain),
// the guards against a browser being used to call the API (another site's
// page, a rebound host name), and both surviving a restart in the new file
// format.
func TestBackendOverrides(t *testing.T) {
	a, b := newBackend(t, "127.0.0.64"), newBackend(t, "127.0.0.65")
	file := filepath.Join(t.TempDir(), "pins.json")
	cfg := zone + fastCheck + fmt.Sprintf(`lifecycle: {pins_file: %q}
domains:
  - name: app.gslb.test
    check: web
    max_answers: 1
    backends: [%s, %s]
`, file, a.yaml(""), b.yaml(""))
	d := startDaemon(t, cfg)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)

	// a at 25% of its weight against b at 100%: a answers 1 query in 5.
	if code, body := d.override(a.IP, "weight=25"); code != http.StatusOK || !strings.Contains(body, `"weight": 25`) {
		t.Fatalf("weight: %d %s", code, body)
	}
	const n, p = 2000, 0.2
	got := d.answerSet(n, app)
	if mean, sigma := n*p, math.Sqrt(n*p*(1-p)); math.Abs(float64(got[a.IP])-mean) > 5*sigma {
		t.Fatalf("a at weight 25%%: %d of %d answers, want %.0f +- %.0f", got[a.IP], n, mean, 5*sigma)
	}
	if v := d.metric("gslb_backends_reweighted"); v != 1 {
		t.Fatalf("gslb_backends_reweighted = %v", v)
	}

	// Down takes a out at once, keeps its weight, and shows in the API.
	if code, body := d.override(a.IP, "state=down"); code != http.StatusOK || !strings.Contains(body, `"state": "down"`) || !strings.Contains(body, `"weight": 25`) {
		t.Fatalf("down: %d %s", code, body)
	}
	if got := d.answerSet(50, app); got[a.IP] != 0 {
		t.Fatalf("pinned down, a answered: %v", got)
	}
	if v := d.metric(`gslb_backends_pinned{state="down"}`); v != 1 {
		t.Fatalf("gslb_backends_pinned down = %v", v)
	}
	// b fails for real: everything is down, the domain fails open, and a
	// comes back as it would after a real outage of both.
	b.kill()
	d.waitUp(5*time.Second, false, b.IP)
	if got := d.answerSet(200, app); got[a.IP] == 0 || got[b.IP] == 0 {
		t.Fatalf("failing open, answers = %v: want both", got)
	}

	// Refused, and nothing changes: a foreign Host name from loopback (DNS
	// rebinding), a request a browser marks cross-site, and bad arguments.
	for _, c := range []struct {
		args   string
		header []string
		want   int
	}{
		{"state=auto", []string{"Host", "gslb.attacker.example"}, http.StatusForbidden},
		{"state=auto", []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"state=auto", []string{"Origin", "http://attacker.example"}, http.StatusForbidden},
		{"weight=1001", nil, http.StatusBadRequest},
		{"weight=-1", nil, http.StatusBadRequest},
		{"", nil, http.StatusBadRequest},
	} {
		if code, body := d.override(a.IP, c.args, c.header...); code != c.want {
			t.Errorf("%q %v: %d %s, want %d", c.args, c.header, code, body, c.want)
		}
	}
	// The same request with a Host naming the server by address goes through.
	if code, body := d.override(a.IP, "state=down", "Host", d.Admin); code != http.StatusOK {
		t.Fatalf("Host %s: %d %s", d.Admin, code, body)
	}
	req, err := http.NewRequest(http.MethodPut, "http://"+d.Admin+"/api/v1/pins/"+a.IP+"?state=auto&was_state=down&was_weight=25", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("write without token: %d, want 401", resp.StatusCode)
	}
	req, err = http.NewRequest(http.MethodPut, "http://"+d.Admin+"/api/v1/pins/"+a.IP+"?state=auto&was_state=auto&was_weight=100", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e2eAdminToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale write: %d, want 409", resp.StatusCode)
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk map[string]struct {
		State  string `json:"state"`
		Weight int    `json:"weight"`
	}
	if err := json.Unmarshal(raw, &onDisk); err != nil || len(onDisk) != 1 || onDisk[a.IP].State != "down" || onDisk[a.IP].Weight != 25 {
		t.Fatalf("pins file = %s (%v)", raw, err)
	}

	d.stop(5 * time.Second)
	d2 := startDaemon(t, cfg)
	for _, dom := range d2.status().Domains {
		for _, be := range dom.Backends {
			if be.Addr == a.IP && (be.Pin != "down" || be.WeightPercent != 25) {
				t.Fatalf("after restart, a = pin %q weight %d%%", be.Pin, be.WeightPercent)
			}
		}
	}
}
