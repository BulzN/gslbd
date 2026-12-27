// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// report calls PUT /api/v1/reports/<addr>?<args> with the given token.
func (d *daemon) report(addr, args, token string) (int, string) {
	d.t.Helper()
	req, err := http.NewRequest(http.MethodPut, "http://"+d.Admin+"/api/v1/reports/"+addr+"?"+args, nil)
	if err != nil {
		d.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (d *daemon) mustReport(addr, args string) {
	d.t.Helper()
	if code, body := d.report(addr, args, e2eAdminToken); code != http.StatusNoContent {
		d.t.Fatalf("report %s %s: %d %s", addr, args, code, body)
	}
}

func (d *daemon) page(path string) string {
	d.t.Helper()
	resp, err := http.Get("http://" + d.Admin + path)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// TestCapacityReports drives the reports API of the real binary. A backend
// that is about to stop reports 0 and is out of the next answer while its
// probe still passes (a lame duck), a partial report scales its share, a
// domain that fails open still uses it, the report outlives a reload, and it
// ends by itself when its reporter falls silent.
func TestCapacityReports(t *testing.T) {
	a, b := newBackend(t, "127.0.0.66"), newBackend(t, "127.0.0.67")
	cfg := zone + fastCheck + fmt.Sprintf(`domains:
  - name: app.gslb.test
    check: web
    backends: [%s, %s]
`, a.yaml(""), b.yaml(""))
	d := startDaemon(t, cfg)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)

	// Out at once, although the probe passes, and every view says why.
	d.mustReport(a.IP, "capacity=0&ttl=1m")
	if got := d.answerSet(100, app); got[a.IP] != 0 || got[b.IP] != 100 {
		t.Fatalf("reported down, answers = %v", got)
	}
	for _, be := range d.status().Domains[0].Backends {
		if be.Addr == a.IP && (be.Up || !be.LocalUp || be.Capacity != 0) || be.Addr == b.IP && be.Capacity != 100 {
			t.Fatalf("status = %+v", be)
		}
	}
	if v := d.metric(`gslb_backends_reported{state="down"}`); v != 1 {
		t.Fatalf("gslb_backends_reported down = %v", v)
	}
	for _, path := range []string{"/board", "/backend/" + a.IP} {
		if html := d.page(path); !strings.Contains(html, "Reported down") {
			t.Errorf("%s does not say why %s is out:\n%s", path, a.IP, html)
		}
	}
	var listed map[string]struct {
		Capacity int       `json:"capacity"`
		Expires  time.Time `json:"expires"`
	}
	if err := json.Unmarshal([]byte(d.page("/api/v1/reports")), &listed); err != nil || len(listed) != 1 ||
		listed[a.IP].Capacity != 0 || time.Until(listed[a.IP].Expires) < 50*time.Second {
		t.Fatalf("GET reports = %v (%v)", listed, err)
	}

	// Refused, and nothing changes.
	for _, c := range []struct {
		addr, args, token string
		want              int
	}{
		{a.IP, "capacity=100&ttl=1m", "", http.StatusUnauthorized},
		{a.IP, "capacity=100&ttl=1m", "wrong", http.StatusUnauthorized},
		{a.IP, "capacity=101&ttl=1m", e2eAdminToken, http.StatusBadRequest},
		{a.IP, "capacity=-1&ttl=1m", e2eAdminToken, http.StatusBadRequest},
		{a.IP, "capacity=100", e2eAdminToken, http.StatusBadRequest},
		{a.IP, "ttl=1m", e2eAdminToken, http.StatusBadRequest},
		{a.IP, "capacity=100&ttl=10ms", e2eAdminToken, http.StatusBadRequest},
		{a.IP, "capacity=100&ttl=2h", e2eAdminToken, http.StatusBadRequest},
		{"backend-a", "capacity=100&ttl=1m", e2eAdminToken, http.StatusBadRequest},
		{"192.0.2.99", "capacity=0&ttl=1m", e2eAdminToken, http.StatusNotFound},
	} {
		if code, body := d.report(c.addr, c.args, c.token); code != c.want {
			t.Errorf("%s %s: %d %s, want %d", c.addr, c.args, code, body, c.want)
		}
	}

	// A reload keeps it.
	d.reload(cfg + "\n# reloaded\n")
	eventually(t, 5*time.Second, "reload applied", func() error {
		if g := d.status().Generation; g < 2 {
			return fmt.Errorf("generation %d", g)
		}
		return nil
	})
	if got := d.answerSet(100, app); got[a.IP] != 0 {
		t.Fatalf("report lost on reload: %v", got)
	}

	// The other backend fails for real: the domain fails open, and a lame
	// duck that still answers is better than nothing.
	b.setStatus(http.StatusServiceUnavailable)
	d.waitUp(5*time.Second, false, b.IP)
	if got := d.answerSet(200, app); got[a.IP] == 0 {
		t.Fatalf("failing open, answers = %v", got)
	}
	b.setStatus(http.StatusOK)
	d.waitUp(5*time.Second, true, b.IP)

	// At a quarter of its capacity it gets 0.25 / 1.25 of the answers.
	d.mustReport(a.IP, "capacity=25&ttl=1m")
	const n, p = 2000, 0.2
	if got, mean, sigma := d.answerSet(n, app), n*p, math.Sqrt(n*p*(1-p)); math.Abs(float64(got[a.IP])-mean) > 5*sigma {
		t.Fatalf("at 25%%: %d of %d answers, want %.0f +- %.0f", got[a.IP], n, mean, 5*sigma)
	}

	// The reporter dies. Its last word was "down", and it does not stick.
	d.mustReport(a.IP, "capacity=0&ttl=1s")
	if got := d.answerSet(50, app); got[a.IP] != 0 {
		t.Fatalf("reported down again, answers = %v", got)
	}
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)
	logs := d.logs.String()
	for _, want := range []string{"capacity reported", "capacity report expired"} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log has no %q", want)
		}
	}
	if strings.Contains(logs, e2eAdminToken) {
		t.Error("the admin token is in the log")
	}
	d.stop(5 * time.Second)
}

// TestAnswerSetsFollowWeights: with several answers, clients that shuffle
// them spread by how often an address is answered at all, so equal weights
// must be answered equally often wherever they are listed. gslbd used to fill
// an answer with the next backends in the list, and the one after the heavy
// backend was answered 50 times as often as its twins.
func TestAnswerSetsFollowWeights(t *testing.T) {
	d := startDaemon(t, zone+`domains:
  - name: app.gslb.test
    max_answers: 2
    backends: [{addr: 192.0.2.1, weight: 100}, {addr: 192.0.2.2}, {addr: 192.0.2.3}, {addr: 192.0.2.4}]
`)
	const n = 3000
	got := d.answerSet(n, func() *dns.Msg { return q("app.gslb.test", dns.TypeA) })
	if got["192.0.2.1"] != n {
		t.Errorf("weight 100 of 103 is in %d of %d answers, want all", got["192.0.2.1"], n)
	}
	mean, sigma := n/3.0, math.Sqrt(n*(1.0/3)*(2.0/3))
	for _, ip := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		if math.Abs(float64(got[ip])-mean) > 5*sigma {
			t.Errorf("%s, weight 1: in %d of %d answers, want %.0f +- %.0f", ip, got[ip], n, mean, 5*sigma)
		}
	}
	d.stop(5 * time.Second)
}

// TestUDPSizeWithoutCookie: a signed zone answers a forged query with many
// times its size. With max_udp_size_without_cookie the reflection is bounded,
// and a real client still gets everything, over TCP or with its cookie.
func TestUDPSizeWithoutCookie(t *testing.T) {
	var many []string
	for i := range 16 {
		many = append(many, fmt.Sprintf(`{addr: "2001:db8::%x"}`, i+1))
	}
	domains := "domains: [{name: app.gslb.test, max_answers: 16, backends: [" + strings.Join(many, ", ") + "]}]\n"
	open := startDaemon(t, zone+domains)
	d := startDaemon(t, zone+"dns: {max_udp_size_without_cookie: 128}\n"+domains)

	raw := pack(t, ednsQ("app.gslb.test", dns.TypeAAAA))
	was, now := open.raw(t, "udp", raw), d.raw(t, "udp", raw)
	was.Compress, now.Compress = true, true // Len is then the size on the wire
	if was.Truncated || len(was.Answer) != 16 {
		t.Fatalf("without the limit: TC=%v, %d answers", was.Truncated, len(was.Answer))
	}
	if !now.Truncated || len(now.Answer) != 0 || now.Len() > 128 {
		t.Fatalf("with the limit: TC=%v, %d answers, %d bytes", now.Truncated, len(now.Answer), now.Len())
	}
	t.Logf("a %d byte query is answered with %d bytes, %d with the limit", len(raw), was.Len(), now.Len())

	if r := d.raw(t, "tcp", raw); r.Truncated || len(r.Answer) != 16 {
		t.Fatalf("TCP: TC=%v, %d answers", r.Truncated, len(r.Answer))
	}
	m := ednsQ("app.gslb.test", dns.TypeAAAA)
	opt := &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0123456789abcdef"}
	m.IsEdns0().Option = append(m.IsEdns0().Option, opt)
	r := d.raw(t, "udp", pack(t, m))
	if !r.Truncated || len(cookie(r)) != 48 {
		t.Fatalf("client cookie: TC=%v, cookie %q", r.Truncated, cookie(r))
	}
	opt.Cookie = cookie(r)
	if r := d.raw(t, "udp", pack(t, m)); r.Truncated || len(r.Answer) != 16 {
		t.Fatalf("server cookie: TC=%v, %d answers", r.Truncated, len(r.Answer))
	}
	open.stop(5 * time.Second)
	d.stop(5 * time.Second)
}
