package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// metrics returns Chromium's page metrics (Performance.getMetrics): Nodes,
// JSHeapUsedSize in bytes, TaskDuration in seconds of main-thread work.
func (b *browser) metrics() map[string]float64 {
	b.t.Helper()
	var res struct {
		Metrics []struct {
			Name  string
			Value float64
		}
	}
	b.call("Performance.getMetrics", nil, &res)
	m := map[string]float64{}
	for _, x := range res.Metrics {
		m[x.Name] = x.Value
	}
	return m
}

// heap is the JavaScript heap in use after a full collection: what the
// documents the board has been leave behind.
func (b *browser) heap() float64 {
	b.t.Helper()
	b.call("HeapProfiler.collectGarbage", nil, nil)
	return b.metrics()["JSHeapUsedSize"]
}

// typeText types into the focused element as a keyboard would.
func (b *browser) typeText(s string) {
	b.t.Helper()
	b.call("Input.insertText", map[string]any{"text": s}, nil)
}

// TestUILoad battle-tests the page against a large configuration: 2,000
// domains and 10,000 backends (a tenth of them probed, some failing, 440
// overrides), in a real browser against the real binary, while DNS takes
// queries. What it holds:
//   - the board holds one page of backends, so its DOM is bounded by the
//     page, not by the configuration (O(page), not O(backends));
//   - a reload costs bounded main-thread time and leaks no memory;
//   - its summary matches the status API's;
//   - search, the attention filter, paging and an override work at that
//     size, within an operator's patience;
//   - DNS answers every query meanwhile.
func TestUILoad(t *testing.T) {
	const domains, per = 2000, 5
	// One HTTP server for every probed backend: it listens on all of
	// 127.0.0.0/8. The last backend of each probed domain gets a port with
	// nothing behind it, so it fails.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	live := ln.Addr().(*net.TCPAddr).Port
	dead := freePort(t, "127.0.0.1")

	var cfg strings.Builder
	cfg.WriteString(zone)
	cfg.WriteString("checks: {web: {type: http, path: /health, interval: 5s, timeout: 1s, rise: 1, fall: 1}}\n")
	pins := map[string]any{}
	pinsFile := filepath.Join(t.TempDir(), "pins.json")
	fmt.Fprintf(&cfg, "lifecycle: {pins_file: %q}\ndomains:\n", pinsFile)
	addr := func(d, i int) string {
		if d%10 == 0 { // probed, on loopback
			return fmt.Sprintf("127.%d.%d.%d", 2+i, d/256, d%256)
		}
		if i == 4 && d%3 == 0 {
			return fmt.Sprintf("2001:db8::%x:%x", d, i)
		}
		return fmt.Sprintf("10.%d.%d.%d", d/256, d%256, 1+i)
	}
	for d := range domains {
		fmt.Fprintf(&cfg, "  - name: svc%04d.gslb.test\n", d)
		if d%10 == 0 {
			cfg.WriteString("    check: web\n")
		}
		cfg.WriteString("    backends:\n")
		for i := range per {
			a := addr(d, i)
			port := live
			if i == per-1 {
				port = dead
			}
			fmt.Fprintf(&cfg, "      - {addr: %q, port: %d, priority: %d, weight: %d}\n", a, port, i/3, 1+i)
			switch {
			case i == 0 && d%7 == 1:
				pins[a] = "drain"
			case i == 1 && d%13 == 2:
				pins[a] = map[string]any{"state": "auto", "weight": 50}
			}
		}
	}
	raw, _ := json.Marshal(pins)
	if err := os.WriteFile(pinsFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d domains, %d backends, %d overrides", domains, domains*per, len(pins))
	d := startDaemon(t, cfg.String())

	// Every probe has answered once.
	eventually(t, 60*time.Second, "first probes", func() error {
		for _, dom := range d.status().Domains {
			for _, b := range dom.Backends {
				if b.Checked && (b.Health == nil || !b.Health.Checked) {
					return fmt.Errorf("%s not probed yet", b.Addr)
				}
			}
		}
		return nil
	})

	// One reload of the board at this size, compressed as a browser asks
	// for it and plain. Under the race detector: an upper bound.
	for _, enc := range []string{"gzip", "identity"} {
		var took []time.Duration
		var size int64
		for range 10 {
			req, _ := http.NewRequest(http.MethodGet, "http://"+d.Admin+"/board", nil)
			req.Header.Set("Accept-Encoding", enc)
			start := time.Now()
			resp, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			n, _ := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			took = append(took, time.Since(start))
			size = n
		}
		slices.Sort(took)
		t.Logf("GET /board, %s: %d bytes, median %v, max %v", enc, size, took[len(took)/2], took[len(took)-1])
	}

	// DNS keeps answering while the page works.
	var queries, failures atomic.Int64
	var latMu sync.Mutex
	var lat []time.Duration
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		c := &dns.Client{Timeout: time.Second}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			m := q(fmt.Sprintf("svc%04d.gslb.test", i%domains), dns.TypeA)
			r, rtt, err := c.Exchange(m, d.DNS)
			queries.Add(1)
			if err != nil || r.Rcode != dns.RcodeSuccess {
				failures.Add(1)
				continue
			}
			latMu.Lock()
			lat = append(lat, rtt)
			latMu.Unlock()
		}
	})

	br := newBrowser(t)
	br.call("Performance.enable", nil, nil)
	start := time.Now()
	br.signIn("http://" + d.Admin)
	br.open("http://" + d.Admin + "/?every=2")
	br.waitFor(30*time.Second, boardReady+" && "+rowJS("10.0.4.1"))
	firstRender := time.Since(start)
	br.noScripts()

	// O(page): the DOM holds one page of backends (about 200), not 10,000.
	m := br.metrics()
	rows := string(br.eval(`frames[0].document.querySelectorAll("tbody tr").length`))
	t.Logf("first render %v; %s backend rows, %.0f DOM nodes", firstRender, rows, m["Nodes"])
	if n := m["Nodes"]; n > 20000 {
		t.Errorf("%.0f DOM nodes for one page: the page renders more than it shows", n)
	}
	if firstRender > 15*time.Second {
		t.Errorf("first render took %v", firstRender)
	}

	// The summary matches the status API's.
	st := d.status()
	var total, up, attention int
	over := map[string]bool{}
	for _, dom := range st.Domains {
		flagged := false
		for _, b := range dom.Backends {
			total++
			if b.Up {
				up++
			}
			if b.Pin != "" || b.WeightPercent != 100 {
				over[b.Addr] = true
			}
			if !b.Up || b.Pin != "" || b.WeightPercent != 100 || (b.Checked && b.Health != nil && b.Health.Checked && !b.LocalUp) {
				flagged = true
			}
		}
		if flagged {
			attention++
		}
	}
	if len(over) != len(pins) {
		t.Fatalf("status shows %d overrides, the pins file has %d", len(over), len(pins))
	}
	want := fmt.Sprintf(`"Domains=%d|Backends in rotation=%d of %d|Domains needing attention=%d|Addresses with an override=%d"`, domains, up, total, attention, len(over))
	br.waitFor(15*time.Second, fmt.Sprintf(`[...frames[0].document.querySelectorAll(".kpis div")].map(k => k.querySelector("dt").textContent + "=" + k.querySelector("dd").textContent).join("|") === %s`, want))

	// Reloads: bounded main-thread time each, and memory that does not grow
	// with them (each reload replaces the board's document).
	// E2E_UI_REFRESHES soaks longer; make e2e runs 10 after 5 to warm up.
	refreshes := 10
	if v, err := strconv.Atoi(os.Getenv("E2E_UI_REFRESHES")); err == nil && v > refreshes {
		refreshes = v
	}
	br.reloads(5, 10*time.Second)
	warm, nodes := br.heap(), br.metrics()["Nodes"]
	series := []string{fmt.Sprintf("%.1f", warm/1e6)}
	m0 := br.metrics()
	br.reloads(10, 10*time.Second)
	m1 := br.metrics()
	perReload := func(k string) float64 { return (m1[k] - m0[k]) / 10 * 1000 }
	series = append(series, fmt.Sprintf("%.1f", br.heap()/1e6))
	for done := 10; done < refreshes; done += 10 {
		br.reloads(10, 10*time.Second)
		series = append(series, fmt.Sprintf("%.1f", br.heap()/1e6))
	}
	growth := (br.heap() - warm) / 1e6
	nodeGrowth := br.metrics()["Nodes"] - nodes
	t.Logf("per reload: %.0f ms main thread (layout %.0f, style %.0f, script %.0f); heap after warm-up and every 10 reloads (MB): %s; DOM nodes %+.0f",
		perReload("TaskDuration"), perReload("LayoutDuration"), perReload("RecalcStyleDuration"), perReload("ScriptDuration"), strings.Join(series, " "), nodeGrowth)
	if perReload("TaskDuration") > 400 {
		t.Errorf("a reload costs %.0f ms of main-thread work", perReload("TaskDuration"))
	}
	if growth > 5 {
		t.Errorf("heap grew %.1f MB over %d reloads after warm-up", growth, refreshes)
	}

	// Search 10,000 backends for one address.
	start = time.Now()
	br.eval(`document.querySelector("#q").focus()`)
	br.typeText("10.3.17.")
	br.eval(`document.querySelector("form.find button").click()`)
	br.waitFor(10*time.Second, at("/")+" && "+boardReady+" && "+rowJS("10.3.17.1")+` && frames[0].document.querySelectorAll("section.domain").length === 1`)
	t.Logf("search: %v", time.Since(start))

	// Only the domains that need attention, then page 2 of them.
	start = time.Now()
	br.eval(`document.querySelector("#q").value = ""; document.querySelector("input[name=view][value=attention]").click(); document.querySelector("form.find button").click()`)
	br.waitFor(10*time.Second, at("/")+" && "+boardReady+" && !"+rowJS("10.0.4.1")+` && frames[0].document.body.innerText.includes("Page 1 of")`)
	first := string(br.eval(`frames[0].document.querySelector("section.domain h2").textContent`))
	br.eval(`frames[0].document.querySelector("a[rel=next]").click()`)
	br.waitFor(10*time.Second, at("/")+" && "+boardReady+fmt.Sprintf(` && frames[0].document.querySelector("section.domain h2").textContent !== %s && frames[0].document.body.innerText.includes("Page 2 of")`, first))
	t.Logf("attention filter and next page: %v", time.Since(start))

	// An override from page 2, at this size: the server has it at once and
	// the operator is back on page 2.
	target := strings.Trim(string(br.eval(`frames[0].document.querySelector("section.domain tbody th").textContent.trim()`)), `"`)
	start = time.Now()
	br.eval(`frames[0].document.querySelector("section.domain tbody th a").click()`)
	br.waitFor(10*time.Second, at("/backend/"+target))
	state := "down"
	if d.pins()[target].State == "down" {
		state = "up"
	}
	br.eval(fmt.Sprintf(`document.querySelector("input[name=state][value=%s]").click(); document.querySelector("form.override button").click()`, state))
	br.waitFor(10*time.Second, at("/")+` && document.querySelector(".notice") && location.search.includes("page=2")`)
	if got := d.pins()[target].State; got != state {
		t.Fatalf("override of %s from page 2: %q, want %q", target, got, state)
	}
	t.Logf("override of %s from page 2 applied in %v", target, time.Since(start))
	br.noCSPViolations()
	br.noScripts()

	close(stop)
	wg.Wait()
	latMu.Lock()
	slices.Sort(lat)
	if len(lat) > 0 {
		t.Logf("DNS meanwhile: %d queries, %d failed, p50 %v, p99 %v", queries.Load(), failures.Load(), lat[len(lat)/2], lat[len(lat)*99/100])
	}
	latMu.Unlock()
	if failures.Load() != 0 {
		t.Errorf("%d of %d DNS queries failed while the page worked", failures.Load(), queries.Load())
	}
}
