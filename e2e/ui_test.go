package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// browser is a headless Chromium driven over the DevTools protocol on a
// pipe (--remote-debugging-pipe): JSON messages ending in a NUL byte on
// file descriptors 3 and 4, so no WebSocket and no client library.
type browser struct {
	t       *testing.T
	in      *os.File      // Chromium reads commands here (its fd 3)
	out     *os.File      // and writes replies and events here (its fd 4)
	r       *bufio.Reader // over out
	id      int
	session string
}

// newBrowser starts Chromium with one blank page, or skips the test when
// there is none (the image of make e2e has one).
func newBrowser(t *testing.T) *browser {
	t.Helper()
	var bin string
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		t.Skip("no Chromium on PATH (make e2e runs the suite in an image that has one)")
	}
	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	logs := logFile{t.TempDir() + "/chromium.log"}
	logOut, err := os.Create(logs.path)
	if err != nil {
		t.Fatal(err)
	}
	defer logOut.Close()
	// --no-sandbox: the suite runs as root in a container, where Chromium's
	// sandbox cannot start. --disable-dev-shm-usage: Docker's /dev/shm is
	// 64 MiB.
	cmd := exec.Command(bin, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
		"--no-first-run", "--user-data-dir="+t.TempDir(), "--remote-debugging-pipe", "about:blank")
	cmd.ExtraFiles = []*os.File{cmdR, outW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // its renderers die with it
	cmd.Stdout, cmd.Stderr = logOut, logOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = cmdR.Close()
	_ = outW.Close()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		_ = cmdW.Close()
		_ = outR.Close()
		if out := logs.String(); t.Failed() {
			t.Logf("chromium output, the end:\n%s", out[max(0, len(out)-4096):])
		}
	})
	b := &browser{t: t, in: cmdW, out: outR, r: bufio.NewReader(outR)}
	var target struct{ TargetID string }
	b.call("Target.createTarget", map[string]any{"url": "about:blank"}, &target)
	var attached struct{ SessionID string }
	b.call("Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached)
	b.session = attached.SessionID
	b.call("Page.enable", nil, nil)
	// Every page the test opens records the Content-Security-Policy
	// violations it meets.
	b.call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `window.cspViolations = [];
document.addEventListener("securitypolicyviolation", e => window.cspViolations.push(e.violatedDirective + " " + e.blockedURI));`}, nil)
	return b
}

// call sends one command and decodes its result into v (when not nil).
// Events that arrive in between are skipped.
func (b *browser) call(method string, params, v any) {
	b.t.Helper()
	b.id++
	msg := map[string]any{"id": b.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if b.session != "" {
		msg["sessionId"] = b.session
	}
	data, err := json.Marshal(msg)
	if err != nil {
		b.t.Fatal(err)
	}
	if _, err := b.in.Write(append(data, 0)); err != nil {
		b.t.Fatalf("%s: %v", method, err)
	}
	_ = b.out.SetReadDeadline(time.Now().Add(15 * time.Second))
	for {
		line, err := b.r.ReadBytes(0)
		if err != nil {
			b.t.Fatalf("%s: %v", method, err)
		}
		var reply struct {
			ID     int
			Result json.RawMessage
			Error  *struct{ Message string }
		}
		if err := json.Unmarshal(line[:len(line)-1], &reply); err != nil {
			b.t.Fatalf("%s: %v", method, err)
		}
		if reply.ID != b.id {
			continue
		}
		if reply.Error != nil {
			b.t.Fatalf("%s: %s", method, reply.Error.Message)
		}
		if v != nil {
			if err := json.Unmarshal(reply.Result, v); err != nil {
				b.t.Fatalf("%s: %v", method, err)
			}
		}
		return
	}
}

// eval runs JavaScript in the page (awaiting a promise) and returns its
// value as JSON. A thrown exception fails the test.
func (b *browser) eval(js string) json.RawMessage {
	b.t.Helper()
	var res struct {
		Result struct {
			Value json.RawMessage
		}
		ExceptionDetails *struct {
			Text      string
			Exception struct{ Description string }
		}
	}
	b.call("Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true, "awaitPromise": true}, &res)
	if e := res.ExceptionDetails; e != nil {
		b.t.Fatalf("%s: %s %s", js, e.Text, e.Exception.Description)
	}
	return res.Result.Value
}

// waitFor polls a JavaScript condition until it is true.
func (b *browser) waitFor(timeout time.Duration, cond string) {
	b.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if string(b.eval("Boolean("+cond+")")) == "true" {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("after %v, still false: %s\npage text: %s", timeout, cond, b.eval("document.body.innerText"))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (b *browser) open(url string) {
	b.t.Helper()
	b.call("Page.navigate", map[string]any{"url": url}, nil)
	b.waitFor(10*time.Second, `document.readyState === "complete"`)
}

// signIn posts the shared admin token so later form writes carry the cookie.
func (b *browser) signIn(base string) {
	b.t.Helper()
	b.open(base + "/login")
	b.eval(`document.querySelector("#token").value = ` + fmt.Sprintf("%q", e2eAdminToken) + `; document.querySelector("form.override button").click()`)
	b.waitFor(5*time.Second, `location.pathname === "/"`)
}

// noCSPViolations fails the test if the page met a blocked load.
func (b *browser) noCSPViolations() {
	b.t.Helper()
	if v := string(b.eval("window.cspViolations")); v != "[]" {
		b.t.Fatalf("Content-Security-Policy violations: %s", v)
	}
}

// Page helpers, as JavaScript expressions the test evaluates (the page has
// none of its own). The board is the frame of the shell; elements are found
// by what an operator reads.

// rowJS is the board's row of an address.
func rowJS(addr string) string {
	return fmt.Sprintf(`[...(frames[0]?.document.querySelectorAll("tbody tr") ?? [])].find(r => r.querySelector("th")?.textContent.trim() === %q)`, addr)
}

// boardJS is the text of the board.
const boardJS = `(frames[0]?.document?.body?.innerText ?? "")`

// boardReady is true once the frame holds a board that has loaded.
const boardReady = `frames[0]?.location.pathname === "/board" && frames[0].document.readyState === "complete"`

// at is true once the top page is path and has loaded.
func at(path string) string {
	return fmt.Sprintf(`location.pathname === %q && document.readyState === "complete"`, path)
}

// noScripts fails the test if the shell, its board or the page open holds
// any script element.
func (b *browser) noScripts() {
	b.t.Helper()
	if n := string(b.eval(`document.scripts.length + (frames[0]?.document.scripts.length ?? 0)`)); n != "0" {
		b.t.Fatalf("the page holds %s script elements", n)
	}
}

// reloads waits until the board has reloaded itself n times.
func (b *browser) reloads(n int, timeout time.Duration) {
	b.t.Helper()
	for range n {
		// Compared in the page: the JSON of a float need not spell it as
		// JavaScript does.
		b.eval(`window.lastBoard = frames[0].performance.timeOrigin`)
		b.waitFor(timeout, boardReady+` && frames[0].performance.timeOrigin !== window.lastBoard`)
	}
}

// TestUI drives the operator page in a real browser against the real
// binary. The page has no JavaScript: links, forms and a board that reloads
// itself. It shows the status, changes overrides through the form of an
// address (and DNS follows), picks up a change made elsewhere by itself,
// keeps what the operator types across reloads, refuses to overwrite a
// change made in between, explains a write the server refuses, and loads
// nothing its Content-Security-Policy blocks.
func TestUI(t *testing.T) {
	a, b := newBackend(t, "127.0.0.81"), newBackend(t, "127.0.0.82")
	cfg := zone + fastCheck + fmt.Sprintf(`domains:
  - name: app.gslb.test
    check: web
    max_answers: 4
    backends: [%s, %s]
  - name: static.gslb.test
    backends: [{addr: 127.0.0.83}]
`, a.yaml(""), b.yaml(""))
	d := startDaemon(t, cfg)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, a.IP, b.IP)
	base := "http://" + d.Admin

	br := newBrowser(t)
	br.signIn(base)
	br.open(base + "/?every=2")
	br.waitFor(10*time.Second, boardReady+" && "+rowJS("127.0.0.81")+" && "+rowJS("127.0.0.83"))
	for _, want := range []string{"app.gslb.test", "static.gslb.test", "Backends in rotation"} {
		br.waitFor(5*time.Second, fmt.Sprintf("%s.includes(%q)", boardJS, want))
	}
	br.waitFor(5*time.Second, rowJS("127.0.0.81")+`.innerText.includes("In rotation") && `+rowJS("127.0.0.81")+`.innerText.includes("Up")`)
	br.waitFor(5*time.Second, rowJS("127.0.0.83")+`.innerText.includes("Not checked")`)
	br.noScripts()

	// Drain one backend through its form. The server keeps it, DNS stops
	// answering it, and the board says so.
	br.eval(rowJS("127.0.0.81") + `.querySelector("a").click()`)
	br.waitFor(5*time.Second, at("/backend/127.0.0.81")+` && document.body.innerText.includes("app.gslb.test")`)
	br.noScripts()
	br.eval(`document.querySelector("input[name=state][value=drain]").click(); document.querySelector("form.override button").click()`)
	br.waitFor(5*time.Second, at("/")+` && document.querySelector(".notice")?.textContent === "Override of 127.0.0.81 applied. It is now drain."`)
	if !strings.Contains(string(br.eval(`location.search`)), "every=2") {
		t.Fatalf("the form did not return to the view it came from: %s", br.eval(`location.search`))
	}
	if got := d.pins()["127.0.0.81"]; got.State != "drain" || got.Weight != 100 {
		t.Fatalf("after drain in the page, override = %+v", got)
	}
	if got := d.answerSet(50, app); len(got) != 1 || got[b.IP] != 50 {
		t.Fatalf("after drain in the page, answers = %v, want only %s", got, b.IP)
	}
	br.waitFor(5*time.Second, boardReady+" && "+rowJS("127.0.0.81")+`.innerText.includes("Drain") && `+rowJS("127.0.0.81")+`.innerText.includes("Out of rotation")`)

	// Halve the other one's weight.
	br.open(base + "/backend/127.0.0.82?every=2")
	br.eval(`document.querySelector("#weight").value = "50"; document.querySelector("form.override button").click()`)
	br.waitFor(5*time.Second, at("/")+` && document.querySelector(".notice")?.textContent === "Override of 127.0.0.82 applied. It is now weight 50%."`)
	if got := d.pins()["127.0.0.82"]; got.State != "auto" || got.Weight != 50 {
		t.Fatalf("after the weight change in the page, override = %+v", got)
	}
	br.waitFor(5*time.Second, boardReady+" && "+rowJS("127.0.0.82")+`.innerText.includes("Weight 50%")`)

	// A change made elsewhere (curl, another operator) reaches the open page
	// by itself, while what the operator is typing in the search box stays.
	br.eval(`document.querySelector("#q").focus()`)
	br.typeText("app")
	if code, body := d.pin("127.0.0.83", "down"); code != http.StatusOK {
		t.Fatalf("pin: %d %s", code, body)
	}
	br.waitFor(10*time.Second, boardReady+" && "+rowJS("127.0.0.83")+`?.innerText.includes("Force down")`)
	br.reloads(2, 10*time.Second)
	if got := string(br.eval(`document.querySelector("#q").value + "|" + document.activeElement.id`)); got != `"app|q"` {
		t.Fatalf("after reloads of the board, the search box holds %s", got)
	}
	br.eval(`document.querySelector("form.find button").click()`)
	br.waitFor(5*time.Second, at("/")+" && "+boardReady+" && "+rowJS("127.0.0.81")+" && !"+rowJS("127.0.0.83"))

	// Pausing stops the reloads.
	br.eval(`[...document.querySelectorAll("a")].find(a => a.textContent === "Pause updates").click()`)
	br.waitFor(5*time.Second, at("/")+" && "+boardReady+` && document.body.innerText.includes("Updates paused") && !frames[0].document.querySelector("meta[http-equiv=refresh]")`)

	// Someone changes the weight while the form of that address is open: the
	// form refuses to overwrite it and shows what it is now.
	br.open(base + "/backend/127.0.0.82")
	if code, body := d.override("127.0.0.82", "weight=70"); code != http.StatusOK {
		t.Fatalf("weight: %d %s", code, body)
	}
	br.eval(`document.querySelector("#weight").value = "30"; document.querySelector("form.override button").click()`)
	br.waitFor(5*time.Second, `document.readyState === "complete" && document.querySelector("[role=alert]")?.textContent.includes("someone changed this override while the page was open. It is now weight 70%.")`)
	if got := d.pins()["127.0.0.82"]; got.Weight != 70 {
		t.Fatalf("the form overwrote a change made in between: %+v", got)
	}
	br.noCSPViolations()

	// The same page under a name that is not an IP address or "localhost"
	// (DNS rebinding) may read but not write, and says why.
	_, port, _ := net.SplitHostPort(d.Admin)
	br.open("http://gslb.localhost:" + port + "/backend/127.0.0.81")
	br.eval(`document.querySelector("input[name=state][value=auto]").click(); document.querySelector("form.override button").click()`)
	br.waitFor(5*time.Second, `document.readyState === "complete" && document.querySelector("[role=alert]")?.textContent.includes("Not applied: changes need a Host header")`)
	if got := d.pins()["127.0.0.81"]; got.State != "drain" {
		t.Fatalf("a refused write changed the override: %+v", got)
	}
	br.noCSPViolations()

	// The page's own headers.
	resp, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "script-src") {
		t.Fatalf("Content-Security-Policy = %q", csp)
	}
	if resp.StatusCode != http.StatusOK || len(page) == 0 || bytes.Contains(page, []byte("<script")) {
		t.Fatalf("GET / = %d, %d bytes", resp.StatusCode, len(page))
	}
}

// pins returns GET /api/v1/pins: the override of each address.
func (d *daemon) pins() map[string]struct {
	State  string
	Weight int
} {
	d.t.Helper()
	resp, err := http.Get("http://" + d.Admin + "/api/v1/pins")
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	var v map[string]struct {
		State  string
		Weight int
	}
	if err := jsonDecode(resp.Body, &v); err != nil {
		d.t.Fatal(err)
	}
	return v
}
