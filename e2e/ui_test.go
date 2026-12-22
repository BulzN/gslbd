package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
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
	cmd.Stdout, cmd.Stderr = logOut, logOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = cmdR.Close()
	_ = outW.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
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

// noCSPViolations fails the test if the page met a blocked load.
func (b *browser) noCSPViolations() {
	b.t.Helper()
	if v := string(b.eval("window.cspViolations")); v != "[]" {
		b.t.Fatalf("Content-Security-Policy violations: %s", v)
	}
}

// Page helpers: the row of an address, the dialog, and its controls. They
// find elements by what an operator reads: labels and text.
const uiHelpers = `
window.row = addr => [...document.querySelectorAll("tbody tr")].find(r => r.querySelector("td")?.textContent === addr);
window.dialog = () => document.querySelector("[role=dialog]");
window.press = (root, name) => [...root.querySelectorAll("button")].find(b => b.getAttribute("aria-label") === name || b.textContent.trim() === name).click();
window.choose = state => dialog().querySelector("input[type=radio][value=" + state + "]").click();
`

// TestUI drives the embedded operator page in a real browser against the
// real binary: it renders the status, changes overrides through its dialog
// (and DNS follows), picks up a change made elsewhere by itself, shows a
// write the server refuses instead of swallowing it, and loads nothing its
// Content-Security-Policy blocks.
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

	br := newBrowser(t)
	br.open("http://" + d.Admin + "/")
	br.eval(uiHelpers)
	br.waitFor(10*time.Second, `row("127.0.0.81") && row("127.0.0.82") && row("127.0.0.83")`)
	for _, want := range []string{"app.gslb.test", "static.gslb.test", "Ready"} {
		br.waitFor(5*time.Second, fmt.Sprintf("document.body.innerText.includes(%q)", want))
	}
	br.waitFor(5*time.Second, `row("127.0.0.81").innerText.includes("In rotation") && row("127.0.0.81").innerText.includes("Up")`)
	br.waitFor(5*time.Second, `row("127.0.0.83").innerText.includes("Not checked")`)

	// Drain one backend through the dialog. The server keeps it, DNS stops
	// answering it, and the row says so.
	br.eval(`press(document, "Edit the override of 127.0.0.81")`)
	br.waitFor(5*time.Second, `dialog() && dialog().innerText.includes("app.gslb.test")`)
	br.eval(`choose("drain"); press(dialog(), "Apply override")`)
	br.waitFor(5*time.Second, `!dialog()`)
	if got := d.pins()["127.0.0.81"]; got.State != "drain" || got.Weight != 100 {
		t.Fatalf("after drain in the page, override = %+v", got)
	}
	if got := d.answerSet(50, app); len(got) != 1 || got[b.IP] != 50 {
		t.Fatalf("after drain in the page, answers = %v, want only %s", got, b.IP)
	}
	br.waitFor(5*time.Second, `row("127.0.0.81").innerText.includes("Drain") && row("127.0.0.81").innerText.includes("Out of rotation")`)

	// Halve the other one's weight with the stepper (step 10%).
	br.eval(`press(document, "Edit the override of 127.0.0.82")`)
	br.waitFor(5*time.Second, `dialog()`)
	br.eval(`for (let i = 0; i < 5; i++) press(dialog(), "Decrease Weight")`)
	br.waitFor(5*time.Second, `dialog().querySelector("[role=spinbutton]").getAttribute("aria-valuenow") === "50"`)
	br.eval(`press(dialog(), "Apply override")`)
	br.waitFor(5*time.Second, `!dialog()`)
	if got := d.pins()["127.0.0.82"]; got.State != "auto" || got.Weight != 50 {
		t.Fatalf("after the weight change in the page, override = %+v", got)
	}
	br.waitFor(5*time.Second, `row("127.0.0.82").innerText.includes("Weight 50%")`)

	// A change made elsewhere (curl, another operator) reaches the open page
	// by itself.
	if code, body := d.pin("127.0.0.83", "down"); code != http.StatusOK {
		t.Fatalf("pin: %d %s", code, body)
	}
	br.waitFor(5*time.Second, `row("127.0.0.83").innerText.includes("Force down")`)
	br.noCSPViolations()

	// The same page under a name that is not an IP address or "localhost"
	// (DNS rebinding) may read but not write, and says why in the dialog.
	_, port, _ := net.SplitHostPort(d.Admin)
	br.open("http://gslb.localhost:" + port + "/")
	br.eval(uiHelpers)
	br.waitFor(10*time.Second, `row("127.0.0.81")`)
	br.eval(`press(document, "Edit the override of 127.0.0.81")`)
	br.waitFor(5*time.Second, `dialog()`)
	br.eval(`choose("auto"); press(dialog(), "Apply override")`)
	br.waitFor(5*time.Second, `dialog() && dialog().innerText.includes("The override was not applied") && dialog().innerText.includes("Host header")`)
	if got := d.pins()["127.0.0.81"]; got.State != "drain" {
		t.Fatalf("a refused write changed the override: %+v", got)
	}
	br.noCSPViolations()

	// The page's own headers.
	resp, err := http.Get("http://" + d.Admin + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("Content-Security-Policy = %q", csp)
	}
	if n, _ := strconv.Atoi(resp.Header.Get("Content-Length")); resp.StatusCode != http.StatusOK || n == 0 {
		t.Fatalf("GET / = %d, %d bytes", resp.StatusCode, n)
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
