package admin

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/BulzN/gslbd/internal/state"
)

// handlerAttr is an inline event handler, such as onclick="...".
var handlerAttr = regexp.MustCompile(`\son[a-z]+\s*=`)

// TestPageHeaders: every page is served under the policy that forbids
// scripts and holds none, live pages are never cached, the stylesheet is
// cached for good only under its own content tag, and nothing of the old
// page's files is served.
func TestPageHeaders(t *testing.T) {
	h := handler(t, snapshot(t, 3, 2, nil), nil, nil)
	for _, path := range []string{"/", "/board", "/board?page=9&q=d0&view=attention", "/backend/10.0.0.1"} {
		rec := get(h, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != pagePolicy {
			t.Fatalf("GET %s: Content-Security-Policy = %q", path, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("GET %s: Cache-Control = %q", path, got)
		}
		body := strings.ToLower(rec.Body.String())
		if strings.Contains(body, "<script") || strings.Contains(body, "javascript:") || handlerAttr.MatchString(body) {
			t.Fatalf("GET %s holds script", path)
		}
		if !strings.Contains(body, `href="`+cssURL+`"`) {
			t.Fatalf("GET %s does not link %s", path, cssURL)
		}
	}
	if strings.Contains(pagePolicy, "script-src") || !strings.HasPrefix(pagePolicy, "default-src 'none'") {
		t.Fatalf("policy %q leaves a way for scripts", pagePolicy)
	}
	rec := get(h, cssURL)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("GET %s = %d %q %q", cssURL, rec.Code, rec.Header().Get("Cache-Control"), rec.Header().Get("Content-Type"))
	}
	if rec := get(h, "/page.css?v=old"); strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatal("a stylesheet under another tag is cached for good")
	}
	for _, path := range []string{"/backend/10.9.9.9", "/backend/nope", "/assets/index.js", "/licenses.txt", "/index.html"} {
		if rec := get(h, path); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, rec.Code)
		}
	}
}

// TestBoard: the summary covers the whole configuration, the filter finds
// domains by name and by address, "needs attention" keeps what is out of
// rotation, failing or overridden, pages hold about rowBudget backends
// without splitting a domain, and what the operator typed is escaped.
func TestBoard(t *testing.T) {
	pins, _ := state.OpenPins("")
	h := handler(t, snapshot(t, 600, 2, pins), pins, nil)
	body := func(path string) string {
		t.Helper()
		rec := get(h, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	has := func(s string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Fatalf("page lacks %q:\n%s", w, s[:min(len(s), 3000)])
			}
		}
	}
	lacks := func(s string, bad ...string) {
		t.Helper()
		for _, b := range bad {
			if strings.Contains(s, b) {
				t.Fatalf("page has %q", b)
			}
		}
	}

	// 1,200 backends, two per domain: pages of 100 domains.
	p1 := body("/board")
	has(p1, "<dd>600</dd>", "<dd>1200 <span", ">d00000.gslb.test<", ">d00099.gslb.test<", "Page 1 of 6", `href="/?page=2"`, `http-equiv="refresh" content="5"`)
	lacks(p1, ">d00100.gslb.test<", `rel="prev"`)
	last := body("/board?page=99")
	has(last, "Page 6 of 6", ">d00599.gslb.test<", `href="/?page=5"`)
	lacks(last, `rel="next"`)
	if paused := body("/board?live=0"); strings.Contains(paused, "http-equiv") || !strings.Contains(paused, "Updates are paused") {
		t.Fatal("a paused board still reloads itself")
	}

	has(body("/board?q=D00042"), ">d00042.gslb.test<", `href="/backend/10.0.42.1?q=D00042"`)
	byAddr := body("/board?q=10.1.44.2") // domain 300: 10.1.44.x
	has(byAddr, ">d00300.gslb.test<")
	lacks(byAddr, ">d00000.gslb.test<")
	has(body("/board?q=nothing"), "No domain or address matches “nothing”", `href="/"`)

	if err := pins.Set(mustAddr(t, "10.0.7.1"), state.PinDrain); err != nil {
		t.Fatal(err)
	}
	attention := body("/board?view=attention")
	has(attention, ">d00007.gslb.test<", "1 of 2 in rotation", "Drain", "Out of rotation", `class="attn"`)
	lacks(attention, ">d00008.gslb.test<")
	has(body("/board"), `<div class="warn"><dt>Domains needing attention</dt><dd>1</dd>`, "<dt>Addresses with an override</dt><dd>1</dd>")

	typed := body("/?q=" + url.QueryEscape(`"><b>x</b>`))
	lacks(typed, "<b>x</b>")
	has(typed, "&#34;&gt;&lt;b&gt;x&lt;/b&gt;")
	lacks(body("/board?q="+url.QueryEscape(`<b>x</b>`)), "<b>x</b>")

	// A domain larger than the budget has a page to itself, and the next ones
	// share one.
	ls := []listed{{total: 250}, {total: 10}, {total: 10}}
	if page, n, at := pageOf(ls, 1); len(page) != 1 || n != 2 || at != 1 {
		t.Fatalf("page 1 = %d domains of %d pages", len(page), n)
	}
	if page, _, at := pageOf(ls, 7); len(page) != 2 || at != 2 {
		t.Fatalf("page 7 = %d domains, at %d", len(page), at)
	}
	if page, n, at := pageOf(nil, 3); page != nil || n != 1 || at != 1 {
		t.Fatalf("no domains: %v %d %d", page, n, at)
	}
}

// TestOverrideForm drives the form of one address: a change returns to the
// board the operator came from and says what is set now, a field the
// operator did not change is not overwritten, a change made by someone else
// in between is refused and shown, bad input is explained, and a request
// that may not write (not loopback, a host name, another site) changes
// nothing.
func TestOverrideForm(t *testing.T) {
	pins, _ := state.OpenPins("")
	var logs bytes.Buffer
	h := handler(t, snapshot(t, 2, 2, pins), pins, slog.New(slog.NewTextHandler(&logs, nil)))
	a := mustAddr(t, "10.0.0.1")
	post := func(form url.Values, host, remote, site string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/backend/10.0.0.1", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", site)
		req.Header.Set("Authorization", "Bearer test-token")
		req.Host, req.RemoteAddr = host, remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	form := func(st, weight, wasState, wasWeight string) url.Values {
		return url.Values{"state": {st}, "weight": {weight}, "was_state": {wasState}, "was_weight": {wasWeight}, "q": {"d00000"}, "page": {"2"}, "live": {"0"}}
	}
	ok := func(f url.Values) *httptest.ResponseRecorder {
		return post(f, "127.0.0.1:9353", "127.0.0.1:40000", "same-origin")
	}

	rec := ok(form("drain", "100", "auto", "100"))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/?done=10.0.0.1&live=0&page=2&q=d00000" {
		t.Fatalf("drain: %d, Location %q\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if got := pins.Get(a); got != (state.Override{State: state.PinDrain, Weight: 100}) {
		t.Fatalf("after drain: %+v", got)
	}
	if shell := get(h, rec.Header().Get("Location")).Body.String(); !strings.Contains(shell, "Override of 10.0.0.1 applied. It is now drain.") || !strings.Contains(shell, `src="/board?live=0&amp;page=2&amp;q=d00000"`) {
		t.Fatalf("the board after the change:\n%s", shell)
	}
	if !strings.Contains(logs.String(), `msg="override set" who=tester addr=10.0.0.1 from=auto/100% to=drain/100% remote=127.0.0.1:40000`) {
		t.Fatalf("not logged:\n%s", logs.String())
	}

	// Someone sets the weight to 70 while a page that showed drain/100 is
	// open. Changing the weight from that page is refused and says what it
	// is now. Changing only the state applies and keeps the 70.
	if err := pins.Update(a, func(o state.Override) (state.Override, bool) { o.Weight = 70; return o, true }); err != nil {
		t.Fatal(err)
	}
	rec = ok(form("drain", "50", "drain", "100"))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "someone changed this override while the page was open. It is now drain, weight 70%.") {
		t.Fatalf("conflict: %d\n%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `name="was_weight" value="70"`) || !strings.Contains(rec.Body.String(), `name="weight" type="number" inputmode="numeric" min="0" max="1000" step="1" value="50"`) {
		t.Fatalf("the refused form does not keep the choice over the new value:\n%s", rec.Body.String())
	}
	if got := pins.Get(a); got.Weight != 70 {
		t.Fatalf("a refused change was written: %+v", got)
	}
	if rec := ok(form("auto", "100", "drain", "100")); rec.Code != http.StatusSeeOther {
		t.Fatalf("state only: %d\n%s", rec.Code, rec.Body.String())
	}
	if got := pins.Get(a); got != (state.Override{State: state.PinAuto, Weight: 70}) {
		t.Fatalf("after a change of state only: %+v, want auto/70", got)
	}

	for _, c := range []struct {
		f    url.Values
		want string
	}{
		{form("auto", "abc", "auto", "70"), "the weight is a whole number from 0 to 1000"},
		{form("auto", "1001", "auto", "70"), "the weight is a whole number from 0 to 1000"},
		{form("sideways", "70", "auto", "70"), "choose a state"},
		{form("auto", "70", "", ""), "the form is incomplete"},
	} {
		rec := ok(c.f)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) || !strings.Contains(rec.Body.String(), `role="alert"`) {
			t.Fatalf("%v: %d\n%s", c.f, rec.Code, rec.Body.String())
		}
	}

	for _, c := range []struct {
		host, remote, site string
		want               int
	}{
		{"gslb.example:9353", "127.0.0.1:40000", "same-origin", http.StatusForbidden},
		{"127.0.0.1:9353", "192.0.2.1:40000", "same-origin", http.StatusForbidden},
		{"127.0.0.1:9353", "127.0.0.1:40000", "cross-site", http.StatusForbidden},
	} {
		rec := post(form("down", "70", "auto", "70"), c.host, c.remote, c.site)
		if rec.Code != c.want {
			t.Fatalf("%+v: %d", c, rec.Code)
		}
	}
	if got := pins.Get(a); got != (state.Override{State: state.PinAuto, Weight: 70}) {
		t.Fatalf("a refused request changed the override: %+v", got)
	}
	if strings.Count(logs.String(), "override set") != 2 {
		t.Fatalf("want 2 logged changes:\n%s", logs.String())
	}
}

func TestLoginCookie(t *testing.T) {
	pins, _ := state.OpenPins("")
	h := handler(t, snapshot(t, 1, 1, pins), pins, nil)
	if rec := get(h, "/login"); rec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", rec.Code)
	}
	login := func(token, host, remote string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Host, req.RemoteAddr = host, remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := login("wrong", "127.0.0.1:9353", "127.0.0.1:40000"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", rec.Code)
	}
	if rec := login("test-token", "127.0.0.1:9353", "192.0.2.1:40000"); rec.Code != http.StatusForbidden {
		t.Fatalf("remote login: %d", rec.Code)
	}
	rec := login("test-token", "127.0.0.1:9353", "127.0.0.1:40000")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("valid login: %d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != adminCookie || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %+v", cookies)
	}
	req := httptest.NewRequest(http.MethodPost, "/backend/10.0.0.1", strings.NewReader(url.Values{
		"state": {"drain"}, "weight": {"100"}, "was_state": {"auto"}, "was_weight": {"100"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(cookies[0])
	req.Host, req.RemoteAddr = "127.0.0.1:9353", "127.0.0.1:40000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther || pins.Get(mustAddr(t, "10.0.0.1")).State != state.PinDrain {
		t.Fatalf("write with cookie: %d", w.Code)
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// BenchmarkBoard is one reload of the board, the first page, with 500 and
// 10,000 checked backends, plain and gzipped. The summary and the filter
// read every backend, while the page written stays about rowBudget backends.
func BenchmarkBoard(b *testing.B) {
	for _, n := range []int{100, 2000} {
		for _, enc := range []string{"", "gzip"} {
			b.Run(fmt.Sprintf("backends=%d/encoding=%s", n*5, enc), func(b *testing.B) {
				h := handler(b, snapshot(b, n, 5, nil), nil, nil)
				req := httptest.NewRequest(http.MethodGet, "/board", nil)
				req.Header.Set("Accept-Encoding", enc)
				w := &discard{h: http.Header{}}
				h.ServeHTTP(w, req)
				size := w.n
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					h.ServeHTTP(&discard{h: http.Header{}}, req)
				}
				b.ReportMetric(float64(size), "bytes/answer")
			})
		}
	}
}
