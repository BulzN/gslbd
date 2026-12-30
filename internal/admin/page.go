package admin

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/state"
)

// The operator page is HTML written by the server, with no JavaScript at
// all. A form is how it changes an override, a link is how it pages, and the
// board of domains reloads itself with <meta http-equiv="refresh"> inside a
// frame, so the search box above it keeps what the operator is typing. It
// works in any browser, needs no build step and no third-party code, and its
// policy can forbid every script: no data the page shows can ever run.
//
// Costs per request, B backends and D domains in the configuration: the
// board reads every backend once for the summary and the filter, O(B) with
// no allocation per backend, and writes one page of about rowBudget
// backends, O(page), whatever B is. Nothing is kept between requests.

//go:embed page
var pageFiles embed.FS

var (
	pageTmpl = template.Must(template.ParseFS(pageFiles, "page/*.html"))
	pageCSS  = mustRead("page/page.css")
	// The stylesheet is named by its content, so browsers keep it for good
	// and a new build is never served an old one.
	cssURL = "/page.css?v=" + contentTag(pageCSS)
)

// pagePolicy allows the page's own stylesheet, frame and form, and nothing
// else: default-src 'none' leaves no source for scripts, so none runs, inline
// or not. frame-ancestors 'self' lets the shell frame the board and no other
// site frame either (clickjacking). Chrome DevTools may probe
// /.well-known/appspecific/com.chrome.devtools.json on localhost. That
// request is not part of this page, and the policy blocks it.
const pagePolicy = "default-src 'none'; style-src 'self'; img-src 'self'; frame-src 'self'; " +
	"form-action 'self'; frame-ancestors 'self'; base-uri 'none'"

const (
	// refreshSeconds is how often the board reloads while updates are on,
	// unless the operator picks another period (WCAG 2.2.1: a time limit
	// can be turned off or adjusted). A health check that fails is shown at
	// most this long after it fails.
	refreshSeconds = 5
	// rowBudget is about how many backends one page of the board holds. A
	// page costs the same to send and to lay out however large the
	// configuration is.
	rowBudget = 200
	// detailRows bounds the domains listed on the page of one address.
	detailRows = 200
	maxQuery   = 200
)

func mustRead(name string) []byte {
	b, err := pageFiles.ReadFile(name)
	if err != nil {
		panic(err) // the embed pattern above guarantees the file
	}
	return b
}

func contentTag(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

// view is what the operator asked to see, carried in every link and form so
// that paging, an override and a reload all come back to the same view.
type view struct {
	Q         string // as typed, trimmed
	q         string // lower case, for matching
	Attention bool
	Page      int // from 1, past the last page shows the last
	Live      bool
	Every     int // seconds between reloads of the board
}

// periods are the reload periods the page offers, in seconds.
var periods = []int{2, 5, 10, 30, 60}

func viewOf(v url.Values) view {
	q := strings.TrimSpace(v.Get("q"))
	if len(q) > maxQuery {
		q = strings.ToValidUTF8(q[:maxQuery], "")
	}
	p, err := strconv.Atoi(v.Get("page"))
	if err != nil || p < 1 {
		p = 1
	}
	every, err := strconv.Atoi(v.Get("every"))
	if err != nil || !slices.Contains(periods, every) {
		every = refreshSeconds
	}
	return view{Q: q, q: strings.ToLower(q), Attention: v.Get("view") == "attention", Page: p, Live: v.Get("live") != "0", Every: every}
}

func (v view) values(page int) url.Values {
	u := url.Values{}
	if v.Q != "" {
		u.Set("q", v.Q)
	}
	if v.Attention {
		u.Set("view", "attention")
	}
	if page > 1 {
		u.Set("page", strconv.Itoa(page))
	}
	if !v.Live {
		u.Set("live", "0")
	}
	if v.Every != refreshSeconds && v.Every != 0 {
		u.Set("every", strconv.Itoa(v.Every))
	}
	return u
}

func (v view) url(path string, page int) string {
	if q := v.values(page).Encode(); q != "" {
		return path + "?" + q
	}
	return path
}

// keep lists the view as hidden form fields.
func (v view) keep() []field {
	vals := v.values(v.Page)
	out := make([]field, 0, len(vals))
	for k, vs := range vals {
		out = append(out, field{k, vs[0]})
	}
	return out
}

type field struct{ Name, Value string }

// summary is the top of the board: the whole configuration, not one page.
type summary struct {
	Domains, Backends, InRotation, Attention, Overrides int
}

// listed is a domain that passes the filter, with what the board needs to
// place it on a page.
type listed struct {
	d                 *state.Domain
	total, inRotation int
}

func overridden(o state.Override) bool { return o != state.NoOverride }

// probeDown is a backend whose own probe has run and failed.
func probeDown(b *state.Backend) bool {
	if b.Health == nil {
		return false
	}
	info := b.Health.Info()
	return info.Checked && !info.Up
}

// survey reads every backend once: the summary of the configuration and,
// in order, the domains that pass the filter. Addresses are matched as
// text written into a stack buffer, so the filter allocates nothing per
// backend.
func survey(s *state.Snapshot, v view) (summary, []listed) {
	var sum summary
	var out []listed
	seen := map[netip.Addr]bool{} // overridden addresses only
	var buf [64]byte
	for _, d := range s.Domains {
		total, up, attention, match := 0, 0, false, v.q == "" || strings.Contains(d.Name, v.q)
		for _, bs := range [2][]state.Backend{d.V4, d.V6} {
			for i := range bs {
				b := &bs[i]
				total++
				if b.Up() {
					up++
				} else {
					attention = true
				}
				if o := b.Override(); overridden(o) {
					attention = true
					seen[b.Addr] = true
				}
				if !attention && probeDown(b) {
					attention = true
				}
				if !match && bytes.Contains(b.Addr.AppendTo(buf[:0]), []byte(v.q)) {
					match = true
				}
			}
		}
		sum.Domains++
		sum.Backends += total
		sum.InRotation += up
		if attention {
			sum.Attention++
		}
		if match && (!v.Attention || attention) {
			out = append(out, listed{d, total, up})
		}
	}
	sum.Overrides = len(seen)
	return sum, out
}

// pageOf cuts the listed domains into pages of about rowBudget backends,
// never splitting a domain, and returns page p (the last one when p is past
// it) and the number of pages.
func pageOf(ls []listed, p int) (page []listed, n int, last int) {
	start, rows := 0, 0
	var pages [][2]int
	for i, l := range ls {
		if i > start && rows+l.total > rowBudget {
			pages = append(pages, [2]int{start, i})
			start, rows = i, 0
		}
		rows += l.total
	}
	if len(ls) > 0 {
		pages = append(pages, [2]int{start, len(ls)})
	}
	if len(pages) == 0 {
		return nil, 1, 1
	}
	p = min(p, len(pages))
	return ls[pages[p-1][0]:pages[p-1][1]], len(pages), p
}

type boardData struct {
	CSS                 string
	Now, Loaded         string
	Generation          uint64
	Ready, Live         bool
	Refresh             int
	Sum                 summary
	Domains             []domainData
	Page, Pages         int
	PrevURL, NextURL    string
	Filtered, Attention bool
	Q                   string
	AllURL              string
}

type domainData struct {
	ID                int
	Name              string
	InRotation, Total int
	TTL               uint32
	MaxAnswers        int
	Affinity          bool
	FailOpen          bool
	Backends          []backendData
}

type backendData struct {
	Addr, URL, Region  string
	Priority           uint32
	Weight             string
	Probe, ProbeClass  string
	ProbeDetail        string
	Serving, Attention bool
	Report, Override   string
}

func clock(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("15:04:05 UTC")
}

// ago is how long before now t was, in its largest whole unit.
func ago(now, t time.Time) string {
	s := int64(max(0, now.Sub(t)) / time.Second)
	switch {
	case s < 60:
		return strconv.FormatInt(s, 10) + " s"
	case s < 3600:
		return strconv.FormatInt(s/60, 10) + " min"
	case s < 86400:
		return strconv.FormatInt(s/3600, 10) + " h"
	}
	return strconv.FormatInt(s/86400, 10) + " d"
}

func millis(d time.Duration) string {
	ms := float64(d) / 1e6
	if ms < 10 {
		return strconv.FormatFloat(ms, 'f', 1, 64) + " ms"
	}
	return strconv.FormatFloat(ms, 'f', 0, 64) + " ms"
}

// probe says what the backend's own health check found, in words.
func probe(now time.Time, h *health.Status) (text, class, detail string) {
	if h == nil {
		return "Not checked", "none", "No health check configured"
	}
	info := h.Info()
	switch {
	case !info.Checked:
		return "Waiting", "none", "No result yet"
	case info.Up:
		return "Up", "ok", fmt.Sprintf("%s, %s ago, up for %s", millis(info.Latency), ago(now, info.LastCheck), ago(now, info.Since))
	}
	detail = fmt.Sprintf("%s ago, down for %s", ago(now, info.LastCheck), ago(now, info.Since))
	if info.Error != "" {
		detail = info.Error + ". " + detail
	}
	return "Down", "bad", detail
}

var pinWords = map[state.Pin]string{state.PinUp: "Force up", state.PinDrain: "Drain", state.PinDown: "Force down"}

func overrideWords(o state.Override) string {
	var parts []string
	if w, ok := pinWords[o.State]; ok {
		parts = append(parts, w)
	}
	if o.Weight != 100 {
		parts = append(parts, "weight "+strconv.FormatUint(uint64(o.Weight), 10)+"%")
	}
	if len(parts) == 0 {
		return ""
	}
	s := strings.Join(parts, ", ")
	return strings.ToUpper(s[:1]) + s[1:]
}

// reportWords says what was reported of the backend's capacity, "" when
// nothing holds it below full.
func reportWords(b *state.Backend) string {
	switch c := b.Capacity(); c {
	case state.FullCapacity:
		return ""
	case 0:
		return "Reported down"
	default:
		return "Reported at " + strconv.FormatUint(uint64(c), 10) + "% capacity"
	}
}

// weightText is the configured weight, and the effective one when an
// override changes it.
func weightText(b *state.Backend, o state.Override) string {
	if o.State == state.PinDrain {
		return strconv.FormatUint(uint64(b.Weight), 10) + " → 0"
	}
	if o.Weight == 100 {
		return strconv.FormatUint(uint64(b.Weight), 10)
	}
	return fmt.Sprintf("%d → %s", b.Weight, strconv.FormatFloat(float64(b.Weight)*float64(o.Weight)/100, 'g', 4, 64))
}

func backendView(now time.Time, s *state.Snapshot, b *state.Backend, v view) backendData {
	o := b.Override()
	text, class, detail := probe(now, b.Health)
	serving := b.Up()
	return backendData{
		Addr: b.Addr.String(), URL: v.url("/backend/"+b.Addr.String(), v.Page), Region: s.RegionName(b.Region),
		Priority: b.Priority, Weight: weightText(b, o),
		Probe: text, ProbeClass: class, ProbeDetail: detail,
		Serving: serving, Report: reportWords(b), Override: overrideWords(o),
		Attention: !serving || overridden(o) || class == "bad",
	}
}

// pages serves the operator page.
type pages struct {
	o   *Options
	now func() time.Time
}

// bufs keeps the buffers pages are written into: a page of the board is
// about 100 KB, and a reload every few seconds would otherwise allocate one
// each time.
var bufs = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// render writes one template, compressed when the client takes gzip. It is
// executed into a buffer first, so a failure is a clean 500, not half a page.
func render(w http.ResponseWriter, r *http.Request, code int, name string, data any) {
	buf := bufs.Get().(*bytes.Buffer)
	buf.Reset()
	defer bufs.Put(buf)
	if err := pageTmpl.ExecuteTemplate(buf, name, data); err != nil {
		http.Error(w, "page: "+err.Error(), http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Vary", "Accept-Encoding")
	if !acceptsGzip(r) {
		h.Set("Content-Length", strconv.Itoa(buf.Len()))
		w.WriteHeader(code)
		_, _ = buf.WriteTo(w)
		return
	}
	h.Set("Content-Encoding", "gzip")
	w.WriteHeader(code)
	zw := gzipWriters.Get().(*gzip.Writer)
	zw.Reset(w)
	_, _ = buf.WriteTo(zw)
	_ = zw.Close()
	gzipWriters.Put(zw)
}

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", pagePolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

func servePage(mux *http.ServeMux, o *Options) {
	p := &pages{o: o, now: time.Now}
	mux.HandleFunc("GET /{$}", p.shell)
	mux.HandleFunc("GET /board", p.board)
	mux.HandleFunc("GET /backend/{addr}", p.backend)
	mux.HandleFunc("POST /backend/{addr}", p.backendSet)
	mux.HandleFunc("GET /login", p.login)
	mux.HandleFunc("POST /login", p.loginSet)
	mux.HandleFunc("GET /page.css", func(w http.ResponseWriter, r *http.Request) {
		pageHeaders(w)
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		if "/page.css?"+r.URL.RawQuery == cssURL {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		_, _ = w.Write(pageCSS)
	})
}

func (p *pages) shell(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	v := viewOf(r.URL.Query())
	paused, live := v, v
	paused.Live, live.Live = false, true
	data := struct {
		CSS, Q, BoardURL, PauseURL, ResumeURL, Done string
		Live, Attention                             bool
		Refresh                                     int
		Periods                                     []period
	}{CSS: cssURL, Q: v.Q, BoardURL: v.url("/board", v.Page), PauseURL: paused.url("/", v.Page), ResumeURL: live.url("/", v.Page),
		Live: v.Live, Attention: v.Attention, Refresh: v.Every}
	for _, s := range periods {
		data.Periods = append(data.Periods, period{s, s == v.Every})
	}
	// After an override the shell says what the address is set to now: read
	// from the server, not taken from the link.
	if a, err := netip.ParseAddr(r.URL.Query().Get("done")); err == nil && p.o.Snap.Load().HasBackend(a) {
		data.Done = fmt.Sprintf("Override of %s applied. It is now %s.", a, nowText(p.o.Pins.Get(a)))
	}
	render(w, r, http.StatusOK, "shell", data)
}

type period struct {
	Seconds  int
	Selected bool
}

func nowText(o state.Override) string {
	if t := overrideWords(o); t != "" {
		return strings.ToLower(t[:1]) + t[1:]
	}
	return "auto, weight 100%, as configured"
}

func (p *pages) board(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	now := p.now()
	s := p.o.Snap.Load()
	v := viewOf(r.URL.Query())
	sum, ls := survey(s, v)
	page, n, at := pageOf(ls, v.Page)
	data := boardData{
		CSS: cssURL, Now: clock(now), Loaded: clock(s.Loaded), Generation: s.Generation,
		Ready: p.o.Ready == nil || p.o.Ready.Load(), Live: v.Live, Refresh: v.Every,
		Sum: sum, Page: at, Pages: n,
		Filtered: v.Q != "" || v.Attention, Attention: v.Attention, Q: v.Q,
		AllURL: view{Live: v.Live, Every: v.Every}.url("/", 1),
	}
	if at > 1 {
		data.PrevURL = v.url("/", at-1)
	}
	if at < n {
		data.NextURL = v.url("/", at+1)
	}
	v.Page = at
	data.Domains = make([]domainData, 0, len(page))
	for i, l := range page {
		d := l.d
		dd := domainData{ID: i, Name: d.Name, InRotation: l.inRotation, Total: l.total, TTL: d.TTL, MaxAnswers: d.MaxAnswers,
			Affinity: d.Affinity, FailOpen: d.FailOpen, Backends: make([]backendData, 0, l.total)}
		for _, bs := range [2][]state.Backend{d.V4, d.V6} {
			for j := range bs {
				dd.Backends = append(dd.Backends, backendView(now, s, &bs[j], v))
			}
		}
		data.Domains = append(data.Domains, dd)
	}
	render(w, r, http.StatusOK, "board", data)
}

type listing struct {
	Domain            string
	Priority          uint32
	Weight            string
	Probe, ProbeClass string
	ProbeDetail       string
	Serving           bool
	Report            string
}

type stateChoice struct {
	Value, Label, Hint string
	Checked            bool
}

var stateChoices = []stateChoice{
	{Value: "auto", Label: "Auto", Hint: "Follow the health check."},
	{Value: "up", Label: "Force up", Hint: "Answer it even when its health check fails."},
	{Value: "drain", Label: "Drain", Hint: "Never answer it, not even when every backend is down."},
	{Value: "down", Label: "Force down", Hint: "Treat it as down. A domain that fails open still answers it when every backend is down."},
}

type backendPage struct {
	CSS, Addr, BackURL, FormURL string
	Error, Now                  string
	Listings                    []listing
	Count, More                 int
	States                      []stateChoice
	Weight                      uint32
	WasState                    string
	WasWeight                   uint32
	MaxWeight                   int
	Keep                        []field
}

// backendPage describes address a, with the form set to chosen and the
// override the operator is changing from set to was.
func (p *pages) backendPage(a netip.Addr, v view, chosen, was state.Override, msg string) backendPage {
	now := p.now()
	s := p.o.Snap.Load()
	out := backendPage{CSS: cssURL, Addr: a.String(), BackURL: v.url("/", v.Page), FormURL: "/backend/" + a.String(),
		Error: msg, Now: nowText(p.o.Pins.Get(a)), Weight: chosen.Weight,
		WasState: was.State.String(), WasWeight: was.Weight, MaxWeight: state.MaxWeightPercent, Keep: v.keep()}
	for _, d := range s.Domains {
		for _, bs := range [2][]state.Backend{d.V4, d.V6} {
			for i := range bs {
				b := &bs[i]
				if b.Addr != a {
					continue
				}
				out.Count++
				if len(out.Listings) == detailRows {
					continue
				}
				text, class, detail := probe(now, b.Health)
				out.Listings = append(out.Listings, listing{Domain: d.Name, Priority: b.Priority, Weight: weightText(b, b.Override()),
					Probe: text, ProbeClass: class, ProbeDetail: detail, Serving: b.Up(), Report: reportWords(b)})
			}
		}
	}
	out.More = out.Count - len(out.Listings)
	out.States = make([]stateChoice, len(stateChoices))
	for i, c := range stateChoices {
		c.Checked = c.Value == chosen.State.String()
		out.States[i] = c
	}
	return out
}

func (p *pages) backend(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	v := viewOf(r.URL.Query())
	a, err := netip.ParseAddr(r.PathValue("addr"))
	if err != nil {
		http.Error(w, "not an address: "+r.PathValue("addr"), http.StatusNotFound)
		return
	}
	a = a.Unmap()
	cur := p.o.Pins.Get(a)
	bp := p.backendPage(a, v, cur, cur, "")
	code := http.StatusOK
	if bp.Count == 0 {
		code = http.StatusNotFound
	}
	render(w, r, code, "backend", bp)
}

// backendSet applies the form of one address. It sends only the fields the
// operator changed, and only if each still holds the value the page showed:
// a change someone made in between is reported, not overwritten. Success
// returns to the board the operator came from (303, so a reload does not
// post again).
func (p *pages) backendSet(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	a, err := netip.ParseAddr(r.PathValue("addr"))
	if err != nil {
		http.Error(w, "not an address: "+r.PathValue("addr"), http.StatusNotFound)
		return
	}
	a = a.Unmap()
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form: "+err.Error(), http.StatusBadRequest)
		return
	}
	f := r.PostForm
	v := viewOf(f)
	cur := p.o.Pins.Get(a)
	fail := func(code int, chosen, was state.Override, msg string) {
		render(w, r, code, "backend", p.backendPage(a, v, chosen, was, msg))
	}
	if msg := refusal(r); msg != "" {
		fail(http.StatusForbidden, cur, cur, "Not applied: "+msg+".")
		return
	}
	who := p.o.who(r)
	if who == "" {
		fail(http.StatusUnauthorized, cur, cur, "Not applied: sign in with the admin token first.")
		return
	}
	if !p.o.Snap.Load().HasBackend(a) {
		fail(http.StatusNotFound, cur, cur, "Not applied: no domain lists this address any more.")
		return
	}
	was, okWas := formOverride(f.Get("was_state"), f.Get("was_weight"))
	if !okWas {
		fail(http.StatusBadRequest, cur, cur, "Not applied: the form is incomplete. Check the values below and apply again.")
		return
	}
	pin, okPin := state.ParsePin(f.Get("state"))
	pct, err := strconv.ParseUint(strings.TrimSpace(f.Get("weight")), 10, 32)
	chosen := state.Override{State: pin, Weight: uint32(pct)}
	switch {
	case !okPin:
		fail(http.StatusBadRequest, state.Override{State: was.State, Weight: uint32(pct)}, was, "Not applied: choose a state.")
		return
	case err != nil || pct > state.MaxWeightPercent:
		fail(http.StatusBadRequest, state.Override{State: pin, Weight: was.Weight}, was,
			fmt.Sprintf("Not applied: the weight is a whole number from 0 to %d.", state.MaxWeightPercent))
		return
	}
	c := change{was: &was}
	if pin != was.State {
		c.state = &pin
	}
	if w32 := uint32(pct); w32 != was.Weight {
		c.weight = &w32
	}
	if c.state != nil || c.weight != nil {
		before, _, conflict, err := p.o.apply(a, c, r.RemoteAddr, who)
		switch {
		case conflict:
			fail(http.StatusConflict, chosen, before, fmt.Sprintf(
				"Not applied: someone changed this override while the page was open. It is now %s. Check the values below and apply again.", nowText(before)))
			return
		case err != nil:
			fail(http.StatusInternalServerError, chosen, was, "Not applied: "+err.Error()+".")
			return
		}
	}
	back := v.values(v.Page)
	back.Set("done", a.String())
	// Not an open redirect: the target is always the path "/" of this
	// server, and only its query comes from the form, encoded.
	http.Redirect(w, r, "/?"+back.Encode(), http.StatusSeeOther) //nolint:gosec // G710: fixed path, see above

}

func (p *pages) login(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	render(w, r, http.StatusOK, "login", struct{ CSS, Error string }{CSS: cssURL})
}

// loginSet checks the token and sets the cookie a later form post needs.
// The token is not written to the log.
func (p *pages) loginSet(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	if msg := refusal(r); msg != "" {
		render(w, r, http.StatusForbidden, "login", struct{ CSS, Error string }{CSS: cssURL, Error: "Not signed in: " + msg + "."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form: "+err.Error(), http.StatusBadRequest)
		return
	}
	token := r.PostForm.Get("token")
	if p.o.Token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(p.o.Token)) != 1 {
		render(w, r, http.StatusUnauthorized, "login", struct{ CSS, Error string }{CSS: cssURL, Error: "Not signed in: the token is wrong."})
		return
	}
	p.o.setAdminCookie(w, token)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func formOverride(st, weight string) (state.Override, bool) {
	pin, ok := state.ParsePin(st)
	pct, err := strconv.ParseUint(weight, 10, 32)
	if !ok || err != nil || pct > state.MaxWeightPercent {
		return state.Override{}, false
	}
	return state.Override{State: pin, Weight: uint32(pct)}, true
}
