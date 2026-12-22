package admin

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

// The operator page: ui/ in the repository (React and Arc components), built
// by make ui into this directory, which is committed so that building gslbd
// needs no Node. It reads /api/v1/status and writes /api/v1/pins from the
// same origin, so the write checks of the API apply to it unchanged.
//
//go:embed ui
var uiFiles embed.FS

// uiPolicy lets the page load its own scripts, styles and fonts and talk to
// this server, and nothing else: no inline script, no other origin, no
// framing. Inline styles are allowed because Radix's scroll lock and
// Motion's layout animations write <style> elements; React escapes all text
// it renders, so no data the page shows can become one.
const uiPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"font-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func serveUI(mux *http.ServeMux) {
	files, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		panic(err) // the embed pattern above guarantees the directory
	}
	headers := func(w http.ResponseWriter, cache string) {
		h := w.Header()
		h.Set("Content-Security-Policy", uiPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", cache)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		headers(w, "no-cache")
		http.ServeFileFS(w, r, files, "index.html")
	})
	// The notices of the third-party code in the page (MIT, 0BSD, OFL),
	// which its minified files do not carry.
	mux.HandleFunc("GET /licenses.txt", func(w http.ResponseWriter, r *http.Request) {
		headers(w, "no-cache")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeFileFS(w, r, files, "licenses.txt")
	})
	// Asset names carry a hash of their content, so they never change.
	assets := http.FileServerFS(files)
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		// A file or nothing: no directory listings, and no year-long cache
		// on a 404.
		if fi, err := fs.Stat(files, strings.TrimPrefix(r.URL.Path, "/")); err != nil || fi.IsDir() {
			http.NotFound(w, r)
			return
		}
		headers(w, "public, max-age=31536000, immutable")
		assets.ServeHTTP(w, r)
	})
}
