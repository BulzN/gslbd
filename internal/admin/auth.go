package admin

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

const adminCookie = "gslbd_admin"

// who returns the operator identity for a write, or "" when the request
// does not carry the shared token. The token itself is never logged.
func (o *Options) who(r *http.Request) string {
	if o.Token == "" {
		return ""
	}
	got := tokenOf(r)
	if subtle.ConstantTimeCompare([]byte(got), []byte(o.Token)) != 1 {
		return ""
	}
	if o.Who != "" {
		return o.Who
	}
	return "operator"
}

// tokenOf reads the shared token from a Bearer header, HTTP Basic
// credentials, or the cookie a login form sets. The page has no
// JavaScript, so a browser cannot add an Authorization header of its own.
func tokenOf(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		if t, ok := strings.CutPrefix(h, "Bearer "); ok {
			return t
		}
		if _, pass, ok := r.BasicAuth(); ok {
			return pass
		}
	}
	if c, err := r.Cookie(adminCookie); err == nil {
		return c.Value
	}
	return ""
}

func (o *Options) setAdminCookie(w http.ResponseWriter, token string) {
	// Secure is unset: the admin port is HTTP on loopback. A Secure cookie
	// would not be sent, and the form writes would fail.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: HTTP loopback, see above
		Name:     adminCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}
