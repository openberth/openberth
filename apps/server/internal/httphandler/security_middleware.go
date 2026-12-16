package httphandler

import (
	"net/http"
	"strings"
)

// hasDotSegment reports whether a (decoded) URL path contains a "." or ".."
// segment.
func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// RejectUncleanPaths answers 400 for request paths containing "." or ".."
// segments instead of letting ServeMux 301-redirect them to the cleaned
// path.
//
// Released CLI and MCP clients paste deployment IDs into URL paths and
// follow redirects with their Authorization header. A hostile
// "x/../../../login?callback=…" ID (from a cloned repo's .berth.json, or a
// prompt-injected tool call) would otherwise be redirected onto a
// browser-only endpoint with the user's API key. No legitimate client sends
// dot segments (browsers and curl remove them before sending). Repeated
// slashes are left to ServeMux's redirect as before — they cannot change
// which route a path reaches, and a server URL configured with a trailing
// slash produces them.
func RejectUncleanPaths(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect && hasDotSegment(r.URL.Path) {
			http.Error(w, "Bad Request: non-canonical path", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders adds anti-framing and MIME-sniffing protection to
// control-plane responses. Tenant deployments are same-site with the
// control plane, so without these a tenant page could frame the OAuth
// consent screen or the gallery and click-jack a logged-in user.
// Framing by the control plane itself stays allowed.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if h.Get("X-Frame-Options") == "" {
			h.Set("X-Frame-Options", "SAMEORIGIN")
		}
		if h.Get("Content-Security-Policy") == "" {
			h.Set("Content-Security-Policy", "frame-ancestors 'self'")
		}
		if h.Get("X-Content-Type-Options") == "" {
			h.Set("X-Content-Type-Options", "nosniff")
		}
		next.ServeHTTP(w, r)
	})
}

// maxAuthBodyBytes caps request bodies on the unauthenticated auth
// endpoints, which only ever receive small forms or JSON documents.
const maxAuthBodyBytes = 64 << 10

var smallBodyPaths = map[string]bool{
	"/login":              true,
	"/setup":              true,
	"/logout":             true,
	"/api/login/exchange": true,
	"/oauth/register":     true,
	"/oauth/token":        true,
	"/oauth/authorize":    true,
}

// LimitAuthBodies bounds request bodies on unauthenticated endpoints so an
// anonymous client cannot make the server buffer arbitrarily large JSON or
// form payloads.
func LimitAuthBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if smallBodyPaths[r.URL.Path] && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}
