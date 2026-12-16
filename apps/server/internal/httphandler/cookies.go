package httphandler

import (
	"net/http"
	"strings"

	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// Cookie names.
//
// Tenant deployments run on sibling subdomains of the control plane, so
// they are "same-site" with it and can plant cookies on the parent domain
// ("cookie tossing"). On HTTPS installs the control-plane cookies therefore
// use the __Host- prefix: browsers only accept such a cookie when it is set
// by the exact host with Secure, Path=/ and no Domain attribute, so no
// tenant can plant or shadow one. Insecure (HTTP) installs keep the legacy
// names because __Host- requires Secure.
//
// Legacy names are still read so sessions and in-flight logins survive the
// upgrade.
const (
	legacySessionCookie    = "openberth_session"
	hostSessionCookie      = "__Host-openberth_session"
	legacyTenantSSOCookie  = "berth_sso"
	hostTenantSSOCookie    = "__Host-berth_sso"
	legacyOIDCStateCookie  = "oidc_state"
	hostOIDCStateCookie    = "__Host-oidc_state"
	legacyOIDCParamsCookie = "oidc_params"
	hostOIDCParamsCookie   = "__Host-oidc_params"
)

// cookieName picks the name to set: the __Host- form on HTTPS installs.
func (h *Handlers) cookieName(legacy, host string) string {
	if h.svc.Cfg.Insecure {
		return legacy
	}
	return host
}

// cookieValues returns every value the request carries for name, in header
// order (a browser sends several when cookies with the same name exist for
// different Domain/Path attributes).
func cookieValues(r *http.Request, name string) []string {
	var vals []string
	for _, c := range r.Cookies() {
		if c.Name == name {
			vals = append(vals, c.Value)
		}
	}
	return vals
}

// sessionToken returns the request's session token, or "".
//
// The __Host- cookie wins. The legacy cookie is only trusted when exactly
// one copy is present: the real one is host-only, so a second copy can only
// have been planted by a sibling subdomain, and picking either would let a
// tenant swap the visitor's session.
func (h *Handlers) sessionToken(r *http.Request) string {
	if !h.svc.Cfg.Insecure {
		if vals := cookieValues(r, hostSessionCookie); len(vals) > 0 {
			if strings.HasPrefix(vals[0], "ses_") {
				return vals[0]
			}
			return ""
		}
	}
	vals := cookieValues(r, legacySessionCookie)
	if len(vals) == 1 && strings.HasPrefix(vals[0], "ses_") {
		return vals[0]
	}
	return ""
}

// SessionUser authenticates a request by its browser session cookie only —
// API keys and bearer tokens are ignored. Browser-only flows (login page
// auto-redirect, SSO handoff, OAuth consent) use it, so a CLI or MCP client
// that is tricked into following a redirect to one of them cannot act there
// with its API key.
func (h *Handlers) SessionUser(r *http.Request) *store.User {
	tok := h.sessionToken(r)
	if tok == "" {
		return nil
	}
	user, _ := h.svc.Store.GetUserBySession(tok)
	return user
}

// firstCookie returns the first value for the preferred (__Host-) name,
// falling back to the legacy name.
func firstCookie(r *http.Request, host, legacy string) (string, bool) {
	if vals := cookieValues(r, host); len(vals) > 0 {
		return vals[0], true
	}
	if vals := cookieValues(r, legacy); len(vals) > 0 {
		return vals[0], true
	}
	return "", false
}

// expireCookie deletes a cookie set by this host. __Host- cookies can only
// be deleted with the same Secure/Path=/ attributes they were set with.
func expireCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
