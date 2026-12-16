package httphandler

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// fakeIdP is a minimal OpenID provider: discovery, JWKS, and a token
// endpoint returning an RS256-signed ID token with the configured claims.
type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: k}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		claims := map[string]any{"iss": f.srv.URL, "aud": "client-1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range f.claims {
			claims[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": f.sign(t, claims)})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) sign(t *testing.T, claims map[string]any) string {
	b64 := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	signing := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + b64(sig)
}

// oidcLogin drives /auth/oidc/start → (IdP) → /auth/oidc/callback through
// the real handlers, carrying cookies the way a browser would.
func oidcLogin(t *testing.T, e *authEnv, startQuery string, legacyCookies bool) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	e.h.OIDCStart(rec, httptest.NewRequest("GET", "/auth/oidc/start?"+startQuery, nil))
	authURL, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || authURL.Query().Get("state") == "" {
		t.Fatalf("OIDCStart did not redirect to the IdP: %q", rec.Header().Get("Location"))
	}
	cb := httptest.NewRequest("GET", "/auth/oidc/callback?code=abc&state="+url.QueryEscape(authURL.Query().Get("state")), nil)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			continue
		}
		name := c.Name
		if legacyCookies {
			name = strings.TrimPrefix(name, "__Host-") // a login started before the upgrade
		}
		cb.AddCookie(&http.Cookie{Name: name, Value: c.Value})
	}
	out := httptest.NewRecorder()
	e.h.OIDCCallback(out, cb)
	return out
}

func TestOIDCFlowEndToEnd(t *testing.T) {
	idp := newFakeIdP(t)
	e := newAuthEnv(t, false)
	st := e.h.svc.Store
	st.SetSetting("oidc.issuer", idp.srv.URL)
	st.SetSetting("oidc.client_id", "client-1")
	st.SetSetting("oidc.client_secret", "secret")

	// New user via SSO, CLI-style callback: gets a login code, session set.
	idp.claims = map[string]any{"sub": "sub-alice", "email": "alice@corp.example", "email_verified": true, "name": "Alice"}
	rec := oidcLogin(t, e, "callback="+url.QueryEscape("http://localhost:5555/callback"), false)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc == nil || loc.Host != "localhost:5555" || !strings.HasPrefix(loc.Query().Get("code"), "lc_") {
		t.Fatalf("SSO login did not complete: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	var gotSession bool
	for _, c := range rec.Result().Cookies() {
		gotSession = gotSession || (c.Name == hostSessionCookie && c.MaxAge > 0)
	}
	if !gotSession {
		t.Error("no __Host- session cookie after SSO login")
	}

	// A login started before the upgrade (legacy cookie names) still completes,
	// and the OAuth return path survives intact.
	rd := "/oauth/authorize?client_id=c1&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&state=s"
	rec = oidcLogin(t, e, "redirect="+url.QueryEscape(rd), true)
	if rec.Header().Get("Location") != rd {
		t.Errorf("legacy-cookie SSO login / return path: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// The installer-created admin cannot be claimed by an IdP username.
	st.CreateUser(&store.User{ID: "usr_admin2", Name: "root", APIKey: "sc_root2", Role: "admin", PasswordHash: "$2a$04$q"})
	idp.claims = map[string]any{"sub": "attacker", "preferred_username": "root"}
	rec = oidcLogin(t, e, "", false)
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/login?error=") {
		t.Fatalf("username-only IdP identity logged in as the local admin: %d %q", rec.Code, loc)
	}

	// A forged state is rejected.
	cb := httptest.NewRequest("GET", "/auth/oidc/callback?code=abc&state=forged", nil)
	cb.AddCookie(&http.Cookie{Name: hostOIDCStateCookie, Value: "real"})
	out := httptest.NewRecorder()
	e.h.OIDCCallback(out, cb)
	if out.Code != 400 {
		t.Errorf("forged OIDC state accepted: %d", out.Code)
	}
}
