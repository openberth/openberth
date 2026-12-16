package httphandler

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AmirSoleimani/openberth/apps/server/internal/config"
	"github.com/AmirSoleimani/openberth/apps/server/internal/proxy"
	"github.com/AmirSoleimani/openberth/apps/server/internal/service"
	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

type authEnv struct {
	h     *Handlers
	admin *store.User
}

func newAuthEnv(t *testing.T, insecure bool) *authEnv {
	t.Helper()
	root := t.TempDir()
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 7)
	}
	st, err := store.NewStore(filepath.Join(root, "openberth.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	scheme := "https://"
	if insecure {
		scheme = "http://"
	}
	cfg := &config.Config{
		Domain: "berth.example.test", BaseURL: scheme + "berth.example.test", Insecure: insecure,
		DataDir: root, DeploysDir: filepath.Join(root, "deploys"), CaddySitesDir: filepath.Join(root, "sites"),
		MasterKey: "0707070707070707070707070707070707070707070707070707070707070707",
	}
	admin := &store.User{ID: "usr_admin", Name: "admin", APIKey: "sc_admin_key_0123456789", Role: "admin", MaxDeployments: 10, PasswordHash: "$2a$04$x"}
	if err := st.CreateUser(admin); err != nil {
		t.Fatal(err)
	}
	svc := &service.Service{Cfg: cfg, Store: st, Proxy: proxy.NewProxyManager(cfg)}
	return &authEnv{h: NewHandlers(svc, "test"), admin: admin}
}

func (e *authEnv) session(t *testing.T, u *store.User) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	e.h.createSession(rec, u.ID)
	for _, c := range rec.Result().Cookies() {
		if strings.Contains(c.Name, "openberth_session") && c.MaxAge > 0 {
			return &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	t.Fatal("no session cookie set")
	return nil
}

func TestIsAllowedCallback(t *testing.T) {
	ok := []string{
		"http://localhost:52341/callback", "http://127.0.0.1:1/x", "http://localhost/callback",
		"http://[::1]:5/cb", "http://localhost:8080/callback?state=1",
	}
	bad := []string{
		"http://localhost:1@attacker.example/cb", "http://localhost:@attacker.example",
		"http://127.0.0.1:1@attacker.example/", "http://localhost.attacker.example/",
		"http://127.0.0.1.nip.io/", "https://localhost/cb", "javascript:alert(1)//localhost:1/",
		"http://attacker.example/?http://localhost:1/", "http://localhost:1\\@attacker.example/", "",
	}
	for _, u := range ok {
		if !isAllowedCallback(u) {
			t.Errorf("legitimate callback rejected: %q", u)
		}
	}
	for _, u := range bad {
		if isAllowedCallback(u) {
			t.Errorf("hostile callback accepted: %q", u)
		}
	}
}

func TestLoginCallbackFlow(t *testing.T) {
	e := newAuthEnv(t, false)
	cookie := e.session(t, e.admin)

	// Attack: logged-in victim clicks a link with a userinfo-trick callback.
	req := httptest.NewRequest("GET", "/login?callback="+url.QueryEscape("http://localhost:1@attacker.example/cb"), nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	e.h.LoginPage(rec, req)
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "attacker.example") || strings.Contains(loc, "code=") {
		t.Fatalf("login code sent off-host: %q", loc)
	}

	// Legitimate CLI flow still works, and a code is single-use.
	req = httptest.NewRequest("GET", "/login?callback="+url.QueryEscape("http://localhost:52341/callback"), nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	e.h.LoginPage(rec, req)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc == nil || loc.Host != "localhost:52341" || loc.Path != "/callback" || !strings.HasPrefix(loc.Query().Get("code"), "lc_") {
		t.Fatalf("CLI callback redirect = %q", rec.Header().Get("Location"))
	}
	exchange := func() *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"code": loc.Query().Get("code")})
		r := httptest.NewRecorder()
		e.h.LoginExchange(r, httptest.NewRequest("POST", "/api/login/exchange", bytes.NewReader(body)))
		return r
	}
	if r := exchange(); r.Code != 200 || !strings.Contains(r.Body.String(), e.admin.APIKey) {
		t.Fatalf("exchange failed: %d %s", r.Code, r.Body.String())
	}
	if r := exchange(); r.Code == 200 {
		t.Fatal("login code redeemed twice")
	}

	// An API key on the request is not a browser session: no code is minted.
	req = httptest.NewRequest("GET", "/login?callback="+url.QueryEscape("http://localhost:52341/callback"), nil)
	req.Header.Set("Authorization", "Bearer "+e.admin.APIKey)
	rec = httptest.NewRecorder()
	e.h.LoginPage(rec, req)
	if rec.Code != 200 || strings.Contains(rec.Header().Get("Location"), "code=") {
		t.Fatalf("API key treated as a browser session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestLoginPageEscapesSSOLink(t *testing.T) {
	e := newAuthEnv(t, false)
	e.h.svc.Store.SetSetting("oidc.issuer", "https://idp.example")
	payload := `"><script>alert(document.domain)</script>`
	for _, q := range []string{"redirect=" + url.QueryEscape(payload), "callback=" + url.QueryEscape(payload)} {
		rec := httptest.NewRecorder()
		e.h.LoginPage(rec, httptest.NewRequest("GET", "/login?"+q, nil))
		if strings.Contains(rec.Body.String(), "<script>alert") {
			t.Errorf("%s reflected unescaped", q)
		}
	}
	e.h.svc.Store.SetSetting("oidc.mode", "sso_only")
	rec := httptest.NewRecorder()
	e.h.LoginPage(rec, httptest.NewRequest("GET", "/login?error=x&redirect="+url.QueryEscape(payload), nil))
	if strings.Contains(rec.Body.String(), "<script>alert") {
		t.Error("sso_only error page reflects payload")
	}

	// The OAuth return path survives intact through the SSO link (it used
	// to be truncated at the first '&').
	rd := "/oauth/authorize?client_id=c1&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&state=s"
	rec = httptest.NewRecorder()
	e.h.LoginPage(rec, httptest.NewRequest("GET", "/login?redirect="+url.QueryEscape(rd), nil))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc == nil || loc.Path != "/auth/oidc/start" || loc.Query().Get("redirect") != rd {
		t.Errorf("sso_only redirect lost the return path: %q", rec.Header().Get("Location"))
	}
}

func TestSessionCookieHandling(t *testing.T) {
	e := newAuthEnv(t, false)
	rec := httptest.NewRecorder()
	tok := e.h.createSession(rec, e.admin.ID)
	var names []string
	for _, c := range rec.Result().Cookies() {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != hostSessionCookie+","+legacySessionCookie {
		t.Errorf("cookies set on login = %v, want __Host- session and legacy expiry", names)
	}

	auth := func(cookies ...*http.Cookie) *store.User {
		r := httptest.NewRequest("GET", "/api/me", nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		return e.h.Authenticate(r)
	}
	if u := auth(&http.Cookie{Name: hostSessionCookie, Value: tok}); u == nil {
		t.Error("__Host- session not accepted")
	}
	if u := auth(&http.Cookie{Name: legacySessionCookie, Value: tok}); u == nil {
		t.Error("pre-upgrade session cookie no longer accepted")
	}
	// A second same-named legacy cookie can only have been tossed by a tenant.
	if u := auth(&http.Cookie{Name: legacySessionCookie, Value: "ses_attacker"}, &http.Cookie{Name: legacySessionCookie, Value: tok}); u != nil {
		t.Error("ambiguous legacy session cookies accepted")
	}
	// With the __Host- cookie present a tossed legacy cookie is ignored.
	if u := auth(&http.Cookie{Name: legacySessionCookie, Value: "x"}, &http.Cookie{Name: hostSessionCookie, Value: tok}); u == nil {
		t.Error("tossed legacy cookie shadowed the real session")
	}

	// Insecure (HTTP) installs keep the legacy cookie name.
	ei := newAuthEnv(t, true)
	rec = httptest.NewRecorder()
	ei.h.createSession(rec, ei.admin.ID)
	if c := rec.Result().Cookies(); len(c) != 1 || c[0].Name != legacySessionCookie {
		t.Errorf("insecure install cookies = %v", c)
	}
}

func TestSSOHandoffIsBrowserOnly(t *testing.T) {
	e := newAuthEnv(t, false)
	e.h.svc.Store.CreateDeployment(&store.Deployment{ID: "d1", UserID: e.admin.ID, Name: "app", Subdomain: "app", Status: "running", EnvJSON: "{}"})

	req := httptest.NewRequest("GET", "/auth/sso-redirect?subdomain=app&return=/", nil)
	req.Header.Set("Authorization", "Bearer "+e.admin.APIKey)
	rec := httptest.NewRecorder()
	e.h.SSORedirect(rec, req)
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/login") {
		t.Fatalf("API-key request minted a tenant token: %q", loc)
	}

	req = httptest.NewRequest("GET", "/auth/sso-redirect?subdomain=app&return=/dash", nil)
	req.AddCookie(e.session(t, e.admin))
	rec = httptest.NewRecorder()
	e.h.SSORedirect(rec, req)
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://app.berth.example.test/dash?__berth_sso=") {
		t.Fatalf("session handoff redirect = %q", loc)
	}
}

func TestAuthCheckChecksEveryTenantCookie(t *testing.T) {
	e := newAuthEnv(t, false)
	e.h.svc.Store.CreateDeployment(&store.Deployment{ID: "d1", UserID: e.admin.ID, Name: "app", Subdomain: "app", Status: "running", EnvJSON: "{}"})
	mk, _ := e.h.svc.Cfg.GetMasterKeyBytes()
	good := service.MintSSOToken(mk, "app", e.admin.ID, time.Hour)
	tossed := service.MintSSOToken(mk, "evil", e.admin.ID, time.Hour) // valid only for another tenant

	req := httptest.NewRequest("GET", "/internal/auth-check?subdomain=app", nil)
	req.AddCookie(&http.Cookie{Name: legacyTenantSSOCookie, Value: tossed})
	req.AddCookie(&http.Cookie{Name: legacyTenantSSOCookie, Value: good})
	rec := httptest.NewRecorder()
	e.h.AuthCheck(rec, req)
	if rec.Code != 200 || rec.Header().Get("X-OpenBerth-User") != "admin" {
		t.Fatalf("valid tenant cookie behind a tossed one rejected: %d", rec.Code)
	}
}

func TestRequestMiddleware(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := RejectUncleanPaths(SecurityHeaders(LimitAuthBodies(ok)))
	for path, want := range map[string]int{
		"/api/deployments/x/../../../login":      400,
		"/api/deployments/x/%2e%2e/%2e%2e/login": 400,
		"/api/deployments/x/./y":                 400,
		"//api/deployments":                      204, // repeated slashes still go to ServeMux\'s redirect
		"/api/deployments/abc123":                204,
		"/api/deployments/":                      204,
		"/gallery/user/usr_1":                    204,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s -> %d, want %d", path, rec.Code, want)
		}
		if want == 204 && (rec.Header().Get("X-Frame-Options") != "SAMEORIGIN" || rec.Header().Get("Content-Security-Policy") != "frame-ancestors 'self'") {
			t.Errorf("%s: anti-framing headers missing", path)
		}
	}

	e := newAuthEnv(t, false)
	big := `{"code":"` + strings.Repeat("a", 200<<10) + `"}`
	rec := httptest.NewRecorder()
	LimitAuthBodies(http.HandlerFunc(e.h.LoginExchange)).ServeHTTP(rec, httptest.NewRequest("POST", "/api/login/exchange", strings.NewReader(big)))
	if rec.Code != 400 {
		t.Errorf("oversized unauthenticated body -> %d, want 400", rec.Code)
	}
}

func TestOAuthHardening(t *testing.T) {
	e := newAuthEnv(t, false)
	o := NewOAuthHandlers(e.h.svc.Cfg, e.h.svc.Store, e.h.SessionUser)
	register := func(uris ...string) int {
		body, _ := json.Marshal(map[string]any{"redirect_uris": uris, "client_name": "test"})
		rec := httptest.NewRecorder()
		o.Register(rec, httptest.NewRequest("POST", "/oauth/register", bytes.NewReader(body)))
		return rec.Code
	}
	for _, u := range []string{"https://claude.ai/api/mcp/auth_callback", "http://localhost:6274/oauth/callback",
		"http://127.0.0.1:33418/", "cursor://anysphere.cursor-retrieval/oauth/callback", "com.example.app:/oauth2redirect"} {
		if c := register(u); c != 201 {
			t.Errorf("legitimate redirect_uri %q -> %d", u, c)
		}
	}
	for _, u := range []string{"javascript:alert(1)", "data:text/html,x", "https://claude.ai/cb#frag", "http://user@evil.example/", "notaurl", ""} {
		if c := register(u); c != 400 {
			t.Errorf("bad redirect_uri %q -> %d, want 400", u, c)
		}
	}

	// Consent is browser-only: a bearer API key does not count as logged in.
	e.h.svc.Store.CreateOAuthClient(&store.OAuthClient{ClientID: "oac_1", RedirectURIs: []string{"https://claude.ai/cb"}})
	req := httptest.NewRequest("GET", "/oauth/authorize?client_id=oac_1&redirect_uri="+url.QueryEscape("https://claude.ai/cb")+"&code_challenge=abc&code_challenge_method=S256", nil)
	req.Header.Set("Authorization", "Bearer "+e.admin.APIKey)
	rec := httptest.NewRecorder()
	o.Authorize(rec, req)
	if !strings.HasPrefix(rec.Header().Get("Location"), "/login?redirect=") {
		t.Errorf("authorize accepted a bearer key as a session: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// A code can be redeemed once.
	verifier := "verifier-verifier-verifier-verifier-verifier"
	challenge := pkceS256(verifier)
	e.h.svc.Store.CreateOAuthCode(&store.OAuthCode{Code: "oauthcode_1", ClientID: "oac_1", UserID: e.admin.ID, RedirectURI: "https://claude.ai/cb", CodeChallenge: challenge})
	redeem := func() int {
		form := url.Values{"grant_type": {"authorization_code"}, "code": {"oauthcode_1"}, "client_id": {"oac_1"},
			"redirect_uri": {"https://claude.ai/cb"}, "code_verifier": {verifier}}
		r := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		o.Token(rec, r)
		return rec.Code
	}
	if c := redeem(); c != 200 {
		t.Fatalf("first redemption -> %d", c)
	}
	if c := redeem(); c == 200 {
		t.Fatal("authorization code redeemed twice")
	}
}

func TestOIDCLinkingPolicy(t *testing.T) {
	e := newAuthEnv(t, false)
	st := e.h.svc.Store
	st.CreateUser(&store.User{ID: "usr_bob", Name: "bob", APIKey: "sc_bob", Role: "user", PasswordHash: "$2a$04$y"})
	st.CreateUser(&store.User{ID: "usr_carol", Name: "carol@corp.example", APIKey: "sc_carol", Role: "user"})
	st.CreateUser(&store.User{ID: "usr_root", Name: "root@corp.example", APIKey: "sc_root", Role: "admin", PasswordHash: "$2a$04$z"})
	st.CreateUser(&store.User{ID: "usr_dave", Name: "dave", APIKey: "sc_dave", Role: "user"})

	iss := "https://idp.example"
	type idOpt func(*oidcIdentity)
	unverified := func(i *oidcIdentity) { i.Unverified = true }
	verified := func(i *oidcIdentity) { i.Verified = true }
	res := func(sub, name string, fromEmail bool, opts ...idOpt) (*store.User, string) {
		id := oidcIdentity{Issuer: iss, Subject: sub, Username: name, DisplayName: name, FromEmail: fromEmail}
		for _, o := range opts {
			o(&id)
		}
		return e.h.resolveOIDCUser(id)
	}

	// Default (compatible) linking.
	if u, msg := res("s-admin", "admin", false); u != nil || msg == "" {
		t.Error("preferred_username 'admin' took over the local admin")
	}
	if u, _ := res("s-root", "root@corp.example", true, unverified); u == nil || u.ID != "usr_root" {
		t.Error("email-named admin could not link as before (default mode)")
	}
	if u, _ := res("s-bob", "bob", false); u == nil || u.ID != "usr_bob" {
		t.Error("non-admin account no longer links via preferred_username (default mode)")
	}
	if u, _ := res("s-dave", "dave", false); u == nil || u.ID != "usr_dave" {
		t.Error("SSO-created account no longer links via preferred_username")
	}
	if u, _ := res("s-carol", "carol@corp.example", true, unverified); u == nil || u.ID != "usr_carol" {
		t.Error("non-admin email account no longer links")
	}
	// Once bound, another identity at the same IdP can't claim the account
	// through an unverified email...
	if u, msg := res("s-impostor", "carol@corp.example", true, unverified); u != nil || msg == "" {
		t.Error("unverified identity took over a bound account")
	}
	// ...nor through an email the IdP doesn't explicitly mark verified...
	if u, msg := res("s-carol-x", "carol@corp.example", true); u != nil || msg == "" {
		t.Error("identity without email_verified=true took over a bound account")
	}
	// ...but a re-created IdP client (new subject, verified email) re-links.
	if u, _ := res("s-carol-2", "carol@corp.example", true, verified); u == nil || u.ID != "usr_carol" {
		t.Error("bound account locked out after its IdP subject changed")
	}
	if u, _ := res("s-carol-2", "renamed@corp.example", true); u == nil || u.ID != "usr_carol" {
		t.Error("bound identity not recognised after an email change")
	}
	if u, _ := res("s-erin", "erin@corp.example", true); u == nil || u.Name != "erin@corp.example" {
		t.Error("new SSO user not created")
	}
	// Admin switched IdPs: the account re-links under the new issuer.
	if u, _ := e.h.resolveOIDCUser(oidcIdentity{Issuer: "https://new-idp.example", Subject: "n-carol", Username: "carol@corp.example", FromEmail: true}); u == nil || u.ID != "usr_carol" {
		t.Error("account could not re-link after an IdP switch")
	}

	// Strict linking (opt-in).
	st.SetSetting("oidc.strict_linking", "true")
	st.CreateUser(&store.User{ID: "usr_fay", Name: "fay@corp.example", APIKey: "sc_fay", Role: "user"})
	st.CreateUser(&store.User{ID: "usr_gus", Name: "gus", APIKey: "sc_gus", Role: "user"})
	if u, msg := res("s-fay", "fay@corp.example", true); u != nil || msg == "" {
		t.Error("strict: email without explicit verification linked an existing account")
	}
	if u, _ := res("s-fay", "fay@corp.example", true, verified); u == nil || u.ID != "usr_fay" {
		t.Error("strict: verified email could not link")
	}
	if u, msg := res("s-gus", "gus", false); u != nil || msg == "" {
		t.Error("strict: preferred_username linked an existing account")
	}
	if u, msg := res("s-fay-2", "fay@corp.example", true, verified); u != nil || msg == "" {
		t.Error("strict: bound account re-linked to a new subject")
	}
	// An admin can reset the link; the next login links afresh.
	st.SetOIDCBinding("usr_fay", "", "")
	if u, _ := res("s-fay-2", "fay@corp.example", true, verified); u == nil || u.ID != "usr_fay" {
		t.Error("strict: re-link after admin reset failed")
	}

	// An admin can explicitly link an identity that automatic linking refuses.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("PUT", "/api/admin/users/admin/sso-link", strings.NewReader(`{"issuer":"https://idp.example","subject":"s-admin"}`))
	req.SetPathValue("name", "admin")
	req.Header.Set("Authorization", "Bearer "+e.admin.APIKey)
	e.h.AdminSetSSOLink(rec, req)
	if rec.Code != 200 {
		t.Fatalf("set SSO link: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := res("s-admin", "admin", false); u == nil || u.ID != e.admin.ID {
		t.Error("explicitly linked identity could not log in")
	}

	for raw, want := range map[string]bool{`false`: true, `"false"`: true, `true`: false, `"true"`: false, ``: false} {
		if got := claimIsFalse(json.RawMessage(raw)); got != want {
			t.Errorf("claimIsFalse(%q) = %v", raw, got)
		}
	}
	for raw, want := range map[string]bool{`true`: true, `"true"`: true, `false`: false, ``: false} {
		if got := claimIsTrue(json.RawMessage(raw)); got != want {
			t.Errorf("claimIsTrue(%q) = %v", raw, got)
		}
	}
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestCLILoginExchangeNotBlockedByCSRF(t *testing.T) {
	cfg := &config.Config{BaseURL: "https://berth.example.test"}
	reached := false
	h := CSRFMiddleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	// The CLI posts the code with no Origin/Referer and no Authorization.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/login/exchange", strings.NewReader(`{"code":"lc_x"}`)))
	if !reached {
		t.Fatal("CLI login exchange blocked by CSRF middleware")
	}
	// Cookie-authenticated endpoints stay protected.
	reached = false
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/me/rotate-key", nil))
	if reached || rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST to a cookie endpoint not blocked: %d", rec.Code)
	}
}
