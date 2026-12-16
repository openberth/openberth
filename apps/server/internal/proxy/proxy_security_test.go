package proxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testHash = "$2a$04$8Mk/sCBql/8m0Cmj9Xobg..OBkqKbDxPMkEc.itzA36wgobE/0UvO"

func readSite(t *testing.T, dir, sub string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, sub+".caddy"))
	if err != nil {
		t.Fatalf("read %s.caddy: %v", sub, err)
	}
	return string(b)
}

// The access check must sit inside the route block so it runs before the
// catch-all handle (Caddy orders top-level `respond` after `handle`).
func TestSiteConfigOrdersAccessControlInsideRoute(t *testing.T) {
	p, dir := proxyForTest(t, false)
	cases := map[string]*AccessControl{
		"pub":   nil,
		"key":   {Mode: "api_key", Hash: "sk_abc123", Subdomain: "key"},
		"basic": {Mode: "basic_auth", Username: "alice", Hash: testHash, Subdomain: "basic"},
		"usr":   {Mode: "user", Subdomain: "usr"},
	}
	for sub, ac := range cases {
		p.AddRoute(sub, 9000, ac)
		got := readSite(t, dir, sub)
		route := strings.Index(got, "    route {")
		handle := strings.Index(got, "        handle /_data/*")
		strip := strings.Index(got, "request_header -X-OpenBerth-User")
		if route < 0 || handle < route || strip < route || strip > handle {
			t.Errorf("%s: route/strip/handle order wrong:\n%s", sub, got)
		}
		var marker string
		switch sub {
		case "key":
			marker = `@unauthorized not header X-Api-Key "sk_abc123"`
		case "basic":
			marker = `"alice" "` + testHash + `"`
		case "usr":
			marker = "forward_auth localhost:3456"
		}
		if marker != "" {
			if i := strings.Index(got, marker); i < route || i > handle {
				t.Errorf("%s: access control %q not between route and handle:\n%s", sub, marker, got)
			}
		}
		if !strings.Contains(got, "request>headers>X-Api-Key delete") || !strings.Contains(got, "delete __berth_sso") {
			t.Errorf("%s: access log does not redact credentials:\n%s", sub, got)
		}
	}
}

func TestStoredCredentialsCannotInjectDirectives(t *testing.T) {
	p, dir := proxyForTest(t, false)
	payloads := []*AccessControl{
		{Mode: "basic_auth", Subdomain: "inj1", Hash: testHash,
			Username: "alice " + testHash + "\n        }\n        handle /leak/* {\n            root * /etc\n            file_server\n        }\n        basic_auth {\n            bob"},
		{Mode: "api_key", Subdomain: "inj2",
			Hash: "x\n        handle /leak/* {\n            root * /etc\n            file_server\n        }\n        @n path /n"},
		{Mode: "api_key", Subdomain: "inj3", Hash: `x" "y`},
		{Mode: "basic_auth", Subdomain: "inj4", Username: "{$HOME}", Hash: testHash},
	}
	for _, ac := range payloads {
		p.AddRoute(ac.Subdomain, 9000, ac)
		got := readSite(t, dir, ac.Subdomain)
		if strings.Contains(got, "file_server") || strings.Contains(got, "/leak/") || strings.Contains(got, "{$HOME}") {
			t.Errorf("%s: payload reached the config:\n%s", ac.Subdomain, got)
		}
		if !strings.Contains(got, "Access control misconfigured") {
			t.Errorf("%s: unrenderable credentials did not fail closed:\n%s", ac.Subdomain, got)
		}
	}
}

func TestCredentialValidators(t *testing.T) {
	for _, u := range []string{"alice", "john.doe", "user@corp.example", "josé", "a-b_c+d"} {
		if !ValidBasicAuthUsername(u) {
			t.Errorf("username %q rejected", u)
		}
	}
	for _, u := range []string{"", "a b", "a:b", "a\nb", `a"b`, `a\b`, "{a}", strings.Repeat("a", 129)} {
		if ValidBasicAuthUsername(u) {
			t.Errorf("username %q accepted", u)
		}
	}
	for _, k := range []string{"sk_0123456789abcdef", "abc.DEF~123-_+/=", "s3cr3t"} {
		if !ValidAPIKey(k) {
			t.Errorf("key %q rejected", k)
		}
	}
	for _, k := range []string{"", "a*", "*", "a b", "a\tb", "{http.request.uri}", `a"b`, strings.Repeat("k", 513)} {
		if ValidAPIKey(k) {
			t.Errorf("key %q accepted", k)
		}
	}
}

func TestBlockedSiteKeepsAccessControl(t *testing.T) {
	p, dir := proxyForTest(t, false)
	p.BlockRouteNoReload("prot", &AccessControl{Mode: "basic_auth", Username: "alice", Hash: testHash, Subdomain: "prot"})
	got := readSite(t, dir, "prot")
	auth := strings.Index(got, "basic_auth {")
	data := strings.Index(got, "handle /_data/*")
	if auth < 0 || data < auth || !strings.Contains(got, `respond "Bandwidth quota exceeded" 503`) {
		t.Errorf("blocked config lost access control or quota response:\n%s", got)
	}
	p.BlockRouteNoReload("pub", nil)
	if got := readSite(t, dir, "pub"); strings.Contains(got, "basic_auth") || !strings.Contains(got, "Bandwidth quota exceeded") {
		t.Errorf("public blocked config wrong:\n%s", got)
	}
}

func TestInvalidSubdomainsAreRefused(t *testing.T) {
	p, dir := proxyForTest(t, false)
	for _, sub := range []string{"../evil", "a b", "UPPER", "x\ny", ""} {
		if u := p.AddRoute(sub, 9000, nil); u != "" {
			t.Errorf("AddRoute(%q) returned %q", sub, u)
		}
		p.BlockRouteNoReload(sub, nil)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".caddy") {
			t.Errorf("unexpected site file %s", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil.caddy")); !os.IsNotExist(err) {
		t.Error("site file written outside the sites dir")
	}
}

// TestGeneratedConfigsAdaptWithCaddy feeds every generated shape through a
// real Caddy adapter when one is available (set OPENBERTH_CADDY to its path,
// or have `caddy` on PATH). Skipped otherwise.
func TestGeneratedConfigsAdaptWithCaddy(t *testing.T) {
	bin := os.Getenv("OPENBERTH_CADDY")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("caddy"); err != nil {
			t.Skip("caddy not available")
		}
	}
	p, dir := proxyForTest(t, false)
	p.AddRoute("pub", 9000, nil)
	p.AddRoute("key", 9001, &AccessControl{Mode: "api_key", Hash: "sk_abc123", Subdomain: "key"})
	p.AddRoute("basic", 9002, &AccessControl{Mode: "basic_auth", Username: "alice", Hash: testHash, Subdomain: "basic"})
	p.AddRoute("usr", 9003, &AccessControl{Mode: "user", Subdomain: "usr"})
	p.AddRoute("bad", 9004, &AccessControl{Mode: "api_key", Hash: "x\ny", Subdomain: "bad"})
	p.BlockRouteNoReload("blk", &AccessControl{Mode: "user", Subdomain: "blk"})
	main := filepath.Join(t.TempDir(), "Caddyfile")
	os.WriteFile(main, []byte("{\n\tadmin off\n\tauto_https off\n}\nimport "+filepath.Join(dir, "*.caddy")+"\n"), 0o644)
	if out, err := exec.Command(bin, "adapt", "--config", main, "--adapter", "caddyfile").CombinedOutput(); err != nil {
		t.Fatalf("caddy adapt failed: %v\n%s", err, out)
	}
}
