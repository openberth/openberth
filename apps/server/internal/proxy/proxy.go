package proxy

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/AmirSoleimani/openberth/apps/server/internal/config"
)

type AccessControl struct {
	Mode      string // "public", "basic_auth", "api_key", "user"
	Username  string // for basic_auth
	Hash      string // bcrypt hash for basic_auth, plaintext key for api_key
	Subdomain string // for user mode: included in forward_auth URI
}

type ProxyManager struct {
	cfg *config.Config
}

func NewProxyManager(cfg *config.Config) *ProxyManager {
	return &ProxyManager{cfg: cfg}
}

// validSubdomain matches the subdomain format SanitizeName produces. Every
// subdomain is interpolated into a site address, a forward_auth URI and a
// file name, so anything else is refused outright.
var validSubdomain = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// caddyToken returns s as a double-quoted Caddyfile token. It reports false
// when s contains anything that is unsafe even inside quotes: control
// characters (a newline would end the directive), whitespace, quotes,
// backslashes, and braces (which enable {$ENV} substitution and runtime
// placeholders).
func caddyToken(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) || r == '"' || r == '\\' || r == '{' || r == '}' {
			return "", false
		}
	}
	return `"` + s + `"`, true
}

// ValidBasicAuthUsername reports whether s can be used as a basic-auth
// username: a safe Caddyfile token, at most 128 bytes, and no ':' (RFC 7617).
func ValidBasicAuthUsername(s string) bool {
	_, ok := caddyToken(s)
	return ok && len(s) <= 128 && !strings.Contains(s, ":")
}

// ValidAPIKey reports whether s can be used as a deployment access key: a
// safe Caddyfile token, at most 512 bytes, and no '*' (Caddy's header
// matcher treats it as a wildcard).
func ValidAPIKey(s string) bool {
	_, ok := caddyToken(s)
	return ok && len(s) <= 512 && !strings.Contains(s, "*")
}

// buildAuthBlock renders the access-control directives that open the
// site's route block (indented for that position). Values are quoted; a
// stored value that cannot be rendered safely fails closed (every request
// gets 503) instead of producing a broken or injectable config.
func (p *ProxyManager) buildAuthBlock(ac *AccessControl) string {
	if ac == nil {
		return ""
	}
	failClosed := "        respond \"Access control misconfigured. Re-run protect for this deployment.\" 503\n"
	switch ac.Mode {
	case "basic_auth":
		user, okU := caddyToken(ac.Username)
		hash, okH := caddyToken(ac.Hash)
		if !okU || !okH || strings.Contains(ac.Username, ":") {
			log.Printf("[proxy] %s: stored basic_auth credentials are not renderable; denying all requests", ac.Subdomain)
			return failClosed
		}
		return fmt.Sprintf(`        basic_auth {
            %s %s
        }
`, user, hash)
	case "api_key":
		if ac.Hash == "" {
			return "" // no key stored — skip protection to avoid malformed Caddy config
		}
		key, ok := caddyToken(ac.Hash)
		if !ok {
			log.Printf("[proxy] %s: stored api key is not renderable; denying all requests", ac.Subdomain)
			return failClosed
		}
		return fmt.Sprintf(`        @unauthorized not header X-Api-Key %s
        respond @unauthorized "Unauthorized" 401
`, key)
	case "user":
		if !validSubdomain.MatchString(ac.Subdomain) {
			return failClosed
		}
		// copy_headers includes Set-Cookie so AuthCheck can issue the
		// tenant-scoped SSO cookie on the first handoff (see
		// httphandler.AuthCheck — C-1 fix).
		return fmt.Sprintf(`        forward_auth localhost:%d {
            uri /internal/auth-check?subdomain=%s
            copy_headers X-OpenBerth-User Set-Cookie
        }
`, p.cfg.Port, ac.Subdomain)
	}
	return ""
}

// composeFQDN returns the customer-visible deploy hostname for `subdomain`,
// keyed off the install-time URL shape:
//
//   FlatURLs=false (default):  <subdomain>.<Domain>
//                              e.g. "blog" + "acme.example.com" → "blog.acme.example.com"
//   FlatURLs=true:             <subdomain>-<workspace>.<apex>
//                              e.g. "blog" + "acme.example.com" → "blog-acme.example.com"
//
// The flat shape places every deploy exactly one DNS label below
// the apex, so a single `*.<apex>` wildcard cert covers every
// deploy across every workspace.
func (p *ProxyManager) composeFQDN(subdomain string) string {
	if !p.cfg.FlatURLs {
		return subdomain + "." + p.cfg.Domain
	}
	// Split Domain into <workspace>.<apex> at the leftmost dot.
	// If the Domain has no dot (single-label local dev install),
	// fall back to the nested shape — there's no apex to share.
	dot := strings.Index(p.cfg.Domain, ".")
	if dot < 0 {
		return subdomain + "." + p.cfg.Domain
	}
	workspace := p.cfg.Domain[:dot]
	apex := p.cfg.Domain[dot+1:]
	return subdomain + "-" + workspace + "." + apex
}

// SubdomainFromHost is the inverse of composeFQDN: it returns the deploy
// subdomain that host (lower-case, without port) addresses on this install,
// honoring the URL shape (nested or flat), or false if host is not a
// deployment host.
func (p *ProxyManager) SubdomainFromHost(host string) (string, bool) {
	suffix := "." + p.cfg.Domain
	if p.cfg.FlatURLs {
		if dot := strings.Index(p.cfg.Domain, "."); dot >= 0 {
			suffix = "-" + p.cfg.Domain[:dot] + "." + p.cfg.Domain[dot+1:]
		}
	}
	if !strings.HasSuffix(host, suffix) {
		return "", false
	}
	sub := strings.TrimSuffix(host, suffix)
	if !validSubdomain.MatchString(sub) {
		return "", false
	}
	return sub, true
}

// DeployURL returns the full scheme+host URL for a deploy, honoring
// the install-time URL shape (FlatURLs) and the install-time scheme
// (Insecure). Callers outside this package use this so there's one
// place that knows how a deploy URL is composed.
func (p *ProxyManager) DeployURL(subdomain string) string {
	scheme := "https"
	if p.cfg.Insecure {
		scheme = "http"
	}
	return scheme + "://" + p.composeFQDN(subdomain)
}

// siteHeader renders the site address line plus the directives every
// generated site shares: TLS mode and the access log. The log redacts the
// X-Api-Key request header and the one-time SSO handoff token so neither
// lands on disk; the JSON shape the bandwidth tracker reads is unchanged.
func (p *ProxyManager) siteHeader(fqdn string) string {
	siteAddr := fqdn
	tlsDirective := ""
	if p.cfg.Insecure {
		siteAddr = "http://" + fqdn
	} else if p.cfg.CloudflareProxy {
		tlsDirective = "    tls internal\n"
	}
	return fmt.Sprintf(`%s {
%s    log {
        output file %s {
            roll_size 50MiB
            roll_keep 3
            roll_keep_for 72h
        }
        format filter {
            wrap json
            fields {
                request>headers>X-Api-Key delete
                request>uri query {
                    delete __berth_sso
                }
            }
        }
    }
`, siteAddr, tlsDirective, p.cfg.CaddyAccessLog)
}

// buildSiteConfig renders a deployment's site block.
//
// Everything that decides whether a request reaches the app sits inside one
// route block, so it runs in the order written. (At the top level Caddy
// sorts directives by its own order, which put `respond` after `handle` and
// made the api_key check unreachable.) The route first drops any
// client-supplied X-OpenBerth-User header — only forward_auth may set it —
// then applies access control, then proxies.
func (p *ProxyManager) buildSiteConfig(fqdn, authBlock, subdomain string, hostPort int) string {
	return fmt.Sprintf(`# Auto-generated by OpenBerth
%s    header {
        X-OpenBerth-Deploy %s
        -Server
        ?X-Content-Type-Options "nosniff"
        ?X-Frame-Options "SAMEORIGIN"
        ?Referrer-Policy "no-referrer"
    }
    route {
        request_header -X-OpenBerth-User
%s        handle /_data/* {
            reverse_proxy localhost:%d
        }
        handle {
            reverse_proxy localhost:%d
            encode gzip
        }
    }
}
`, p.siteHeader(fqdn), subdomain, authBlock, p.cfg.Port, hostPort)
}

func (p *ProxyManager) AddRoute(subdomain string, hostPort int, ac *AccessControl) string {
	if !validSubdomain.MatchString(subdomain) {
		log.Printf("[proxy] refusing to write route for invalid subdomain %q", subdomain)
		return ""
	}
	fqdn := p.composeFQDN(subdomain)
	authBlock := p.buildAuthBlock(ac)
	siteConfig := p.buildSiteConfig(fqdn, authBlock, subdomain, hostPort)

	filePath := filepath.Join(p.cfg.CaddySitesDir, subdomain+".caddy")
	os.WriteFile(filePath, []byte(siteConfig), os.FileMode(p.cfg.ProxySiteConfigMode))
	p.reload()

	scheme := "https"
	if p.cfg.Insecure {
		scheme = "http"
	}
	return scheme + "://" + fqdn
}

func (p *ProxyManager) AddRouteNoReload(subdomain string, hostPort int, ac *AccessControl) {
	if !validSubdomain.MatchString(subdomain) {
		log.Printf("[proxy] refusing to write route for invalid subdomain %q", subdomain)
		return
	}
	fqdn := p.composeFQDN(subdomain)
	authBlock := p.buildAuthBlock(ac)
	siteConfig := p.buildSiteConfig(fqdn, authBlock, subdomain, hostPort)

	filePath := filepath.Join(p.cfg.CaddySitesDir, subdomain+".caddy")
	os.WriteFile(filePath, []byte(siteConfig), os.FileMode(p.cfg.ProxySiteConfigMode))
}

func (p *ProxyManager) RemoveRoute(subdomain string) {
	if !validSubdomain.MatchString(subdomain) {
		return
	}
	filePath := filepath.Join(p.cfg.CaddySitesDir, subdomain+".caddy")
	os.Remove(filePath)
	p.reload()
}

// Reload triggers Caddy to reload its configuration.
func (p *ProxyManager) Reload() {
	p.reload()
}

// ListCaddyFiles returns all .caddy filenames (without extension) in the sites directory.
func (p *ProxyManager) ListCaddyFiles() []string {
	entries, err := os.ReadDir(p.cfg.CaddySitesDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".caddy" {
			names = append(names, strings.TrimSuffix(e.Name(), ".caddy"))
		}
	}
	return names
}

// BlockRouteNoReload overwrites a site's Caddy config to serve 503 (quota exceeded)
// while keeping /_data/* functional. The deployment's access control stays in
// force (ac may be nil for public deployments), so a protected deployment's
// /_data store does not become public while blocked. Does not trigger a
// Caddy reload.
func (p *ProxyManager) BlockRouteNoReload(subdomain string, ac *AccessControl) {
	if !validSubdomain.MatchString(subdomain) {
		log.Printf("[proxy] refusing to write route for invalid subdomain %q", subdomain)
		return
	}
	fqdn := p.composeFQDN(subdomain)
	siteConfig := fmt.Sprintf(`# Auto-generated by OpenBerth (BLOCKED — bandwidth quota exceeded)
%s    route {
        request_header -X-OpenBerth-User
%s        handle /_data/* {
            reverse_proxy localhost:%d
        }
        respond "Bandwidth quota exceeded" 503
    }
}
`, p.siteHeader(fqdn), p.buildAuthBlock(ac), p.cfg.Port)

	filePath := filepath.Join(p.cfg.CaddySitesDir, subdomain+".caddy")
	os.WriteFile(filePath, []byte(siteConfig), os.FileMode(p.cfg.ProxySiteConfigMode))
}

// NormalizeSiteFileModes chmods every existing .caddy file under CaddySitesDir
// to the configured ProxySiteConfigMode. Called once at startup so that files
// written by prior releases (with world-readable 0644) are tightened in place
// without waiting for a deploy/update cycle to rewrite them.
func (p *ProxyManager) NormalizeSiteFileModes() {
	entries, err := os.ReadDir(p.cfg.CaddySitesDir)
	if err != nil {
		return
	}
	mode := os.FileMode(p.cfg.ProxySiteConfigMode)
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".caddy" {
			continue
		}
		os.Chmod(filepath.Join(p.cfg.CaddySitesDir, e.Name()), mode)
	}
}

// UpgradeSiteConfigsForSSO rewrites existing .caddy files that were created
// by a pre-C-1 binary so their user-mode forward_auth block relays the new
// tenant-scoped Set-Cookie header back to the browser. Without this the SSO
// handoff AuthCheck installs on first visit gets silently dropped by Caddy,
// and the tenant immediately redirects back through /auth/sso-redirect —
// producing an infinite redirect loop on any protected deploy whose config
// predates the upgrade.
//
// The patch is a precise line-level replacement (exact string match, not a
// regex) so custom-edited configs aren't touched outside the one line we
// shipped. Running the function against an already-upgraded file is a no-op
// — the target line doesn't exist any more, the scan skips it, nothing is
// written. Caddy is reloaded once at the end if any file changed.
func (p *ProxyManager) UpgradeSiteConfigsForSSO() {
	entries, err := os.ReadDir(p.cfg.CaddySitesDir)
	if err != nil {
		return
	}
	const oldLine = "        copy_headers X-OpenBerth-User\n"
	const newLine = "        copy_headers X-OpenBerth-User Set-Cookie\n"
	changed := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".caddy" {
			continue
		}
		path := filepath.Join(p.cfg.CaddySitesDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if !strings.Contains(string(data), oldLine) {
			continue
		}
		patched := strings.Replace(string(data), oldLine, newLine, 1)
		if err := os.WriteFile(path, []byte(patched), os.FileMode(p.cfg.ProxySiteConfigMode)); err != nil {
			continue
		}
		changed++
	}
	if changed > 0 {
		p.reload()
	}
}

// RemoveAllRoutes removes all .caddy files from the sites directory and reloads Caddy.
// Used before restore to clean slate.
func (p *ProxyManager) RemoveAllRoutes() {
	entries, err := os.ReadDir(p.cfg.CaddySitesDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".caddy" {
			os.Remove(filepath.Join(p.cfg.CaddySitesDir, e.Name()))
		}
	}
	p.reload()
}

// RemoveRouteNoReload removes a Caddy config file without triggering a reload.
func (p *ProxyManager) RemoveRouteNoReload(subdomain string) {
	if !validSubdomain.MatchString(subdomain) {
		return
	}
	filePath := filepath.Join(p.cfg.CaddySitesDir, subdomain+".caddy")
	os.Remove(filePath)
}

func (p *ProxyManager) reload() {
	if err := exec.Command("systemctl", "reload", "caddy").Run(); err != nil {
		exec.Command("caddy", "reload", "--config", "/etc/caddy/Caddyfile").Run()
	}
}
