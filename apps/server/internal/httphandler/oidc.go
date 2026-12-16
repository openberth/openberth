package httphandler

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/AmirSoleimani/openberth/apps/server/internal/service"
)

type oidcConfig struct {
	provider  *oidc.Provider
	oauth2Cfg oauth2.Config
	verifier  *oidc.IDTokenVerifier
}

func (h *Handlers) loadOIDCConfig() (*oidcConfig, error) {
	issuer, _ := h.svc.Store.GetSetting("oidc.issuer")
	clientID, _ := h.svc.Store.GetSetting("oidc.client_id")
	clientSecret, _ := h.svc.Store.GetSetting("oidc.client_secret")

	if issuer == "" || clientID == "" {
		return nil, nil
	}

	ctx := context.Background()
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}

	callbackURL := h.svc.Cfg.BaseURL + "/auth/oidc/callback"

	return &oidcConfig{
		provider: provider,
		oauth2Cfg: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  callbackURL,
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
	}, nil
}

// OIDCStart initiates the OIDC login flow.
func (h *Handlers) OIDCStart(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.loadOIDCConfig()
	if err != nil {
		log.Printf("[oidc] Failed to load config: %v", err)
		jsonErr(w, 500, "OIDC configuration error.")
		return
	}
	if cfg == nil {
		jsonErr(w, 400, "OIDC/SSO is not configured.")
		return
	}

	state := service.RandomHex(16)
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(legacyOIDCStateCookie, hostOIDCStateCookie),
		Value:    state,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	// Store redirect/callback params for after OIDC callback
	params := r.URL.Query().Get("redirect") + "|" + r.URL.Query().Get("callback")
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(legacyOIDCParamsCookie, hostOIDCParamsCookie),
		Value:    params,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	authURL := cfg.oauth2Cfg.AuthCodeURL(state)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// OIDCCallback handles the OIDC provider callback.
func (h *Handlers) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.loadOIDCConfig()
	if err != nil || cfg == nil {
		jsonErr(w, 500, "OIDC configuration error.")
		return
	}

	// Verify state
	state, ok := firstCookie(r, hostOIDCStateCookie, legacyOIDCStateCookie)
	if !ok || state == "" || state != r.URL.Query().Get("state") {
		jsonErr(w, 400, "Invalid OIDC state.")
		return
	}

	// Clear state cookie
	h.expireOIDCCookies(w, false)

	// Exchange code for tokens
	ctx := context.Background()
	token, err := cfg.oauth2Cfg.Exchange(ctx, r.URL.Query().Get("code"))
	if err != nil {
		log.Printf("[oidc] Token exchange failed: %v", err)
		jsonErr(w, 400, "Failed to exchange OIDC code.")
		return
	}

	// Verify ID token
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		jsonErr(w, 400, "No id_token in OIDC response.")
		return
	}
	idToken, err := cfg.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		log.Printf("[oidc] ID token verification failed: %v", err)
		jsonErr(w, 400, "Failed to verify OIDC token.")
		return
	}

	// Extract claims
	var claims struct {
		Email         string          `json:"email"`
		EmailVerified json.RawMessage `json:"email_verified"`
		Username      string          `json:"preferred_username"`
		Name          string          `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		jsonErr(w, 500, "Failed to parse OIDC claims.")
		return
	}

	// Get redirect/callback params cookie (needed for error redirects)
	params, _ := firstCookie(r, hostOIDCParamsCookie, legacyOIDCParamsCookie)

	// Validate email domain restriction
	allowedDomains, _ := h.svc.Store.GetSetting("oidc.allowed_domains")
	if allowedDomains != "" {
		email := claims.Email
		if email == "" {
			h.redirectToLoginWithError(w, r, params, "Your account has no email address.")
			return
		}
		parts := strings.SplitN(email, "@", 2)
		if len(parts) != 2 {
			h.redirectToLoginWithError(w, r, params, "Invalid email format.")
			return
		}
		domain := strings.ToLower(parts[1])
		allowed := false
		for _, d := range strings.Split(allowedDomains, ",") {
			if strings.TrimSpace(strings.ToLower(d)) == domain {
				allowed = true
				break
			}
		}
		if !allowed {
			log.Printf("[oidc] Rejected login from domain '%s' (user: %s)", domain, email)
			h.redirectToLoginWithError(w, r, params, "Your email domain is not allowed.")
			return
		}
	}

	// Determine username (prefer email, fallback to preferred_username)
	username := claims.Email
	if username == "" {
		username = claims.Username
	}
	if username == "" {
		jsonErr(w, 400, "OIDC provider did not return email or username.")
		return
	}

	displayName := claims.Name
	if displayName == "" {
		displayName = username
	}

	// Find, link or create the account (see resolveOIDCUser).
	user, refusal := h.resolveOIDCUser(oidcIdentity{
		Issuer:      idToken.Issuer,
		Subject:     idToken.Subject,
		Username:    username,
		DisplayName: displayName,
		FromEmail:   claims.Email != "",
		Unverified:  claimIsFalse(claims.EmailVerified),
		Verified:    claimIsTrue(claims.EmailVerified),
	})
	if refusal != "" {
		h.redirectToLoginWithError(w, r, params, refusal)
		return
	}
	if user == nil {
		jsonErr(w, 500, "Failed to create user account.")
		return
	}

	// Create session
	h.createSession(w, user.ID)
	log.Printf("[oidc] User '%s' logged in via SSO", username)

	// Clear params cookie (already read above)
	h.expireOIDCCookies(w, true)

	redirect, callback := splitOIDCParams(params)

	if callback != "" && isAllowedCallback(callback) {
		h.redirectWithLoginCode(w, r, user.ID, callback)
		return
	}

	if redirect != "" && isLocalRedirect(redirect) {
		http.Redirect(w, r, redirect, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/gallery/", http.StatusFound)
}

func (h *Handlers) redirectToLoginWithError(w http.ResponseWriter, r *http.Request, params, errMsg string) {
	h.expireOIDCCookies(w, true)
	redirect, callback := splitOIDCParams(params)
	http.Redirect(w, r, loginErrorURL(redirect, callback, errMsg), http.StatusFound)
}

// splitOIDCParams decodes the "redirect|callback" value stored by OIDCStart.
func splitOIDCParams(params string) (redirect, callback string) {
	parts := strings.SplitN(params, "|", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

// expireOIDCCookies clears the state cookie (and the params cookie when
// withParams) under both the current and the legacy names.
func (h *Handlers) expireOIDCCookies(w http.ResponseWriter, withParams bool) {
	names := []string{legacyOIDCStateCookie}
	if withParams {
		names = append(names, legacyOIDCParamsCookie)
	}
	if !h.svc.Cfg.Insecure {
		names = append(names, hostOIDCStateCookie)
		if withParams {
			names = append(names, hostOIDCParamsCookie)
		}
	}
	for _, n := range names {
		expireCookie(w, n)
	}
}
