package httphandler

import (
	"encoding/json"
	"log"
	"strings"

	"github.com/AmirSoleimani/openberth/apps/server/internal/service"
	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// oidcIdentity is what a verified ID token tells us about the person.
type oidcIdentity struct {
	Issuer      string
	Subject     string
	Username    string // email if present, else preferred_username (unchanged from earlier releases)
	DisplayName string
	FromEmail   bool // Username came from the email claim
	Unverified  bool // the IdP explicitly said email_verified = false
	Verified    bool // the IdP explicitly said email_verified = true
}

// claimIsTrue reports whether a JSON claim is explicitly true (boolean or
// the string "true").
func claimIsTrue(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "true", `"true"`:
		return true
	}
	return false
}

// claimIsFalse reports whether a JSON claim is explicitly false. IdPs encode
// email_verified as a boolean or, in some cases, the string "false"; an
// absent claim is not "false".
func claimIsFalse(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "false", `"false"`:
		return true
	}
	return false
}

// resolveOIDCUser maps a verified SSO identity to an account. It returns the
// user, or a message to show on the login page when the login is refused.
//
// Accounts are bound to the IdP's stable identity (issuer + subject) on
// SSO login. Earlier releases matched by user name alone, so any IdP
// account whose email or preferred_username equalled an existing user name
// was logged in as that user — including the installer-created local
// "admin" via a self-chosen IdP username. Linking rules are in linkAllowed;
// with the "oidc.strict_linking" setting they require a verified email.
func (h *Handlers) resolveOIDCUser(id oidcIdentity) (*store.User, string) {
	if u, _ := h.svc.Store.GetUserByOIDC(id.Issuer, id.Subject); u != nil {
		return u, ""
	}

	existing, _ := h.svc.Store.GetUserByName(id.Username)
	if existing == nil {
		newUser := &store.User{
			ID:              "usr_" + service.RandomHex(8),
			Name:            id.Username,
			APIKey:          service.NewAPIKey(),
			Role:            "user",
			MaxDeployments:  h.svc.Cfg.DefaultMaxDeploy,
			DefaultTTLHours: h.svc.Cfg.DefaultTTLHours,
			DisplayName:     id.DisplayName,
		}
		if err := h.svc.Store.CreateUser(newUser); err != nil {
			log.Printf("[oidc] Failed to create user '%s': %v", id.Username, err)
			return nil, ""
		}
		h.svc.Store.BindOIDC(newUser.ID, id.Issuer, id.Subject)
		log.Printf("[oidc] Auto-registered user '%s' via SSO", id.Username)
		return newUser, ""
	}

	strict := h.strictOIDCLinking()
	boundIssuer, boundSubject, _ := h.svc.Store.GetOIDCBinding(existing.ID)
	if boundSubject != "" && boundIssuer == id.Issuer {
		// Same IdP, different subject. When the IdP explicitly vouches for
		// the email (email_verified = true), this is almost always the IdP
		// client being re-created (subjects can be issued per client), so
		// re-link unless strict linking is on.
		if strict || !id.FromEmail || !id.Verified {
			log.Printf("[oidc] Refused login: '%s' is linked to a different identity at %s; presented issuer=%q subject=%q (an admin can reset the link with DELETE /api/admin/users/{name}/sso-link or set it with PUT)", id.Username, id.Issuer, id.Issuer, id.Subject)
			return nil, "This account is linked to a different SSO identity. An administrator can reset the link."
		}
		log.Printf("[oidc] Re-linking '%s' to a new subject at %s (verified email)", id.Username, id.Issuer)
	} else if !linkAllowed(existing, id, strict) {
		log.Printf("[oidc] Refused to auto-link SSO identity issuer=%q subject=%q to existing account '%s' (role=%s, fromEmail=%v, verified=%v, unverified=%v, strict=%v); an admin can link it explicitly with PUT /api/admin/users/{name}/sso-link",
			id.Issuer, id.Subject, existing.Name, existing.Role, id.FromEmail, id.Verified, id.Unverified, strict)
		return nil, "This account can't be linked to SSO automatically. Ask an administrator."
	}
	if err := h.svc.Store.SetOIDCBinding(existing.ID, id.Issuer, id.Subject); err != nil {
		log.Printf("[oidc] Failed to bind '%s': %v", existing.Name, err)
		return nil, ""
	}
	return existing, ""
}

// strictOIDCLinking reports whether the admin opted into strict linking.
func (h *Handlers) strictOIDCLinking() bool {
	v, _ := h.svc.Store.GetSetting("oidc.strict_linking")
	return v == "true"
}

// linkAllowed decides whether an existing account that is not yet bound to
// this IdP may be linked to the presented identity (first SSO login after
// upgrading, or after an IdP switch).
//
// Default (compatible with earlier releases):
//   - identities named by email link as before;
//   - a preferred_username-only identity (no email claim) may not claim an
//     admin account that has a local password — that was the path to taking
//     over the installer-created "admin" with a self-chosen IdP username.
//
// Strict (oidc.strict_linking = "true"): only an email the IdP explicitly
// marks verified may link an existing account.
func linkAllowed(u *store.User, id oidcIdentity, strict bool) bool {
	if strict {
		return id.FromEmail && id.Verified
	}
	if id.FromEmail {
		return true
	}
	return u.Role != "admin" || u.PasswordHash == ""
}
