package management

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCOptions configures OIDC Authorization Code + PKCE sign-in for the
// management UI and OAuth 2.0 JWT validation on the MCP endpoint.
type OIDCOptions struct {
	Issuer       string
	Audience     string
	ClientID     string
	ClientSecret string
	AdminRole    string
	RolesClaim   string
	Scope        string
	RedirectURL  string
	PublicMCPURL string
}

type pendingAuth struct {
	nonce    string
	verifier string
	expires  time.Time
}

type oidcClient struct {
	opts     OIDCOptions
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
	mu       sync.Mutex
	pending  map[string]pendingAuth
}

func newOIDCClient(ctx context.Context, opts OIDCOptions) (*oidcClient, error) {
	if opts.Issuer == "" || opts.Audience == "" || opts.ClientID == "" || opts.ClientSecret == "" {
		return nil, errors.New("OIDC issuer, audience, client ID and client secret are required")
	}
	if opts.AdminRole == "" {
		opts.AdminRole = "mcp-admin"
	}
	if opts.RolesClaim == "" {
		opts.RolesClaim = "roles"
	}
	if opts.Scope == "" {
		opts.Scope = "mcp:tools"
	}
	provider, err := oidc.NewProvider(ctx, opts.Issuer)
	if err != nil {
		return nil, err
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: opts.ClientID})
	oauth := oauth2.Config{
		ClientID:     opts.ClientID,
		ClientSecret: opts.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  opts.RedirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "profile"},
	}
	return &oidcClient{
		opts:     opts,
		verifier: verifier,
		oauth:    oauth,
		pending:  map[string]pendingAuth{},
	}, nil
}

func (c *oidcClient) startLogin(w http.ResponseWriter, r *http.Request, secure bool) {
	state, nonce := randomValue(), randomValue()
	verifier := randomCodeVerifier()
	c.mu.Lock()
	for k, p := range c.pending {
		if time.Now().After(p.expires) {
			delete(c.pending, k)
		}
	}
	if len(c.pending) >= 1024 {
		c.mu.Unlock()
		http.Error(w, "Sign-in capacity reached", http.StatusServiceUnavailable)
		return
	}
	c.pending[state] = pendingAuth{nonce: nonce, verifier: verifier, expires: time.Now().Add(10 * time.Minute)}
	c.mu.Unlock()

	// #nosec G124 -- Secure is false only on loopback HTTP development listeners; Lax is required for OIDC redirect.
	http.SetCookie(w, &http.Cookie{Name: "gateway_oidc", Value: state, Path: "/auth/callback", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: 600})
	cfg := c.oauth
	if cfg.RedirectURL == "" {
		cfg.RedirectURL = requestOrigin(r) + "/auth/callback"
	}
	authURL := cfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

type oidcIdentity struct {
	Subject string
	Roles   []string
	Admin   bool
}

func (c *oidcClient) finishCallback(w http.ResponseWriter, r *http.Request, secure bool) (oidcIdentity, int, error) {
	cookie, err := r.Cookie("gateway_oidc")
	state := r.URL.Query().Get("state")
	if err != nil || state == "" || cookie.Value != state {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("invalid OIDC state")
	}
	// #nosec G124 -- Secure is false only on loopback HTTP development listeners.
	http.SetCookie(w, &http.Cookie{Name: "gateway_oidc", Value: "", Path: "/auth/callback", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: -1})

	c.mu.Lock()
	pending, ok := c.pending[state]
	delete(c.pending, state)
	c.mu.Unlock()
	if !ok || time.Now().After(pending.expires) {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("expired OIDC state")
	}
	return c.exchangeAndVerify(r, pending)
}

func (c *oidcClient) exchangeAndVerify(r *http.Request, pending pendingAuth) (oidcIdentity, int, error) {
	code := r.URL.Query().Get("code")
	if code == "" {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("missing authorization code")
	}
	cfg := c.oauth
	if cfg.RedirectURL == "" {
		cfg.RedirectURL = requestOrigin(r) + "/auth/callback"
	}
	tok, err := cfg.Exchange(r.Context(), code, oauth2.VerifierOption(pending.verifier))
	if err != nil {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("OIDC token exchange failed")
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("missing ID token")
	}
	idToken, err := c.verifier.Verify(r.Context(), rawID)
	sub := ""
	if idToken != nil {
		sub = strings.TrimSpace(idToken.Subject)
	}
	if err != nil || idToken.Nonce != pending.nonce || sub == "" || strings.EqualFold(sub, "global") {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("invalid ID token")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return oidcIdentity{}, http.StatusUnauthorized, errors.New("invalid ID token claims")
	}
	roles := claimStrings(claims[c.opts.RolesClaim])
	return oidcIdentity{Subject: sub, Roles: roles, Admin: slices.Contains(roles, c.opts.AdminRole)}, http.StatusOK, nil
}

func randomCodeVerifier() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func claimStrings(raw any) []string {
	switch v := raw.(type) {
	case string:
		return strings.Fields(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return slices.Clone(v)
	default:
		return nil
	}
}

var _ = sha256.Size

func (a *App) tryDispatchOIDC(w http.ResponseWriter, r *http.Request) bool {
	client := a.oidc.Load()
	if client == nil || (r.URL.Path != "/login" && r.URL.Path != "/auth/callback") {
		return false
	}
	if r.URL.Path == "/login" && r.Method == http.MethodGet {
		if s, ok := a.current(r); ok {
			target := "/my"
			if s.admin {
				target = "/"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return true
		}
		client.startLogin(w, r, a.secureCookies)
		return true
	}
	if r.URL.Path == "/auth/callback" && r.Method == http.MethodGet {
		ident, status, err := client.finishCallback(w, r, a.secureCookies)
		if err != nil {
			http.Error(w, err.Error(), status)
			return true
		}
		a.revoke(r)
		a.repo.recordUserLogin(ident.Subject)
		isAdmin := a.isEffectiveOIDCAdmin(ident)
		if _, ok := a.newUserSession(w, isAdmin, ident.Subject, ident.Roles); !ok {
			http.Error(w, "Session capacity reached", http.StatusServiceUnavailable)
			return true
		}
		target := "/my"
		if isAdmin {
			target = "/"
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return true
	}
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	return true
}

func (a *App) isEffectiveOIDCAdmin(ident oidcIdentity) bool {
	if ident.Admin {
		return true
	}
	u, ok, err := a.repo.getUser(ident.Subject)
	return err == nil && ok && u.GatewayAdmin
}
