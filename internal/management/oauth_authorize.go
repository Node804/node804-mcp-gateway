package management

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"go.laravel.com/hash"
	"golang.org/x/oauth2"
)

type oauthAuthParams struct {
	ClientID    string
	ClientName  string
	RedirectURI string
	Challenge   string
	Scope       string
	State       string
}

func setOAuthPageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (b *oauthBroker) parseAuthParams(r *http.Request, requireResponseType bool) (oauthAuthParams, error) {
	q := r.URL.Query()
	get := func(k string) string {
		if r.Method == http.MethodPost {
			return r.PostFormValue(k)
		}
		return q.Get(k)
	}
	if requireResponseType && get("response_type") != "code" {
		return oauthAuthParams{}, errors.New("response_type=code is required.")
	}
	clientID := strings.TrimSpace(get("client_id"))
	redirectURI := strings.TrimSpace(get("redirect_uri"))
	challenge := strings.TrimSpace(get("code_challenge"))
	if requireResponseType && get("code_challenge_method") != "S256" {
		return oauthAuthParams{}, errors.New("PKCE code_challenge_method=S256 is required.")
	}
	if clientID == "" || redirectURI == "" || challenge == "" {
		return oauthAuthParams{}, errors.New("client_id, redirect_uri, and code_challenge are required.")
	}
	client, ok, err := b.app.repo.getOAuthClient(clientID)
	if err != nil || !ok || !slices.Contains(client.RedirectURIs, redirectURI) {
		return oauthAuthParams{}, errors.New("Unknown client_id or unregistered redirect_uri.")
	}
	scope := strings.TrimSpace(get("scope"))
	if scope == "" {
		scope = "mcp:tools"
	}
	return oauthAuthParams{
		ClientID:    clientID,
		ClientName:  client.ClientName,
		RedirectURI: redirectURI,
		Challenge:   challenge,
		Scope:       scope,
		State:       get("state"),
	}, nil
}

func (b *oauthBroker) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		params, err := b.parseAuthParams(r, true)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b.renderLogin(w, params, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	params, err := b.parseAuthParams(r, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch r.PostFormValue("action") {
	case "local_login":
		b.handleLocalLogin(w, r, params)
	case "ext_oidc":
		b.startExternalOIDC(w, r, params)
	case "approve", "deny":
		b.handleConsentDecision(w, r, params)
	default:
		http.Error(w, "Invalid action", http.StatusBadRequest)
	}
}

func (b *oauthBroker) handleLocalLogin(w http.ResponseWriter, r *http.Request, params oauthAuthParams) {
	if b.app.loginLimited(r) {
		b.renderLogin(w, params, "Too many sign-in attempts. Try again later.", http.StatusTooManyRequests)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	if username == "" || strings.EqualFold(username, "global") || password == "" {
		b.app.failedLogin(r)
		b.renderLogin(w, params, "Invalid username or password.", http.StatusUnauthorized)
		return
	}
	u, ok, err := b.app.repo.getUser(username)
	if err != nil || !ok || !u.HasPassword || len(password) > 72 || !hash.Check(password, u.PasswordHash) {
		b.app.failedLogin(r)
		b.renderLogin(w, params, "Invalid username or password.", http.StatusUnauthorized)
		return
	}
	b.app.repo.recordUserLogin(u.Subject)
	b.issueConsentPage(w, params, u.Subject)
}

func (b *oauthBroker) startExternalOIDC(w http.ResponseWriter, r *http.Request, params oauthAuthParams) {
	ext := b.app.oidc.Load()
	if ext == nil {
		b.renderLogin(w, params, "External OIDC is not active.", http.StatusBadRequest)
		return
	}
	state, nonce := randomValue(), randomValue()
	verifier := randomCodeVerifier()
	b.mu.Lock()
	for k, p := range b.extPending {
		if time.Now().After(p.Expires) {
			delete(b.extPending, k)
		}
	}
	if len(b.extPending) >= 1024 {
		b.mu.Unlock()
		http.Error(w, "Sign-in capacity reached", http.StatusServiceUnavailable)
		return
	}
	b.extPending[state] = oauthExtPending{
		ClientID:    params.ClientID,
		RedirectURI: params.RedirectURI,
		Challenge:   params.Challenge,
		Scope:       params.Scope,
		State:       params.State,
		Nonce:       nonce,
		Verifier:    verifier,
		Expires:     time.Now().Add(10 * time.Minute),
	}
	b.mu.Unlock()

	cfg := ext.oauth
	cfg.RedirectURL = b.baseURL(r) + "/oauth/oidc/callback"
	authURL := cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (b *oauthBroker) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	ext := b.app.oidc.Load()
	if ext == nil {
		http.Error(w, "External OIDC is not active.", http.StatusNotFound)
		return
	}
	state := r.URL.Query().Get("state")
	b.mu.Lock()
	pending, ok := b.extPending[state]
	if ok {
		delete(b.extPending, state)
	}
	b.mu.Unlock()
	if !ok || time.Now().After(pending.Expires) {
		http.Error(w, "Invalid or expired OIDC state.", http.StatusBadRequest)
		return
	}
	cfg := ext.oauth
	cfg.RedirectURL = b.baseURL(r) + "/oauth/oidc/callback"
	tok, err := cfg.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		http.Error(w, "OIDC token exchange failed.", http.StatusBadGateway)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idTok, err := ext.verifier.Verify(r.Context(), rawID)
	if err != nil || subtle.ConstantTimeCompare([]byte(idTok.Nonce), []byte(pending.Nonce)) != 1 {
		http.Error(w, "OIDC ID token verification failed.", http.StatusUnauthorized)
		return
	}
	sub := strings.TrimSpace(idTok.Subject)
	if sub == "" || strings.EqualFold(sub, "global") {
		http.Error(w, "Invalid OIDC subject.", http.StatusForbidden)
		return
	}
	// Prevent an external OIDC subject from colliding with a local password user.
	if u, exists, err := b.app.repo.getUser(sub); err != nil || (exists && u.HasPassword) {
		http.Error(w, "Subject collides with a local password account.", http.StatusForbidden)
		return
	}
	b.app.repo.recordUserLogin(sub)
	client, _, _ := b.app.repo.getOAuthClient(pending.ClientID)
	b.issueConsentPage(w, oauthAuthParams{
		ClientID:    pending.ClientID,
		ClientName:  client.ClientName,
		RedirectURI: pending.RedirectURI,
		Challenge:   pending.Challenge,
		Scope:       pending.Scope,
		State:       pending.State,
	}, sub)
}

func (b *oauthBroker) issueConsentPage(w http.ResponseWriter, params oauthAuthParams, subject string) {
	ticket := randomValue()
	b.mu.Lock()
	for k, c := range b.consents {
		if time.Now().After(c.Expires) {
			delete(b.consents, k)
		}
	}
	b.consents[ticket] = oauthConsentTicket{
		ClientID:    params.ClientID,
		ClientName:  params.ClientName,
		RedirectURI: params.RedirectURI,
		Challenge:   params.Challenge,
		Scope:       params.Scope,
		State:       params.State,
		Subject:     subject,
		Expires:     time.Now().Add(5 * time.Minute),
	}
	b.mu.Unlock()
	setOAuthPageHeaders(w)
	w.WriteHeader(http.StatusOK)
	_ = oauthAuthTmpl.Execute(w, map[string]any{
		"Ticket":      ticket,
		"Subject":     subject,
		"ClientID":    params.ClientID,
		"ClientName":  params.ClientName,
		"RedirectURI": params.RedirectURI,
		"Challenge":   params.Challenge,
		"Scope":       params.Scope,
		"State":       params.State,
	})
}

func (b *oauthBroker) handleConsentDecision(w http.ResponseWriter, r *http.Request, params oauthAuthParams) {
	ticketID := r.PostFormValue("ticket")
	b.mu.Lock()
	ticket, ok := b.consents[ticketID]
	if ok {
		delete(b.consents, ticketID)
	}
	b.mu.Unlock()
	if !ok || time.Now().After(ticket.Expires) || ticket.ClientID != params.ClientID || ticket.RedirectURI != params.RedirectURI || ticket.Challenge != params.Challenge {
		http.Error(w, "Invalid or expired consent session.", http.StatusBadRequest)
		return
	}
	u, err := url.Parse(ticket.RedirectURI)
	if err != nil {
		http.Error(w, "Invalid redirect URI.", http.StatusBadRequest)
		return
	}
	q := u.Query()
	if ticket.State != "" {
		q.Set("state", ticket.State)
	}
	if r.PostFormValue("action") != "approve" {
		q.Set("error", "access_denied")
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	code := randomValue()
	b.mu.Lock()
	b.codes[code] = oauthCode{
		ClientID:    ticket.ClientID,
		RedirectURI: ticket.RedirectURI,
		Challenge:   ticket.Challenge,
		Subject:     ticket.Subject,
		Scope:       ticket.Scope,
		Expires:     time.Now().Add(5 * time.Minute),
	}
	b.mu.Unlock()
	q.Set("code", code)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (b *oauthBroker) renderLogin(w http.ResponseWriter, params oauthAuthParams, errMsg string, status int) {
	setOAuthPageHeaders(w)
	w.WriteHeader(status)
	_ = oauthAuthTmpl.Execute(w, map[string]any{
		"ClientID":        params.ClientID,
		"ClientName":      params.ClientName,
		"RedirectURI":     params.RedirectURI,
		"Challenge":       params.Challenge,
		"Scope":           params.Scope,
		"State":           params.State,
		"Error":           errMsg,
		"HasExternalOIDC": b.app.oidc.Load() != nil,
	})
}
