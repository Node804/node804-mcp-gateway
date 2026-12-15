package management

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxRegisteredOAuthClients = 256

type oauthClientRecord struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
	AuthMethod   string   `json:"token_endpoint_auth_method"`
	SecretHash   string   `json:"secret_hash,omitempty"`
	CreatedAt    string   `json:"created_at"`
}

type oauthCode struct {
	ClientID    string
	RedirectURI string
	Challenge   string
	Subject     string
	Scope       string
	Expires     time.Time
}

type oauthRefresh struct {
	ClientID string
	Subject  string
	Scope    string
	Expires  time.Time
}

type oauthConsentTicket struct {
	ClientID    string
	ClientName  string
	RedirectURI string
	Challenge   string
	Scope       string
	State       string
	Subject     string
	Expires     time.Time
}

type oauthExtPending struct {
	ClientID    string
	RedirectURI string
	Challenge   string
	Scope       string
	State       string
	Nonce       string
	Verifier    string
	Expires     time.Time
}

type oauthBroker struct {
	app          *App
	privKey      *ecdsa.PrivateKey
	kid          string
	publicMCPURL atomic.Value // string
	mu           sync.Mutex
	codes        map[string]oauthCode
	refreshes    map[string]oauthRefresh
	consents     map[string]oauthConsentTicket
	extPending   map[string]oauthExtPending
}

func newOAuthBroker(app *App, publicURL string) (*oauthBroker, error) {
	priv, kid, err := loadOrCreateOAuthKey(app.repo)
	if err != nil {
		return nil, err
	}
	b := &oauthBroker{
		app:        app,
		privKey:    priv,
		kid:        kid,
		codes:      map[string]oauthCode{},
		refreshes:  map[string]oauthRefresh{},
		consents:   map[string]oauthConsentTicket{},
		extPending: map[string]oauthExtPending{},
	}
	b.setPublicMCPURL(publicURL)
	return b, nil
}

func (b *oauthBroker) setPublicMCPURL(raw string) {
	b.publicMCPURL.Store(strings.TrimRight(strings.TrimSpace(raw), "/"))
}

func (b *oauthBroker) baseURL(r *http.Request) string {
	if s, _ := b.publicMCPURL.Load().(string); s != "" {
		return s
	}
	scheme := "http"
	if r != nil && r.TLS != nil {
		scheme = "https"
	}
	if r != nil && r.Host != "" {
		return scheme + "://" + r.Host
	}
	return "http://127.0.0.1:8081"
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func (b *oauthBroker) handleASMetadata(w http.ResponseWriter, r *http.Request) {
	base := b.baseURL(r)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/oauth/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"registration_endpoint":                 base + "/oauth/register",
		"jwks_uri":                              base + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"mcp:tools"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"},
	})
}

func (b *oauthBroker) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	raw, _ := b.privKey.PublicKey.Bytes()
	xBytes, yBytes := raw[1:33], raw[33:65]
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kty": "EC",
			"crv": "P-256",
			"alg": "ES256",
			"use": "sig",
			"kid": b.kid,
			"x":   base64.RawURLEncoding.EncodeToString(xBytes),
			"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		}},
	})
}

func (b *oauthBroker) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "Invalid form body.")
		return
	}
	grantType := r.PostFormValue("grant_type")
	switch grantType {
	case "authorization_code":
		b.exchangeCode(w, r)
	case "refresh_token":
		b.exchangeRefresh(w, r)
	default:
		oauthErrorJSON(w, http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant_type.")
	}
}

func (b *oauthBroker) verifyClientSecret(clientID, secret string) (oauthClientRecord, bool) {
	rec, ok, err := b.app.repo.getOAuthClient(clientID)
	if err != nil || !ok {
		return oauthClientRecord{}, false
	}
	if rec.AuthMethod == "client_secret_post" {
		sum := sha256.Sum256([]byte(secret))
		got := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(rec.SecretHash)) != 1 {
			return oauthClientRecord{}, false
		}
	}
	return rec, true
}

func (b *oauthBroker) exchangeCode(w http.ResponseWriter, r *http.Request) {
	clientID := r.PostFormValue("client_id")
	code := r.PostFormValue("code")
	redirectURI := r.PostFormValue("redirect_uri")
	verifier := r.PostFormValue("code_verifier")
	if _, ok := b.verifyClientSecret(clientID, r.PostFormValue("client_secret")); !ok {
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_client", "Invalid client credentials.")
		return
	}
	b.mu.Lock()
	entry, ok := b.codes[code]
	if ok {
		delete(b.codes, code)
	}
	b.mu.Unlock()
	if !ok || time.Now().After(entry.Expires) || entry.ClientID != clientID || entry.RedirectURI != redirectURI {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "Invalid or expired authorization code.")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(entry.Challenge)) != 1 {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "Invalid code_verifier.")
		return
	}
	b.issueTokens(w, r, clientID, entry.Subject, entry.Scope)
}

func (b *oauthBroker) exchangeRefresh(w http.ResponseWriter, r *http.Request) {
	clientID := r.PostFormValue("client_id")
	refreshTok := r.PostFormValue("refresh_token")
	if _, ok := b.verifyClientSecret(clientID, r.PostFormValue("client_secret")); !ok {
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_client", "Invalid client credentials.")
		return
	}
	b.mu.Lock()
	entry, ok := b.refreshes[refreshTok]
	if ok {
		delete(b.refreshes, refreshTok)
	}
	b.mu.Unlock()
	if !ok || time.Now().After(entry.Expires) || entry.ClientID != clientID {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "Invalid or expired refresh token.")
		return
	}
	b.issueTokens(w, r, clientID, entry.Subject, entry.Scope)
}

func (b *oauthBroker) issueTokens(w http.ResponseWriter, r *http.Request, clientID, subject, scope string) {
	base := b.baseURL(r)
	jwtTok, err := b.signAccessJWT(base, base+"/mcp", subject, scope, time.Hour)
	if err != nil {
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", "Could not sign token.")
		return
	}
	newRefresh := randomValue()
	b.mu.Lock()
	if len(b.refreshes) >= 4096 {
		for k, v := range b.refreshes {
			if time.Now().After(v.Expires) {
				delete(b.refreshes, k)
			}
		}
		if len(b.refreshes) >= 4096 {
			b.mu.Unlock()
			oauthErrorJSON(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Refresh token capacity reached.")
			return
		}
	}
	b.refreshes[newRefresh] = oauthRefresh{
		ClientID: clientID,
		Subject:  subject,
		Scope:    scope,
		Expires:  time.Now().Add(30 * 24 * time.Hour),
	}
	b.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  jwtTok,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": newRefresh,
		"scope":         scope,
	})
}

func (b *oauthBroker) signAccessJWT(issuer, audience, subject, scope string, ttl time.Duration) (string, error) {
	now := time.Now().Unix()
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": b.kid})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss":   issuer,
		"aud":   audience,
		"sub":   subject,
		"scope": scope,
		"iat":   now,
		"nbf":   now,
		"exp":   now + int64(ttl.Seconds()),
		"jti":   randomValue()[:16],
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sum := sha256.Sum256([]byte(signingInput))
	rVal, sVal, err := ecdsa.Sign(rand.Reader, b.privKey, sum[:])
	if err != nil {
		return "", err
	}
	sig := append(pad32(rVal.Bytes()), pad32(sVal.Bytes())...)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func oauthErrorJSON(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}
