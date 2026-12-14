package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type Principal struct {
	Subject string
	Roles   []string
}
type credential struct {
	ID        string
	Principal Principal
	Expires   time.Time
}

// TokenInfo is the non-secret description of an issued token.
type TokenInfo struct {
	ID      string
	Subject string
	Roles   []string
	Expires time.Time
}

// TokenStore is an in-memory fixture issuer scoped to one gateway instance.
// It is not an OAuth authorization server or an OIDC integration. Only token
// hashes are kept, so tokens never survive a restart.
type TokenStore struct {
	mu     sync.RWMutex
	tokens map[[32]byte]credential
}

func NewTokenStore() *TokenStore { return &TokenStore{tokens: make(map[[32]byte]credential)} }
func (s *TokenStore) Issue(p Principal, lifetime time.Duration) string {
	token, _ := s.IssueWithInfo(p, lifetime)
	return token
}

// IssueWithInfo returns the token, to be shown once, and its non-secret
// description. The identifier is random and independent of the token.
func (s *TokenStore) IssueWithInfo(p Principal, lifetime time.Duration) (string, TokenInfo) {
	value := make([]byte, 32)
	_, _ = rand.Read(value)
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	token := base64.RawURLEncoding.EncodeToString(value)
	p.Roles = slices.Clone(p.Roles)
	c := credential{hex.EncodeToString(id), p, time.Now().Add(lifetime)}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[sha256.Sum256([]byte(token))] = c
	return token, c.info()
}
func (c credential) info() TokenInfo {
	return TokenInfo{ID: c.ID, Subject: c.Principal.Subject, Roles: slices.Clone(c.Principal.Roles), Expires: c.Expires}
}
func (s *TokenStore) Revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, sha256.Sum256([]byte(token)))
}

// RevokeID revokes the token with this identifier; it reports whether one was live.
func (s *TokenStore) RevokeID(id string) (TokenInfo, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, c := range s.tokens {
		if c.ID == id {
			delete(s.tokens, key)
			return c.info(), time.Now().Before(c.Expires)
		}
	}
	return TokenInfo{}, false
}

// List returns live tokens, soonest expiry first, and forgets expired ones.
func (s *TokenStore) List() []TokenInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []TokenInfo
	for key, c := range s.tokens {
		if !time.Now().Before(c.Expires) {
			delete(s.tokens, key)
			continue
		}
		out = append(out, c.info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires.Before(out[j].Expires) })
	return out
}
func (s *TokenStore) authenticate(header string) (Principal, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return Principal{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.tokens[sha256.Sum256([]byte(parts[1]))]
	return c.Principal, ok && c.Principal.Subject != "" && c.Principal.Subject != "global" && time.Now().Before(c.Expires)
}
