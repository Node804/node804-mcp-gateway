package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"time"
)

type Principal struct {
	Subject string
	Roles   []string
}
type credential struct {
	Principal Principal
	Expires   time.Time
}

// TokenStore is an in-memory fixture issuer scoped to one gateway instance.
// It is not an OAuth authorization server or an OIDC integration.
type TokenStore struct {
	mu     sync.RWMutex
	tokens map[[32]byte]credential
}

func NewTokenStore() *TokenStore { return &TokenStore{tokens: make(map[[32]byte]credential)} }
func (s *TokenStore) Issue(p Principal, lifetime time.Duration) string {
	value := make([]byte, 32)
	_, _ = rand.Read(value)
	token := base64.RawURLEncoding.EncodeToString(value)
	p.Roles = append([]string(nil), p.Roles...)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[sha256.Sum256([]byte(token))] = credential{p, time.Now().Add(lifetime)}
	return token
}
func (s *TokenStore) Revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, sha256.Sum256([]byte(token)))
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
