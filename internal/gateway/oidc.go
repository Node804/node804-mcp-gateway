package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDCConfig configures OAuth 2.0 / OIDC bearer JWT validation and Protected
// Resource Metadata on the MCP listener.
type OIDCConfig struct {
	Issuer        string
	Audience      string
	RequiredScope string
	RolesClaim    string
	ResourceURL   string
}

type oidcVerifier struct {
	cfg      OIDCConfig
	verifier *oidc.IDTokenVerifier
}

var asymmetricAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512,
	oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512,
	oidc.EdDSA,
}

func newOIDCVerifier(ctx context.Context, cfg OIDCConfig) (*oidcVerifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.Audience) == "" {
		return nil, errors.New("oidc issuer and audience are required")
	}
	if cfg.RequiredScope == "" {
		cfg.RequiredScope = "mcp:tools"
	}
	if cfg.RolesClaim == "" {
		cfg.RolesClaim = "roles"
	}
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID:             cfg.Audience,
		SupportedSigningAlgs: asymmetricAlgs,
	})
	return &oidcVerifier{cfg: cfg, verifier: verifier}, nil
}

func (v *oidcVerifier) authenticate(ctx context.Context, authorization string) (Principal, int, error) {
	if len(authorization) < 7 || !strings.EqualFold(authorization[:7], "Bearer ") {
		return Principal{}, http.StatusUnauthorized, errors.New("bearer token required")
	}
	raw := strings.TrimSpace(authorization[7:])
	if raw == "" {
		return Principal{}, http.StatusUnauthorized, errors.New("bearer token required")
	}
	tok, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid bearer token")
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid token claims")
	}
	sub := strings.TrimSpace(tok.Subject)
	if sub == "" || strings.EqualFold(sub, "global") {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid token subject")
	}
	if !hasScope(claims, v.cfg.RequiredScope) {
		return Principal{}, http.StatusForbidden, errors.New("insufficient_scope")
	}
	return Principal{Subject: sub, Roles: extractStringList(claims[v.cfg.RolesClaim])}, http.StatusOK, nil
}

func (v *oidcVerifier) protectedResourceMetadata(r *http.Request) map[string]any {
	resource := v.cfg.ResourceURL
	if resource == "" && r.Host != "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		resource = scheme + "://" + r.Host + "/mcp"
	}
	return map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{v.cfg.Issuer},
		"scopes_supported":         []string{v.cfg.RequiredScope},
		"bearer_methods_supported": []string{"header"},
	}
}

func hasScope(claims map[string]any, required string) bool {
	if required == "" {
		return true
	}
	for _, key := range []string{"scope", "scp"} {
		if slices.Contains(extractStringList(claims[key]), required) {
			return true
		}
	}
	return false
}

func extractStringList(raw any) []string {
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

// LocalJWTConfig configures verification of gateway-issued ES256 OAuth 2.1
// access tokens and Protected Resource Metadata on the MCP listener.
type LocalJWTConfig struct {
	PublicKey     *ecdsa.PublicKey
	PublicURL     string
	RequiredScope string
}

type localJWTVerifier struct {
	cfg LocalJWTConfig
}

func newLocalJWTVerifier(cfg LocalJWTConfig) *localJWTVerifier {
	if cfg.PublicKey == nil {
		return nil
	}
	if cfg.RequiredScope == "" {
		cfg.RequiredScope = "mcp:tools"
	}
	cfg.PublicURL = strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	return &localJWTVerifier{cfg: cfg}
}

func (v *localJWTVerifier) issuerFor(r *http.Request) string {
	if v.cfg.PublicURL != "" {
		return v.cfg.PublicURL
	}
	if r != nil && r.Host != "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return scheme + "://" + r.Host
	}
	return ""
}

func (v *localJWTVerifier) authenticate(r *http.Request, authorization string) (Principal, int, error) {
	if len(authorization) < 7 || !strings.EqualFold(authorization[:7], "Bearer ") {
		return Principal{}, http.StatusUnauthorized, errors.New("bearer token required")
	}
	parts := strings.Split(strings.TrimSpace(authorization[7:]), ".")
	if len(parts) != 3 {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid bearer token")
	}
	if err := verifyES256JWT(v.cfg.PublicKey, parts); err != nil {
		return Principal{}, http.StatusUnauthorized, err
	}
	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid token claims")
	}
	var claims map[string]any
	if json.Unmarshal(claimBytes, &claims) != nil {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid token claims")
	}
	return validateLocalJWTClaims(claims, v.issuerFor(r), v.cfg.RequiredScope)
}

func verifyES256JWT(pub *ecdsa.PublicKey, parts []string) error {
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("invalid token header")
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(hdrBytes, &hdr) != nil || hdr.Alg != "ES256" {
		return errors.New("unsupported signing alg")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return errors.New("invalid token signature")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:])) {
		return errors.New("invalid token signature")
	}
	return nil
}

func validateLocalJWTClaims(claims map[string]any, expectedIss, requiredScope string) (Principal, int, error) {
	now := float64(time.Now().Unix())
	exp, ok := claims["exp"].(float64)
	if !ok || now >= exp {
		return Principal{}, http.StatusUnauthorized, errors.New("token expired")
	}
	if nbf, ok := claims["nbf"].(float64); ok && now < nbf {
		return Principal{}, http.StatusUnauthorized, errors.New("token not yet valid")
	}
	iss, _ := claims["iss"].(string)
	if expectedIss == "" || iss != expectedIss || !hasAudience(claims["aud"], expectedIss+"/mcp") {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid token issuer or audience")
	}
	sub, _ := claims["sub"].(string)
	sub = strings.TrimSpace(sub)
	if sub == "" || strings.EqualFold(sub, "global") {
		return Principal{}, http.StatusUnauthorized, errors.New("invalid token subject")
	}
	if !hasScope(claims, requiredScope) {
		return Principal{}, http.StatusForbidden, errors.New("insufficient_scope")
	}
	return Principal{Subject: sub}, http.StatusOK, nil
}

func hasAudience(raw any, want string) bool {
	switch v := raw.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// EnableLocalJWT configures verification of gateway-issued OAuth 2.1 access tokens.
func (g *Gateway) EnableLocalJWT(cfg LocalJWTConfig) {
	g.localJWT.Store(newLocalJWTVerifier(cfg))
}

// EnableOIDC configures or updates OIDC bearer JWT verification live.
func (g *Gateway) EnableOIDC(cfg OIDCConfig) error {
	v, err := newOIDCVerifier(context.Background(), cfg)
	if err != nil {
		return err
	}
	g.oidc.Store(v)
	return nil
}

func (g *Gateway) protectedResourceMetadata(r *http.Request) (map[string]any, bool) {
	if lv := g.localJWT.Load(); lv != nil {
		iss := lv.issuerFor(r)
		return map[string]any{
			"resource":                 iss + "/mcp",
			"authorization_servers":    []string{iss},
			"scopes_supported":         []string{lv.cfg.RequiredScope},
			"bearer_methods_supported": []string{"header"},
		}, true
	}
	if v := g.oidc.Load(); v != nil {
		return v.protectedResourceMetadata(r), true
	}
	return nil, false
}

func (g *Gateway) authenticate(ctx context.Context, r *http.Request, authorization string) (Principal, int) {
	if lv := g.localJWT.Load(); lv != nil {
		p, status, err := lv.authenticate(r, authorization)
		if err == nil || status == http.StatusForbidden {
			return p, status
		}
	}
	if v := g.oidc.Load(); v != nil {
		p, status, err := v.authenticate(ctx, authorization)
		if err != nil {
			return Principal{}, status
		}
		return p, http.StatusOK
	}
	if g.tokens != nil {
		if p, ok := g.tokens.authenticate(authorization); ok {
			return p, http.StatusOK
		}
	}
	return Principal{}, http.StatusUnauthorized
}

func (g *Gateway) writeAuthChallenge(w http.ResponseWriter, r *http.Request, status int) {
	if lv := g.localJWT.Load(); lv != nil {
		if status == http.StatusForbidden {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+lv.cfg.RequiredScope+`"`)
			http.Error(w, "insufficient scope", http.StatusForbidden)
			return
		}
		metaURL := lv.issuerFor(r) + "/.well-known/oauth-protected-resource"
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+metaURL+`"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if v := g.oidc.Load(); v != nil {
		if status == http.StatusForbidden {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+v.cfg.RequiredScope+`"`)
			http.Error(w, "insufficient scope", http.StatusForbidden)
			return
		}
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		metaURL := scheme + "://" + r.Host + "/.well-known/oauth-protected-resource"
		if v.cfg.ResourceURL != "" {
			metaURL = strings.TrimRight(v.cfg.ResourceURL, "/") + "/.well-known/oauth-protected-resource"
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+metaURL+`"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-gateway"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
}
