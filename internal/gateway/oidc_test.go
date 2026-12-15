package gateway_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testOIDCProvider struct {
	server *httptest.Server
	mu     sync.RWMutex
	kid    string
	key    *rsa.PrivateKey
}

func newTestOIDCProvider(t *testing.T) *testOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &testOIDCProvider{kid: "key-1", key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.server.URL,
			"authorization_endpoint":                p.server.URL + "/authorize",
			"token_endpoint":                        p.server.URL + "/token",
			"jwks_uri":                              p.server.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		p.mu.RLock()
		kid, pub := p.kid, &p.key.PublicKey
		p.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"alg": "RS256",
				"use": "sig",
				"kid": kid,
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			}},
		})
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *testOIDCProvider) rotateKey(t *testing.T, kid string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.kid = kid
	p.key = key
	p.mu.Unlock()
}

func (p *testOIDCProvider) signJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	p.mu.RLock()
	kid, key := p.kid, p.key
	p.mu.RUnlock()
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCProtectedResourceMetadataAndBearerValidation(t *testing.T) {
	idp := newTestOIDCProvider(t)
	store, err := gateway.OpenStore(filepath.Join(t.TempDir(), "store.sqlite"), "base64:"+base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Put("alpha", "global", gateway.Configuration{Fields: map[string]string{"UPSTREAM_ZONE": "lab", "UPSTREAM_API_KEY": "synth-secret"}, SecretValues: []string{"synth-secret"}}); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	g, err := gateway.New(gateway.Options{
		Store: store,
		OIDC: &gateway.OIDCConfig{
			Issuer:        idp.server.URL,
			Audience:      "https://mcp.example.local",
			RequiredScope: "mcp:tools",
			RolesClaim:    "roles",
			ResourceURL:   "http://127.0.0.1:8081/mcp",
		},
		Servers: map[string]gateway.Registration{
			"alpha": {
				Mode:        gateway.Global,
				Command:     exe,
				Args:        []string{"-test.run=^TestFixtureProcess$"},
				Environment: []string{"MCP_SPIKE_FIXTURE=1"},
				Tools:       []gateway.Tool{{Name: "inspect_config", Roles: []string{"reader"}}},
			},
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	defer srv.Close()

	assertProtectedResourceMetadata(t, srv.URL, idp.server.URL)
	assertBearerRefusals(t, srv.URL, idp)

	now := time.Now()
	valid1 := idp.signJWT(t, oidcClaims("alice", idp.server.URL, "https://mcp.example.local", "openid mcp:tools", now.Add(time.Hour)))
	session1 := connectOIDCMCP(t, srv.URL+"/mcp/alpha", valid1)
	defer session1.Close()
	tools, err := session1.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "inspect_config" {
		t.Fatalf("unexpected tools: %+v err=%v", tools, err)
	}

	idp.rotateKey(t, "key-2")
	valid2 := idp.signJWT(t, oidcClaims("alice", idp.server.URL, "https://mcp.example.local", "mcp:tools", now.Add(time.Hour)))
	session2 := connectOIDCMCP(t, srv.URL+"/mcp/alpha", valid2)
	defer session2.Close()
	if _, err := session2.ListTools(t.Context(), nil); err != nil {
		t.Fatalf("rotated JWKS key failed: %v", err)
	}
}

func oidcClaims(sub, iss, aud, scope string, exp time.Time) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": iss, "aud": aud, "sub": sub, "scope": scope, "roles": []string{"reader"},
		"iat": now.Add(-time.Minute).Unix(), "exp": exp.Unix(),
	}
}

func assertProtectedResourceMetadata(t *testing.T, baseURL, issuer string) {
	t.Helper()
	res, err := http.Get(baseURL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("metadata status = %d", res.StatusCode)
	}
	var meta struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		ScopesSupported        []string `json:"scopes_supported"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}
	if err := json.NewDecoder(res.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta.Resource != "http://127.0.0.1:8081/mcp" || len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != issuer {
		t.Fatalf("unexpected protected resource metadata: %+v", meta)
	}
}

func assertBearerRefusals(t *testing.T, baseURL string, idp *testOIDCProvider) {
	t.Helper()
	unauth, err := http.Post(baseURL+"/mcp/alpha", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != 401 || !strings.Contains(unauth.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("expected 401 with resource_metadata, got %d (%q)", unauth.StatusCode, unauth.Header.Get("WWW-Authenticate"))
	}
	exp := time.Now().Add(time.Hour)
	cases := []struct {
		name, token string
		status      int
	}{
		{"expired", idp.signJWT(t, oidcClaims("alice", idp.server.URL, "https://mcp.example.local", "mcp:tools", time.Now().Add(-time.Minute))), 401},
		{"wrong-iss", idp.signJWT(t, oidcClaims("alice", "https://evil.example", "https://mcp.example.local", "mcp:tools", exp)), 401},
		{"wrong-aud", idp.signJWT(t, oidcClaims("alice", idp.server.URL, "https://other.example", "mcp:tools", exp)), 401},
		{"empty-sub", idp.signJWT(t, oidcClaims("", idp.server.URL, "https://mcp.example.local", "mcp:tools", exp)), 401},
		{"global-sub", idp.signJWT(t, oidcClaims("Global", idp.server.URL, "https://mcp.example.local", "mcp:tools", exp)), 401},
		{"missing-scope", idp.signJWT(t, oidcClaims("alice", idp.server.URL, "https://mcp.example.local", "openid profile", exp)), 403},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest("POST", baseURL+"/mcp/alpha", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s: got %d, want %d", tc.name, resp.StatusCode, tc.status)
		}
	}
}

func connectOIDCMCP(t *testing.T, endpoint, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "oidc-test", Version: "1"}, nil)
	httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultTransport.RoundTrip(clone)
	})}
	s, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
