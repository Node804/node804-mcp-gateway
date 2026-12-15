package management_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Node804/mcp-gateway/internal/management"
)

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func registerOAuthClient(t *testing.T, mcpURL, name, redirectURI string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"client_name":                name,
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
	})
	resp, err := http.Post(mcpURL+"/oauth/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /oauth/register = %d, want 201: %s", resp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	id, _ := out["client_id"].(string)
	if id == "" {
		t.Fatalf("missing client_id in %#v", out)
	}
	return id
}

func extractHiddenInput(t *testing.T, html, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	idx := strings.Index(html, marker)
	if idx < 0 {
		t.Fatalf("missing hidden input %q", name)
	}
	rest := html[idx+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatalf("unterminated hidden input %q", name)
	}
	return rest[:end]
}

func mustGetJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", url, res.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOAuthBrokerMetadataAndPosternProxyURL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mgmt.sqlite")
	encKey := "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	publicURL := "https://mcp.postern.example"

	app, err := management.New(management.Options{
		DatabasePath:  dbPath,
		EncryptionKey: encKey,
		AdminPassword: "this-is-a-local-test-password-123",
		DevLocalAuth:  true,
		PublicMCPURL:  publicURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	mcpSrv := httptest.NewServer(app.MCP())
	t.Cleanup(func() { mcpSrv.Close(); app.Close() })

	prm := mustGetJSON(t, mcpSrv.URL+"/.well-known/oauth-protected-resource")
	if prm["resource"] != publicURL+"/mcp" {
		t.Fatalf("resource = %v, want %s", prm["resource"], publicURL+"/mcp")
	}
	authServers, _ := prm["authorization_servers"].([]any)
	if len(authServers) != 1 || authServers[0] != publicURL {
		t.Fatalf("authorization_servers = %#v, want [%s]", prm["authorization_servers"], publicURL)
	}

	asm := mustGetJSON(t, mcpSrv.URL+"/.well-known/oauth-authorization-server")
	if asm["issuer"] != publicURL || asm["authorization_endpoint"] != publicURL+"/oauth/authorize" ||
		asm["token_endpoint"] != publicURL+"/oauth/token" || asm["registration_endpoint"] != publicURL+"/oauth/register" ||
		asm["jwks_uri"] != publicURL+"/.well-known/jwks.json" {
		t.Fatalf("unexpected AS metadata: %#v", asm)
	}

	verifyMCPChallengeAndJWKS(t, mcpSrv.URL, publicURL)
}

func verifyMCPChallengeAndJWKS(t *testing.T, mcpURL, publicURL string) {
	t.Helper()
	mcpReq, _ := http.NewRequest(http.MethodPost, mcpURL+"/mcp/any-server", strings.NewReader(`{}`))
	mcpRes, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpRes.Body.Close()
	wantMeta := `resource_metadata="` + publicURL + `/.well-known/oauth-protected-resource"`
	if mcpRes.StatusCode != http.StatusUnauthorized || !strings.Contains(mcpRes.Header.Get("WWW-Authenticate"), wantMeta) {
		t.Fatalf("unauthenticated MCP = %d, WWW-Authenticate = %q", mcpRes.StatusCode, mcpRes.Header.Get("WWW-Authenticate"))
	}

	jwksRes, err := http.Get(mcpURL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer jwksRes.Body.Close()
	rawJWKS, _ := io.ReadAll(jwksRes.Body)
	if jwksRes.StatusCode != http.StatusOK || strings.Contains(string(rawJWKS), `"d"`) {
		t.Fatalf("unexpected JWKS response (%d): %s", jwksRes.StatusCode, rawJWKS)
	}
}

func TestOAuthBrokerDCRAndSecurityRefusals(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mgmt.sqlite")
	encKey := "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	adminPass := "this-is-a-local-test-password-123"

	app, err := management.New(management.Options{
		DatabasePath:  dbPath,
		EncryptionKey: encKey,
		AdminPassword: adminPass,
		DevLocalAuth:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	uiSrv := httptest.NewServer(app)
	mcpSrv := httptest.NewServer(app.MCP())
	t.Cleanup(func() { uiSrv.Close(); mcpSrv.Close(); app.Close() })

	for _, bad := range []string{
		"http://evil.example/callback",
		"javascript:alert(1)",
		"https://*.example.com/callback",
		"https://claude.ai/cb#frag",
	} {
		body, _ := json.Marshal(map[string]any{"client_name": "Bad Client", "redirect_uris": []string{bad}})
		res, err := http.Post(mcpSrv.URL+"/oauth/register", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("DCR for %q = %d, want 400", bad, res.StatusCode)
		}
	}

	b := newOIDCBrowser(t, uiSrv.URL, adminPass)
	if status := b.postStatus("/idp", url.Values{
		"issuer":         {"http://127.0.0.1:9999/oidc"},
		"audience":       {"https://mcp.example.local"},
		"client_id":      {"gateway-ui"},
		"client_secret":  {"secret-1"},
		"public_mcp_url": {"http://insecure.example"},
	}); status != http.StatusUnprocessableEntity {
		t.Fatalf("insecure public_mcp_url status = %d, want 422", status)
	}

	validCB := "https://claude.ai/api/mcp/auth_callback"
	clientID := registerOAuthClient(t, mcpSrv.URL, "Claude", validCB)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct {
		name string
		q    url.Values
	}{
		{"missing_pkce", url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {validCB}, "state": {"s1"}}},
		{"plain_pkce", url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {validCB}, "state": {"s1"}, "code_challenge": {"abc"}, "code_challenge_method": {"plain"}}},
		{"mismatched_redirect_uri", url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"https://evil.example/cb"}, "state": {"s1"}, "code_challenge": {pkceS256("verifier-123456789012345678901234567890")}, "code_challenge_method": {"S256"}}},
	} {
		res, err := noRedirect.Get(mcpSrv.URL + "/oauth/authorize?" + tc.q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: GET /oauth/authorize = %d, want 400 (must not redirect)", tc.name, res.StatusCode)
		}
	}
}
