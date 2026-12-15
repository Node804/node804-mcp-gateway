package management_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Node804/mcp-gateway/internal/management"
)

func TestOAuthBrokerLocalUserAndExternalOIDCFlows(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mgmt.sqlite")
	encKey := "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	adminPass := "this-is-a-local-test-password-123"
	extIDP := newMgmtOIDCIdP(t)
	t.Cleanup(extIDP.server.Close)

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

	b := newOIDCBrowser(t, uiSrv.URL, adminPass)
	b.save("/users", url.Values{"subject": {"alice"}, "password": {"alice-secret-pass-123"}})
	b.save("/idp", url.Values{
		"issuer":        {extIDP.server.URL},
		"audience":      {"https://mcp.example.local"},
		"client_id":     {"gateway-ui"},
		"client_secret": {"secret-1"},
		"admin_role":    {"mcp-admin"},
		"roles_claim":   {"roles"},
		"scope":         {"mcp:tools"},
	})
	b.save("/idp/activate", url.Values{})

	cbURL := "https://chatgpt.com/connector_platform_oauth_redirect"
	clientID := registerOAuthClient(t, mcpSrv.URL, "ChatGPT", cbURL)
	verifier := "local-user-pkce-verifier-0123456789abcdef0123456789"
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Wrong local password is refused (401).
	badLogin, err := noRedirect.PostForm(mcpSrv.URL+"/oauth/authorize", url.Values{
		"action": {"local_login"}, "client_id": {clientID}, "redirect_uri": {cbURL},
		"scope": {"mcp:tools"}, "state": {"s1"}, "code_challenge": {pkceS256(verifier)},
		"username": {"alice"}, "password": {"wrong-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	badLogin.Body.Close()
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong local password = %d, want 401", badLogin.StatusCode)
	}

	// Valid local login -> consent -> approve -> code -> token -> JWKS -> /mcp.
	goodLogin, err := noRedirect.PostForm(mcpSrv.URL+"/oauth/authorize", url.Values{
		"action": {"local_login"}, "client_id": {clientID}, "redirect_uri": {cbURL},
		"scope": {"mcp:tools"}, "state": {"state-local"}, "code_challenge": {pkceS256(verifier)},
		"username": {"alice"}, "password": {"alice-secret-pass-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	consentHTML, _ := io.ReadAll(goodLogin.Body)
	goodLogin.Body.Close()
	ticket := extractHiddenInput(t, string(consentHTML), "ticket")

	approveResp, err := noRedirect.PostForm(mcpSrv.URL+"/oauth/authorize", url.Values{
		"action": {"approve"}, "ticket": {ticket}, "client_id": {clientID}, "redirect_uri": {cbURL},
		"scope": {"mcp:tools"}, "state": {"state-local"}, "code_challenge": {pkceS256(verifier)},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveResp.Body.Close()
	if approveResp.StatusCode != http.StatusFound {
		t.Fatalf("approve = %d, want 302", approveResp.StatusCode)
	}
	loc, _ := url.Parse(approveResp.Header.Get("Location"))
	code := loc.Query().Get("code")

	tokResp, err := http.PostForm(mcpSrv.URL+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {cbURL}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(tokResp.Body)
		t.Fatalf("POST /oauth/token = %d, want 200: %s", tokResp.StatusCode, raw)
	}
	var tokOut map[string]any
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	accessTok, _ := tokOut["access_token"].(string)
	refreshTok, _ := tokOut["refresh_token"].(string)

	verifyGatewayJWTSignature(t, mcpSrv.URL, accessTok)

	req, _ := http.NewRequest(http.MethodPost, mcpSrv.URL+"/mcp/nonexistent", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+accessTok)
	mcpRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	mcpRes.Body.Close()
	if mcpRes.StatusCode != http.StatusForbidden {
		t.Fatalf("authenticated /mcp/nonexistent = %d, want 403", mcpRes.StatusCode)
	}

	verifyCodeAndRefreshReplay(t, mcpSrv.URL, clientID, cbURL, code, verifier, refreshTok)
	verifyExternalOIDCAndCollision(t, mcpSrv.URL, extIDP, clientID, cbURL, verifier)
}

func verifyCodeAndRefreshReplay(t *testing.T, mcpURL, clientID, cbURL, code, verifier, refreshTok string) {
	t.Helper()
	replayCode, _ := http.PostForm(mcpURL+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {cbURL}, "code_verifier": {verifier},
	})
	replayCode.Body.Close()
	if replayCode.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed code = %d, want 400", replayCode.StatusCode)
	}
	refResp, err := http.PostForm(mcpURL+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refreshTok}, "client_id": {clientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("refresh = %d, want 200", refResp.StatusCode)
	}
	replayRef, _ := http.PostForm(mcpURL+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refreshTok}, "client_id": {clientID},
	})
	replayRef.Body.Close()
	if replayRef.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed rotated refresh_token = %d, want 400", replayRef.StatusCode)
	}
}

func verifyExternalOIDCAndCollision(t *testing.T, mcpURL string, extIDP *mgmtOIDCIdP, clientID, cbURL, verifier string) {
	t.Helper()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	extStart, _ := noRedirect.PostForm(mcpURL+"/oauth/authorize", url.Values{
		"action": {"ext_oidc"}, "client_id": {clientID}, "redirect_uri": {cbURL},
		"scope": {"mcp:tools"}, "state": {"state-ext"}, "code_challenge": {pkceS256(verifier)},
	})
	extStart.Body.Close()
	extLoc, _ := url.Parse(extStart.Header.Get("Location"))
	extIDP.codes["ext-code-1"] = mgmtCode{
		challenge: extLoc.Query().Get("code_challenge"),
		nonce:     extLoc.Query().Get("nonce"),
		sub:       "bob-ext",
		roles:     []string{"viewer"},
	}
	cbRes, _ := noRedirect.Get(mcpURL + "/oauth/oidc/callback?code=ext-code-1&state=" + url.QueryEscape(extLoc.Query().Get("state")))
	cbBody, _ := io.ReadAll(cbRes.Body)
	cbRes.Body.Close()
	if cbRes.StatusCode != http.StatusOK || !strings.Contains(string(cbBody), "bob-ext") {
		t.Fatalf("external OIDC callback = %d, want 200 consent for bob-ext", cbRes.StatusCode)
	}

	extStart2, _ := noRedirect.PostForm(mcpURL+"/oauth/authorize", url.Values{
		"action": {"ext_oidc"}, "client_id": {clientID}, "redirect_uri": {cbURL},
		"scope": {"mcp:tools"}, "state": {"state-col"}, "code_challenge": {pkceS256(verifier)},
	})
	extStart2.Body.Close()
	extLoc2, _ := url.Parse(extStart2.Header.Get("Location"))
	extIDP.codes["ext-code-col"] = mgmtCode{
		challenge: extLoc2.Query().Get("code_challenge"),
		nonce:     extLoc2.Query().Get("nonce"),
		sub:       "alice",
	}
	colRes, _ := noRedirect.Get(mcpURL + "/oauth/oidc/callback?code=ext-code-col&state=" + url.QueryEscape(extLoc2.Query().Get("state")))
	colRes.Body.Close()
	if colRes.StatusCode != http.StatusForbidden {
		t.Fatalf("external OIDC colliding with local password user = %d, want 403", colRes.StatusCode)
	}
}

func verifyGatewayJWTSignature(t *testing.T, mcpURL, jwtTok string) {
	t.Helper()
	jwksRes, err := http.Get(mcpURL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer jwksRes.Body.Close()
	var jwks struct {
		Keys []struct{ X, Y string } `json:"keys"`
	}
	_ = json.NewDecoder(jwksRes.Body).Decode(&jwks)
	if len(jwks.Keys) == 0 {
		t.Fatal("empty JWKS")
	}
	xb, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].X)
	yb, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].Y)
	uncompressed := append([]byte{0x04}, append(xb, yb...)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwtTok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected JWT, got %q", jwtTok)
	}
	sigBytes, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:])) {
		t.Fatal("gateway JWT signature failed verification against JWKS")
	}
}
