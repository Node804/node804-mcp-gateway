package management_test

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Node804/mcp-gateway/internal/management"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestUserPortalOIDCSelfServiceAndIsolation(t *testing.T) {
	idp := newMgmtOIDCIdP(t)
	app, err := management.New(management.Options{
		DatabasePath:  filepath.Join(t.TempDir(), "mgmt.sqlite"),
		EncryptionKey: "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		MCPAddress:    "127.0.0.1:8081",
		OIDC: &management.OIDCOptions{
			Issuer:       idp.server.URL,
			Audience:     "gateway-ui",
			ClientID:     "gateway-ui",
			ClientSecret: "test-client-secret",
			AdminRole:    "mcp-admin",
			RolesClaim:   "roles",
			Scope:        "mcp:tools",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	uiSrv := httptest.NewServer(app)
	defer uiSrv.Close()
	mcpSrv := httptest.NewServer(app.MCP())
	defer mcpSrv.Close()

	// Admin logs in and sets up an enabled per-user server ("alpha") and a hidden server ("beta").
	adminClient := oidcLoginBrowser(t, uiSrv.URL, idp, "alice", []string{"mcp-admin"})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	adminCSRF := extractHiddenCSRF(t, mustGetBody(t, adminClient, uiSrv.URL+"/servers/new"))
	mustPostForm(t, adminClient, uiSrv.URL+"/servers", url.Values{
		"csrf": {adminCSRF}, "id": {"alpha"}, "name": {"Alpha Tool"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {exe}, "source_args": {`["--demo-stdio"]`},
	})
	mustPostForm(t, adminClient, uiSrv.URL+"/servers/alpha/configuration", url.Values{
		"csrf": {adminCSRF}, "owner": {"shared"}, "values": {`{"SITE":"shared-lab"}`},
	})
	mustPostForm(t, adminClient, uiSrv.URL+"/servers/alpha/tools", url.Values{
		"csrf": {adminCSRF}, "tool_roles": {`{"inventory.read":["reader"]}`},
	})
	mustPostForm(t, adminClient, uiSrv.URL+"/servers/alpha/enable", url.Values{"csrf": {adminCSRF}})

	// Non-admin user "bob" (role "reader") signs in via OIDC and lands on /my.
	bobClient := oidcLoginBrowser(t, uiSrv.URL, idp, "bob", []string{"reader"})
	for _, adminPath := range []string{"/", "/servers", "/idp", "/activity"} {
		if status := getStatusCode(t, bobClient, uiSrv.URL+adminPath); status != 403 {
			t.Fatalf("non-admin GET %s = %d, want 403", adminPath, status)
		}
	}

	// By default bob has no server access until granted on his user profile.
	initialMy := mustGetBody(t, bobClient, uiSrv.URL+"/my")
	if strings.Contains(initialMy, "Alpha Tool") {
		t.Fatalf("expected no servers on /my before explicit server grant, got:\n%s", initialMy)
	}

	// Admin grants bob the "reader" role and access to "alpha" on /users/bob.
	mustPostForm(t, adminClient, uiSrv.URL+"/users/bob", url.Values{
		"csrf": {adminCSRF}, "roles": {"reader"}, "servers": {"alpha"},
	})

	myPage := mustGetBody(t, bobClient, uiSrv.URL+"/my")
	if !strings.Contains(myPage, "Alpha Tool") || !strings.Contains(myPage, "/mcp/alpha") {
		t.Fatalf("expected Alpha Tool and /mcp/alpha on /my, got:\n%s", myPage)
	}
	if strings.Contains(myPage, "shared-lab") {
		t.Fatal("shared configuration leaked onto /my")
	}

	// Bob saves his own per-user secret; it is masked on reload.
	bobCSRF := extractHiddenCSRF(t, myPage)
	mustPostForm(t, bobClient, uiSrv.URL+"/my/servers/alpha/configuration", url.Values{
		"csrf": {bobCSRF}, "values": {`{}`}, "secrets": {`{"UPSTREAM_API_KEY":"bob-self-service-key"}`},
	})
	myPage2 := mustGetBody(t, bobClient, uiSrv.URL+"/my")
	if strings.Contains(myPage2, "bob-self-service-key") {
		t.Fatal("bob's secret leaked in /my HTML")
	}
	if !strings.Contains(myPage2, "UPSTREAM_API_KEY") {
		t.Fatal("expected UPSTREAM_API_KEY secret label on /my")
	}

	// Bob connects via MCP with his OIDC JWT and calls inspect_config.
	bobJWT := idp.sign(t, map[string]any{
		"iss": idp.server.URL, "aud": "gateway-ui", "sub": "bob",
		"scope": "mcp:tools", "roles": []string{"reader"},
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	res, err := callMCPTool(t, mcpSrv.URL+"/mcp/alpha", bobJWT, "inventory.read")
	if err != nil || len(res.Content) == 0 {
		t.Fatalf("expected bob MCP call to succeed, got err=%v res=%+v", err, res)
	}

	// Bob disables alpha for his own account -> MCP call is refused.
	mustPostForm(t, bobClient, uiSrv.URL+"/my/servers/alpha/select", url.Values{
		"csrf": {bobCSRF}, "selected": {"false"},
	})
	if _, err := callMCPTool(t, mcpSrv.URL+"/mcp/alpha", bobJWT, "inventory.read"); err == nil {
		t.Fatal("expected bob MCP call to be refused after disabling alpha in /my")
	}
}

func oidcLoginBrowser(t *testing.T, baseURL string, idp *mgmtOIDCIdP, sub string, roles []string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	noRedir := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q, _ := startOIDCLogin(t, noRedir, baseURL)
	code := "code-" + sub
	idp.codes[code] = mgmtCode{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), sub: sub, roles: roles}
	resp, err := noRedir.Get(baseURL + "/auth/callback?code=" + code + "&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 {
		t.Fatalf("OIDC callback for %s = %d, want 303", sub, resp.StatusCode)
	}
	return &http.Client{Jar: jar}
}

func mustGetBody(t *testing.T, c *http.Client, target string) string {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s = %d, want 200", target, resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func getStatusCode(t *testing.T, c *http.Client, target string) int {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func mustPostForm(t *testing.T, c *http.Client, target string, form url.Values) {
	t.Helper()
	resp, err := c.PostForm(target, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 303 {
		t.Fatalf("POST %s = %d", target, resp.StatusCode)
	}
}

func callMCPTool(t *testing.T, endpoint, token, tool string) (*mcp.CallToolResult, error) {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "portal-test", Version: "1"}, nil)
	hc := &http.Client{Transport: portalRT(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultTransport.RoundTrip(clone)
	})}
	s, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: hc}, nil)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.CallTool(t.Context(), &mcp.CallToolParams{Name: tool})
}

type portalRT func(*http.Request) (*http.Response, error)

func (f portalRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
