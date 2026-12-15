package management_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Node804/mcp-gateway/internal/management"
)

type mgmtOIDCIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	codes  map[string]mgmtCode
}

type mgmtCode struct {
	challenge string
	nonce     string
	sub       string
	roles     []string
}

func newMgmtOIDCIdP(t *testing.T) *mgmtOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &mgmtOIDCIdP{key: key, codes: map[string]mgmtCode{}}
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
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(p.key.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.PublicKey.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code, ok := p.codes[r.PostFormValue("code")]
		if !ok {
			http.Error(w, "invalid_grant", 400)
			return
		}
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != code.challenge {
			http.Error(w, "invalid_pkce", 400)
			return
		}
		now := time.Now()
		idToken := p.sign(t, map[string]any{
			"iss":   p.server.URL,
			"aud":   "gateway-ui",
			"sub":   code.sub,
			"nonce": code.nonce,
			"roles": code.roles,
			"iat":   now.Add(-time.Minute).Unix(),
			"exp":   now.Add(time.Hour).Unix(),
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": idToken,
			"token_type":   "Bearer",
			"id_token":     idToken,
		})
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *mgmtOIDCIdP) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	b, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCManagementLoginPKCEAndRefusals(t *testing.T) {
	idp := newMgmtOIDCIdP(t)
	app, err := management.New(management.Options{
		DatabasePath:  filepath.Join(t.TempDir(), "mgmt.sqlite"),
		EncryptionKey: "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		OIDC: &management.OIDCOptions{
			Issuer:       idp.server.URL,
			Audience:     "https://mcp.example.local",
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
	srv := httptest.NewServer(app)
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	q, cookies := startOIDCLogin(t, client, srv.URL)
	assertGetStatus(t, client, srv.URL+"/auth/callback?code=c1&state=wrong", cookies, 401)

	idp.codes["nonadmin"] = mgmtCode{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), sub: "bob", roles: []string{"reader"}}
	nonAdminResp := assertGetStatus(t, client, srv.URL+"/auth/callback?code=nonadmin&state="+url.QueryEscape(q.Get("state")), cookies, 303)
	assertGetStatus(t, client, srv.URL+"/servers", nonAdminResp.Cookies(), 403)

	q2, cookies2 := startOIDCLogin(t, client, srv.URL)
	idp.codes["admin"] = mgmtCode{challenge: q2.Get("code_challenge"), nonce: q2.Get("nonce"), sub: "alice", roles: []string{"mcp-admin"}}
	okResp := assertGetStatus(t, client, srv.URL+"/auth/callback?code=admin&state="+url.QueryEscape(q2.Get("state")), cookies2, 303)
	assertGetStatus(t, client, srv.URL+"/tokens", okResp.Cookies(), 404)
}

func startOIDCLogin(t *testing.T, client *http.Client, baseURL string) (url.Values, []*http.Cookie) {
	t.Helper()
	resp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("GET /login status = %d, want 302", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("missing PKCE/state/nonce in authorize URL: %s", loc)
	}
	return q, resp.Cookies()
}

func assertGetStatus(t *testing.T, client *http.Client, target string, cookies []*http.Cookie, want int) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET %s = %d, want %d", target, resp.StatusCode, want)
	}
	return resp
}

func TestGatewayRefusesStartupWithoutOIDCUnlessDevLocalAuth(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "gateway")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/gateway").CombinedOutput(); err != nil {
		t.Fatalf("build cmd/gateway: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "-listen", "127.0.0.1:0", "-mcp-listen", "127.0.0.1:0")
	cmd.Env = []string{
		"SystemRoot=" + os.Getenv("SystemRoot"),
		"TEMP=" + dir, "TMP=" + dir, "TMPDIR=" + dir,
		"MCP_GATEWAY_DATABASE=" + filepath.Join(dir, "db.sqlite"),
		"MCP_GATEWAY_KEY=base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected startup refusal without OIDC, admin password, or persisted Gateway Admin; output:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "oidc") {
		t.Fatalf("expected OIDC/admin credential error message, got:\n%s", out)
	}
}

func TestIDPSetupUIEncryptedPersistenceAndLiveActivation(t *testing.T) {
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
	srv := httptest.NewServer(app)
	mcpSrv := httptest.NewServer(app.MCP())
	t.Cleanup(func() { srv.Close(); mcpSrv.Close(); app.Close() })

	b := newOIDCBrowser(t, srv.URL, adminPass)
	if !strings.Contains(b.get("/idp"), `action="/idp"`) {
		t.Fatal("missing /idp form")
	}

	// Non-HTTPS non-loopback issuer is refused.
	if status := b.postStatus("/idp", url.Values{
		"issuer":        {"http://evil.example/oidc"},
		"audience":      {"https://mcp.example.local"},
		"client_id":     {"gateway-ui"},
		"client_secret": {"secret-1"},
	}); status != 422 {
		t.Fatalf("non-HTTPS issuer status = %d, want 422", status)
	}

	// Saving does NOT fetch the issuer URL ("Saved" means saved, not connected).
	unreachable := "http://127.0.0.1:1/unreachable"
	b.save("/idp", url.Values{
		"issuer":        {unreachable},
		"audience":      {"https://mcp.example.local"},
		"client_id":     {"gateway-ui"},
		"client_secret": {"secret-one-canary"},
	})
	page := b.get("/idp")
	if strings.Contains(page, "secret-one-canary") {
		t.Fatal("client secret leaked in /idp HTML")
	}
	if !strings.Contains(page, "Configured") {
		t.Fatal("expected Configured badge for saved client secret")
	}

	// Activating an unreachable issuer fails 422 without breaking local mode.
	if status := b.postStatus("/idp/activate", url.Values{}); status != 422 {
		t.Fatalf("activate unreachable status = %d, want 422", status)
	}

	// Update to real loopback IdP with blank secret (must preserve secret-one-canary) and activate live.
	idp := newMgmtOIDCIdP(t)
	b.save("/idp", url.Values{
		"issuer":    {idp.server.URL},
		"audience":  {"https://mcp.example.local"},
		"client_id": {"gateway-ui"},
	})
	b.save("/idp/activate", url.Values{})

	// Live switch: /tokens is now 404 and MCP serves RFC 9728 metadata.
	if status := b.getStatus("/tokens"); status != 404 {
		t.Fatalf("/tokens after OIDC activation = %d, want 404", status)
	}
	metaResp, err := http.Get(mcpSrv.URL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	metaResp.Body.Close()
	if metaResp.StatusCode != 200 {
		t.Fatalf("MCP metadata after live activation = %d, want 200", metaResp.StatusCode)
	}

	srv.Close()
	mcpSrv.Close()
	app.Close()

	// Reopen without env vars or OIDC Options: saved IdP boots directly into OIDC mode.
	app2, err := management.New(management.Options{
		DatabasePath:  dbPath,
		EncryptionKey: encKey,
	})
	if err != nil {
		t.Fatalf("reopen with saved IdP failed: %v", err)
	}
	defer app2.Close()
	srv2 := httptest.NewServer(app2)
	defer srv2.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	startOIDCLogin(t, client, srv2.URL)
}

type oidcBrowser struct {
	t      *testing.T
	base   string
	client *http.Client
	csrf   string
}

func newOIDCBrowser(t *testing.T, base, password string) *oidcBrowser {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	b := &oidcBrowser{t: t, base: base, client: &http.Client{Jar: jar}}
	page := b.get("/login")
	b.csrf = extractHiddenCSRF(t, page)
	b.save("/login", url.Values{"password": {password}})
	b.csrf = extractHiddenCSRF(t, b.get("/idp"))
	return b
}

func (b *oidcBrowser) get(path string) string {
	b.t.Helper()
	resp, err := b.client.Get(b.base + path)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(data)
}

func (b *oidcBrowser) getStatus(path string) int {
	b.t.Helper()
	resp, err := b.client.Get(b.base + path)
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (b *oidcBrowser) postStatus(path string, form url.Values) int {
	b.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", b.csrf)
	resp, err := b.client.PostForm(b.base+path, form)
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (b *oidcBrowser) save(path string, form url.Values) {
	b.t.Helper()
	if status := b.postStatus(path, form); status != 200 && status != 303 {
		b.t.Fatalf("POST %s returned %d", path, status)
	}
}

func extractHiddenCSRF(t *testing.T, html string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(html, marker)
	if i < 0 {
		t.Fatal("missing csrf token in HTML")
	}
	rest := html[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatal("malformed csrf token")
	}
	return rest[:j]
}
