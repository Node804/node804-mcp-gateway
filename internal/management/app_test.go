package management_test

import (
	"bytes"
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

	"github.com/Node804/mcp-gateway/internal/management"
	"golang.org/x/net/html"
)

const adminPassword = "synthetic-admin-password-804"

type browser struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
}

func openApp(t *testing.T, path string) (*management.App, *browser) {
	t.Helper()
	app, err := management.New(management.Options{
		DatabasePath:  path,
		EncryptionKey: "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)),
		AdminPassword: adminPassword,
	})
	if err != nil {
		t.Fatalf("open management application: %v", err)
	}
	server := httptest.NewServer(app)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{t: t, server: server, client: &http.Client{
		Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	t.Cleanup(func() { server.Close(); _ = app.Close() })
	return app, b
}

func (b *browser) request(method, path string, values url.Values, origin string) (int, string, http.Header) {
	b.t.Helper()
	var body io.Reader
	if values != nil {
		body = strings.NewReader(values.Encode())
	}
	req, err := http.NewRequest(method, b.server.URL+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if values != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return resp.StatusCode, string(data), resp.Header
}

func (b *browser) get(path string) string {
	b.t.Helper()
	status, body, _ := b.request(http.MethodGet, path, nil, "")
	if status != http.StatusOK {
		b.t.Fatalf("GET %s: status %d", path, status)
	}
	return body
}

func inputs(t *testing.T, body string) []map[string]string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var result []map[string]string
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "input" || n.Data == "textarea") {
			attrs := map[string]string{}
			for _, attr := range n.Attr {
				attrs[attr.Key] = attr.Val
			}
			if n.Data == "textarea" && n.FirstChild != nil {
				attrs["value"] = n.FirstChild.Data
			}
			result = append(result, attrs)
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	return result
}

func csrf(t *testing.T, body string) string {
	t.Helper()
	for _, input := range inputs(t, body) {
		if input["name"] == "csrf" && input["type"] == "hidden" && input["value"] != "" {
			return input["value"]
		}
	}
	t.Fatal("page has no hidden csrf token")
	return ""
}

func (b *browser) login() {
	b.t.Helper()
	token := csrf(b.t, b.get("/login"))
	status, _, _ := b.request(http.MethodPost, "/login", url.Values{"csrf": {token}, "password": {adminPassword}}, b.server.URL)
	if status != http.StatusSeeOther {
		b.t.Fatalf("login: status %d", status)
	}
	b.get("/")
}

func (b *browser) save(path, tokenPage string, fields url.Values) {
	b.t.Helper()
	fields.Set("csrf", csrf(b.t, b.get(tokenPage)))
	status, _, headers := b.request(http.MethodPost, path, fields, b.server.URL)
	if status != http.StatusSeeOther {
		b.t.Fatalf("POST %s: status %d", path, status)
	}
	if headers.Get("Location") == "" {
		b.t.Fatalf("POST %s: missing redirect location", path)
	}
}

func assertField(t *testing.T, body, name, value string) {
	t.Helper()
	for _, input := range inputs(t, body) {
		if input["name"] == name && input["value"] == value {
			return
		}
	}
	t.Errorf("saved %s field was not displayed", name)
}

func assertNoSecret(t *testing.T, body string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(body, secret) {
			t.Error("response or persisted data contains a plaintext password")
		}
	}
}

func TestManagementAuthenticationAndWriteBoundaries(t *testing.T) {
	_, b := openApp(t, filepath.Join(t.TempDir(), "management.sqlite"))
	for _, path := range []string{"/", "/servers", "/servers/new", "/servers/unknown", "/activity"} {
		status, _, headers := b.request(http.MethodGet, path, nil, "")
		location, err := url.Parse(headers.Get("Location"))
		if status < 300 || status > 399 || err != nil || location.Path != "/login" {
			t.Errorf("anonymous GET %s did not redirect to login", path)
		}
	}
	token := csrf(t, b.get("/login"))
	status, body, _ := b.request(http.MethodPost, "/login", url.Values{"csrf": {token}, "password": {"synthetic-wrong-password"}}, b.server.URL)
	assertNoSecret(t, body, "synthetic-wrong-password")
	if status >= 500 {
		t.Fatalf("invalid login returned %d", status)
	}
	status, _, _ = b.request(http.MethodGet, "/", nil, "")
	if status == http.StatusOK {
		t.Fatal("invalid login authenticated administrator")
	}
	preLoginURL, _ := url.Parse(b.server.URL)
	before := b.client.Jar.Cookies(preLoginURL)
	b.login()
	after := b.client.Jar.Cookies(preLoginURL)
	if len(after) == 0 {
		t.Fatal("login did not establish a cookie session")
	}
	for _, old := range before {
		for _, current := range after {
			if old.Name == "gateway_session" && old.Name == current.Name && old.Value == current.Value {
				t.Error("pre-login session cookie was not rotated")
			}
		}
	}
	for _, path := range []string{"/servers", "/servers/unknown/configuration", "/servers/unknown/tools", "/logout"} {
		status, _, _ := b.request(http.MethodPost, path, url.Values{}, b.server.URL)
		if status != http.StatusForbidden {
			t.Errorf("POST %s without csrf: got %d, want 403", path, status)
		}
	}
	status, _, _ = b.request(http.MethodPost, "/logout", url.Values{"csrf": {csrf(t, b.get("/"))}}, "https://untrusted.invalid")
	if status != http.StatusForbidden {
		t.Errorf("cross-origin POST: got %d, want 403", status)
	}
	b.get("/")
	stolen := append([]*http.Cookie(nil), after...)
	b.save("/logout", "/", url.Values{})
	status, _, _ = b.request(http.MethodGet, "/", nil, "")
	if status == http.StatusOK {
		t.Error("logout left browser authenticated")
	}
	b.client.Jar.SetCookies(preLoginURL, stolen)
	status, _, _ = b.request(http.MethodGet, "/", nil, "")
	if status == http.StatusOK {
		t.Error("logged-out session cookie could be replayed")
	}
}

func TestManagementConfigurationAndGrantsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "management.sqlite")
	python := filepath.Join(dir, "synthetic-python.exe")
	if err := os.WriteFile(python, []byte("This fixture must never execute."), 0600); err != nil {
		t.Fatal(err)
	}
	app, b := openApp(t, database)
	b.login()
	name := `<script>alert("synthetic")</script>`
	b.save("/servers", "/servers/new", url.Values{"id": {"lab"}, "name": {name}, "python": {python}, "mode": {"per-user"}})
	list := b.get("/servers")
	if strings.Contains(list, name) || !strings.Contains(list, "&lt;script&gt;") {
		t.Error("server name was not HTML escaped")
	}
	configuration := "/servers/lab?tab=configuration"
	b.save("/servers/lab/configuration", configuration, url.Values{"owner": {"global"}, "host": {"https://array.invalid"}, "ca": {"synthetic CA marker"}})
	personal := configuration + "&owner=alice"
	secret := "synthetic-array-password-804"
	b.save("/servers/lab/configuration", personal, url.Values{"owner": {"alice"}, "array_name": {"alice-array"}, "username": {"synthetic-user"}, "password": {secret}})
	page := b.get(personal)
	assertNoSecret(t, page, secret, adminPassword)
	assertField(t, page, "array_name", "alice-array")
	assertField(t, page, "username", "synthetic-user")
	if !strings.Contains(strings.ToLower(page), "configured") {
		t.Error("configuration page has no saved-password indicator")
	}
	for _, input := range inputs(t, page) {
		if input["name"] == "password" && input["value"] != "" {
			t.Error("saved password populated a form field")
		}
	}
	b.save("/servers/lab/configuration", personal, url.Values{"owner": {"alice"}, "array_name": {"alice-renamed"}, "username": {"synthetic-user"}, "password": {""}})
	invalid := url.Values{"owner": {"alice"}, "array_name": {"override-must-not-save"}, "host": {"https://override.invalid"}, "ca": {"override CA"}, "csrf": {csrf(t, b.get(personal))}}
	status, body, headers := b.request(http.MethodPost, "/servers/lab/configuration", invalid, b.server.URL)
	if status < 400 || status >= 500 {
		t.Errorf("per-user endpoint override: got %d, want client error", status)
	}
	assertNoSecret(t, body+headers.Get("Location"), secret)
	assertField(t, b.get(personal), "array_name", "alice-renamed")
	access := "/servers/lab?tab=access"
	b.save("/servers/lab/tools", access, url.Values{"server_status": {"msa-reader", "msa-operator"}, "list_arrays": {"msa-reader"}})
	for _, path := range []string{"/", "/servers", configuration, personal, access, "/activity"} {
		assertNoSecret(t, b.get(path), secret, adminPassword)
	}
	b.server.Close()
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(database)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, string(stored), secret, adminPassword)
	_, reopened := openApp(t, database)
	reopened.login()
	assertField(t, reopened.get(configuration), "host", "https://array.invalid")
	assertField(t, reopened.get(configuration), "ca", "synthetic CA marker")
	page = reopened.get(personal)
	assertField(t, page, "array_name", "alice-renamed")
	assertField(t, page, "username", "synthetic-user")
	assertNoSecret(t, page, secret)
	if !strings.Contains(strings.ToLower(page), "configured") {
		t.Error("blank password did not preserve the saved-password indicator after restart")
	}
	selected := map[string]bool{}
	for _, input := range inputs(t, reopened.get(access)) {
		if _, checked := input["checked"]; checked {
			selected[input["name"]+":"+input["value"]] = true
		}
	}
	for _, grant := range []string{"server_status:msa-reader", "server_status:msa-operator", "list_arrays:msa-reader"} {
		if !selected[grant] {
			t.Errorf("role grant %s did not survive restart", grant)
		}
	}
	for grant := range selected {
		if strings.HasPrefix(grant, "check_connectivity:") {
			t.Error("tool with no selected roles became enabled")
		}
	}
	activity := reopened.get("/activity")
	assertNoSecret(t, activity, secret, adminPassword)
	if !strings.Contains(activity, "lab") {
		t.Error("activity does not identify the changed server")
	}
}
