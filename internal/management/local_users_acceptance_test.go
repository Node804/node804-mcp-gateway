package management_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestLocalUserCreationLoginAndRefusals(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"alpha"}, "name": {"Alpha MCP"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
	})
	h.b.save("/servers/alpha/tools", "/servers/alpha?tab=access", url.Values{
		"tool_roles": {`{"inventory.read":["reader"]}`},
	})
	h.b.save("/servers/alpha/enable", "/servers/alpha", url.Values{})
	h.b.save("/users", "/users", url.Values{
		"subject":  {"alice"},
		"password": {"alice-local-pass-123"},
		"roles":    {"reader"},
		"servers":  {"alpha"},
	})

	usersPage := h.b.get("/users")
	if strings.Contains(usersPage, "alice-local-pass-123") {
		t.Fatal("password leaked onto /users page")
	}
	if strings.Contains(usersPage, `name="roles"`) || strings.Contains(usersPage, `name="servers"`) {
		t.Fatal("Add user form should only have username and password")
	}
	if !strings.Contains(usersPage, "Local password") {
		t.Fatalf("expected Local password badge on /users, got:\n%s", usersPage)
	}

	// Non-admin local user login with wrong password is refused (401).
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	loginPage := mustGetBody(t, client, h.b.server.URL+"/login")
	loginCSRF := extractHiddenCSRF(t, loginPage)

	badResp, err := client.PostForm(h.b.server.URL+"/login", url.Values{
		"csrf": {loginCSRF}, "username": {"alice"}, "password": {"wrong-password-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != 401 {
		t.Fatalf("expected 401 on wrong local user password, got %d", badResp.StatusCode)
	}

	// Valid local user login succeeds and redirects to /my.
	goodResp, err := client.PostForm(h.b.server.URL+"/login", url.Values{
		"csrf": {loginCSRF}, "username": {"alice"}, "password": {"alice-local-pass-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = goodResp.Body.Close()
	if goodResp.StatusCode != 303 || goodResp.Header.Get("Location") != "/my" {
		t.Fatalf("expected 303 redirect to /my, got %d (%s)", goodResp.StatusCode, goodResp.Header.Get("Location"))
	}

	// Local user can access /my, but is refused from admin routes (/users, /servers).
	portal := mustGetBody(t, client, h.b.server.URL+"/my")
	if !strings.Contains(portal, "Alpha MCP") {
		t.Fatalf("expected Alpha MCP on /my portal for local user alice, got:\n%s", portal)
	}
	adminResp, err := client.Get(h.b.server.URL + "/users")
	if err != nil {
		t.Fatal(err)
	}
	_ = adminResp.Body.Close()
	if adminResp.StatusCode != 403 && adminResp.StatusCode != 303 {
		t.Fatalf("expected local user to be refused from /users, got %d", adminResp.StatusCode)
	}
}
