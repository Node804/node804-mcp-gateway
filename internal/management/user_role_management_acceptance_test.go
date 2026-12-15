package management_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestUserProfileAndDeleteWorkflow(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"alpha"}, "name": {"Alpha MCP"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
	})
	h.b.save("/servers/alpha/tools", "/servers/alpha?tab=access", url.Values{
		"tool_roles": {`{"inventory.read":["ops"]}`},
	})
	h.b.save("/servers/alpha/enable", "/servers/alpha", url.Values{})
	h.b.save("/roles", "/roles", url.Values{"name": {"ops"}})

	h.b.save("/users", "/users", url.Values{"subject": {"bob"}, "password": {"bob-initial-pass"}})
	profile := h.b.get("/users/bob")
	if !strings.Contains(profile, "bob") || !strings.Contains(profile, `name="roles"`) || !strings.Contains(profile, `name="servers"`) {
		t.Fatalf("expected user profile with role and server checkboxes, got:\n%s", profile)
	}

	h.b.save("/users/bob", "/users/bob", url.Values{
		"password": {"bob-updated-pass"},
		"roles":    {"ops"},
		"servers":  {"alpha"},
	})
	updated := h.b.get("/users/bob")
	if !strings.Contains(updated, `value="ops" checked`) || !strings.Contains(updated, `value="alpha" checked`) {
		t.Fatalf("expected ops and alpha checked on /users/bob, got:\n%s", updated)
	}

	// Verify bob can log in with the updated password.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	loginCSRF := extractHiddenCSRF(t, mustGetBody(t, client, h.b.server.URL+"/login"))
	resp, err := client.PostForm(h.b.server.URL+"/login", url.Values{
		"csrf": {loginCSRF}, "username": {"bob"}, "password": {"bob-updated-pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/my" {
		t.Fatalf("expected bob login 303 -> /my, got %d", resp.StatusCode)
	}

	// Delete bob and verify unknown delete returns 404.
	if code, _, _ := h.post("/users/unknown-user/delete", "/users", url.Values{}); code != 404 {
		t.Fatalf("expected 404 deleting unknown user, got %d", code)
	}
	h.b.save("/users/bob/delete", "/users", url.Values{})
	usersList := h.b.get("/users")
	if strings.Contains(usersList, "/users/bob") {
		t.Fatalf("expected bob removed from /users, got:\n%s", usersList)
	}
}

func TestRoleListDetailAndDeleteWorkflow(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"alpha"}, "name": {"Alpha MCP"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
	})
	h.b.save("/servers/alpha/tools", "/servers/alpha?tab=access", url.Values{
		"tool_roles": {`{"inventory.read":[]}`},
	})

	h.b.save("/roles", "/roles", url.Values{"name": {"auditor"}})
	rolesList := h.b.get("/roles")
	if !strings.Contains(rolesList, "/roles/auditor") {
		t.Fatalf("expected auditor on /roles, got:\n%s", rolesList)
	}

	rolePage := h.b.get("/roles/auditor")
	if !strings.Contains(rolePage, "Alpha MCP") {
		t.Fatalf("expected Alpha MCP on /roles/auditor, got:\n%s", rolePage)
	}
	h.b.save("/roles/auditor", "/roles/auditor", url.Values{"servers": {"alpha"}})
	roleSrvPage := h.b.get("/roles/auditor/servers/alpha")
	if !strings.Contains(roleSrvPage, "inventory.read") {
		t.Fatalf("expected inventory.read on /roles/auditor/servers/alpha, got:\n%s", roleSrvPage)
	}
	h.b.save("/roles/auditor/servers/alpha", "/roles/auditor/servers/alpha", url.Values{
		"grant": {"inventory.read"},
	})
	accessTab := h.b.get("/servers/alpha?tab=access")
	if !strings.Contains(accessTab, `value="inventory.read&#9;auditor" checked`) {
		t.Fatalf("expected auditor grant synced to server access tab, got:\n%s", accessTab)
	}

	if code, _, _ := h.post("/roles/missing-role/delete", "/roles", url.Values{}); code != 404 {
		t.Fatalf("expected 404 deleting unknown role, got %d", code)
	}
	h.b.save("/roles/auditor/delete", "/roles", url.Values{})
	if strings.Contains(h.b.get("/roles"), "/roles/auditor") {
		t.Fatal("expected auditor removed from /roles")
	}
}
