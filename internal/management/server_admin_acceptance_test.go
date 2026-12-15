package management_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestServerAdminVsGatewayAdminRBACAndRefusals(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"alpha"}, "name": {"Alpha Server"}, "source_kind": {"local"},
		"python": {h.python}, "mode": {"per-user"},
	})
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"beta"}, "name": {"Beta Server"}, "source_kind": {"local"},
		"python": {h.python}, "mode": {"per-user"},
	})

	h.b.save("/users", "/users", url.Values{"subject": {"sadmin"}, "password": {"sadmin-pass-123"}})
	h.b.save("/users/sadmin", "/users/sadmin", url.Values{"managed_servers": {"alpha"}})

	h.b.save("/users", "/users", url.Values{"subject": {"alice"}, "password": {"alice-pass-123"}})
	h.b.save("/users/alice", "/users/alice", url.Values{"servers": {"alpha"}})

	aliceClient := loginLocalClient(t, h.b.server.URL, "alice", "alice-pass-123")
	for _, path := range []string{"/", "/servers", "/servers/alpha", "/servers/new", "/users", "/roles"} {
		if code := getStatus(t, aliceClient, h.b.server.URL+path); code != http.StatusForbidden {
			t.Fatalf("regular user GET %s = %d, want 403", path, code)
		}
	}

	saClient := loginLocalClient(t, h.b.server.URL, "sadmin", "sadmin-pass-123")
	overview := mustGetBody(t, saClient, h.b.server.URL+"/servers")
	if !strings.Contains(overview, "Alpha Server") || strings.Contains(overview, "Beta Server") {
		t.Fatalf("server admin /servers should show alpha and hide beta, got:\n%s", overview)
	}

	assertServerAdminRefusals(t, saClient, h.b.server.URL, h.python)
	assertServerAdminAllowedActions(t, saClient, h.b.server.URL)

	h.b.save("/users/sadmin", "/users/sadmin", url.Values{"gateway_admin": {"1"}})
	gwClient := loginLocalClient(t, h.b.server.URL, "sadmin", "sadmin-pass-123")
	if code := getStatus(t, gwClient, h.b.server.URL+"/servers/new"); code != http.StatusOK {
		t.Fatalf("promoted gateway admin GET /servers/new = %d, want 200", code)
	}
}

func assertServerAdminRefusals(t *testing.T, saClient *http.Client, baseURL, helper string) {
	t.Helper()
	for _, path := range []string{"/servers/new", "/servers/beta", "/servers/beta?tab=configuration", "/users", "/users/alice", "/roles", "/idp", "/tokens", "/activity"} {
		if code := getStatus(t, saClient, baseURL+path); code != http.StatusForbidden {
			t.Fatalf("server admin GET %s = %d, want 403", path, code)
		}
	}
	saCSRF := extractHiddenCSRF(t, mustGetBody(t, saClient, baseURL+"/servers/alpha"))
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/servers", url.Values{"csrf": {saCSRF}, "id": {"gamma"}, "name": {"Gamma"}, "source_kind": {"local"}, "python": {helper}, "mode": {"per-user"}}},
		{"/servers/alpha/delete", url.Values{"csrf": {saCSRF}}},
		{"/servers/beta/configuration", url.Values{"csrf": {saCSRF}, "owner": {"global"}, "values": {`{"X":"1"}`}}},
		{"/users", url.Values{"csrf": {saCSRF}, "subject": {"bob"}, "password": {"bob-pass-123"}}},
		{"/users/alice", url.Values{"csrf": {saCSRF}, "servers": {"alpha", "beta"}}},
		{"/catalog/check", url.Values{"csrf": {saCSRF}}},
	} {
		if code := postFormStatus(t, saClient, baseURL+tc.path, tc.form); code != http.StatusForbidden {
			t.Fatalf("server admin POST %s = %d, want 403", tc.path, code)
		}
	}
}

func assertServerAdminAllowedActions(t *testing.T, saClient *http.Client, baseURL string) {
	t.Helper()
	saCSRF := extractHiddenCSRF(t, mustGetBody(t, saClient, baseURL+"/servers/alpha"))
	for _, tc := range []struct {
		name, path string
		form       url.Values
	}{
		{"global_config", "/servers/alpha/configuration", url.Values{"csrf": {saCSRF}, "owner": {"global"}, "values": {`{"REGION":"us-east"}`}}},
		{"user_config", "/servers/alpha/configuration", url.Values{"csrf": {saCSRF}, "owner": {"alice"}, "values": {`{"ACCOUNT":"alice"}`}}},
		{"add_role", "/servers/alpha/roles", url.Values{"csrf": {saCSRF}, "role": {"switch-op"}}},
		{"assign_tool", "/servers/alpha/tools", url.Values{"csrf": {saCSRF}, "tool_name": {"inventory.read"}, "grant": {"inventory.read\tswitch-op"}}},
	} {
		if code := postFormStatus(t, saClient, baseURL+tc.path, tc.form); code != http.StatusSeeOther {
			t.Fatalf("server admin %s POST %s = %d, want 303", tc.name, tc.path, code)
		}
	}
}

func loginLocalClient(t *testing.T, baseURL, username, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	res, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	resp, err := client.PostForm(baseURL+"/login", url.Values{
		"username": {username},
		"password": {password},
		"csrf":     {extractHiddenCSRF(t, string(body))},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s = %d, want 200", username, resp.StatusCode)
	}
	return client
}

func getStatus(t *testing.T, client *http.Client, target string) int {
	t.Helper()
	res, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func postFormStatus(t *testing.T, client *http.Client, target string, form url.Values) int {
	t.Helper()
	noRedir := &http.Client{
		Jar:           client.Jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := noRedir.PostForm(target, form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}
