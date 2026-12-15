package management_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestSourceRegistrationBrandingAndPersistence(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "sources.sqlite")
	python := filepath.Join(dir, "never-execute.exe")
	if err := os.WriteFile(python, []byte("Harmless registration fixture; must never execute."), 0600); err != nil {
		t.Fatal(err)
	}
	app, b := openApp(t, database)
	login := b.get("/login")
	assertThemeControls(t, login)
	status, logo, headers := b.request(http.MethodGet, "/static/node804-logo.png", nil, "")
	if status != http.StatusOK || !strings.HasPrefix(headers.Get("Content-Type"), "image/png") || !strings.HasPrefix(logo, "\x89PNG\r\n\x1a\n") {
		t.Error("bundled NODE804 logo is not served as a PNG")
	}
	if !strings.Contains(headers.Get("Content-Security-Policy"), "font-src 'self'") {
		t.Error("CSP does not allow the bundled fonts")
	}
	_, css, _ := b.request(http.MethodGet, "/static/brand.css", nil, "")
	for _, font := range []string{"space-grotesk-latin-variable", "ibm-plex-mono-latin-400", "ibm-plex-mono-latin-500", "ibm-plex-mono-latin-600"} {
		path := "/static/fonts/" + font + ".woff2"
		status, body, headers := b.request(http.MethodGet, path, nil, "")
		if status != http.StatusOK || headers.Get("Content-Type") != "font/woff2" || !strings.HasPrefix(body, "wOF2") {
			t.Errorf("bundled font %s is not served as WOFF2", font)
		}
		if !strings.Contains(css, "url("+path+")") {
			t.Errorf("brand.css does not reference bundled font %s", font)
		}
	}
	b.login()
	registration := b.get("/servers/new")
	assertThemeControls(t, registration)
	for _, packageName := range []string{"node804-prtg", "node804-switch"} {
		if !strings.Contains(registration, packageName) {
			t.Errorf("catalog does not expose published package %s", packageName)
		}
	}
	type example struct {
		id     string
		fields url.Values
		shown  []string
	}
	examples := []example{
		{"uvx-source", url.Values{"source_kind": {"uvx"}, "source_package": {"uvx synthetic-mcp==1.2.3"}}, []string{"synthetic-mcp", "1.2.3", "uvx"}},
		{"pip-source", url.Values{"source_kind": {"pip"}, "source_package": {"synthetic-python-mcp"}, "source_version": {"2.0.0"}}, []string{"synthetic-python-mcp", "2.0.0", "pip"}},
		{"npm-source", url.Values{"source_kind": {"npx"}, "source_package": {"npx -y @synthetic/mcp@3.1.0"}}, []string{"@synthetic/mcp", "3.1.0", "npx"}},
		{"git-source", url.Values{"source_kind": {"git"}, "source_url": {"https://example.invalid/team/mcp.git"}, "source_ref": {"v4.0.0"}, "source_entrypoint": {"python"}, "source_args": {`["server.py","--stdio"]`}}, []string{"https://example.invalid/team/mcp.git", "v4.0.0", "python", "server.py", "--stdio"}},
		{"ssh-source", url.Values{"source_kind": {"git"}, "source_url": {"git@example.invalid:team/mcp.git"}, "source_entrypoint": {"python"}}, []string{"git@example.invalid:team/mcp.git", "python"}},
		{"docker-source", url.Values{"source_kind": {"docker"}, "source_package": {"registry.example.invalid/team/mcp:5.0"}}, []string{"registry.example.invalid/team/mcp:5.0", "docker"}},
		{"local-source", url.Values{"source_kind": {"local"}, "python": {python}, "source_args": {`["--stdio"]`}}, []string{python, "--stdio"}},
	}
	for _, preset := range []string{"hpe-msa", "freshservice", "panos", "claude-code", "switch", "prtg"} {
		packages := map[string]string{"hpe-msa": "node804-hpe-msa", "freshservice": "node804-freshservice-mcp", "panos": "node804-panos-mcp", "claude-code": "node804-claude-code-mcp", "switch": "node804-switch", "prtg": "node804-prtg"}
		examples = append(examples, example{"catalog-" + preset, url.Values{"source_kind": {"catalog"}, "catalog_id": {preset}}, []string{packages[preset]}})
	}
	for _, e := range examples {
		t.Run(e.id, func(t *testing.T) {
			localBrowser := *b
			localBrowser.t = t
			b := &localBrowser
			e.fields.Set("id", e.id)
			e.fields.Set("name", e.id)
			e.fields.Set("mode", "per-user")
			b.save("/servers", "/servers/new", e.fields)
			page := b.get("/servers/" + e.id)
			for _, expected := range e.shown {
				if !strings.Contains(html.UnescapeString(page), expected) {
					t.Errorf("saved source/launch plan does not display %q", expected)
				}
			}
		})
	}
	b.server.Close()
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	_, reopened := openApp(t, database)
	reopened.login()
	for _, e := range examples {
		page := reopened.get("/servers/" + e.id)
		for _, expected := range e.shown {
			if !strings.Contains(html.UnescapeString(page), expected) {
				t.Errorf("%s source/launch metadata did not survive restart", e.id)
			}
		}
	}
}

func assertThemeControls(t *testing.T, body string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var hasSelect, hasScript bool
	options := map[string]bool{}
	var visit func(*html.Node, bool)
	visit = func(n *html.Node, theme bool) {
		if n.Type == html.ElementNode {
			attrs := map[string]string{}
			for _, attr := range n.Attr {
				attrs[attr.Key] = attr.Val
			}
			if n.Data == "select" && attrs["aria-label"] == "Color theme" {
				hasSelect, theme = true, true
			}
			if theme && n.Data == "option" && n.FirstChild != nil {
				options[strings.TrimSpace(n.FirstChild.Data)] = true
			}
			if n.Data == "script" && attrs["src"] == "/static/app.js" {
				hasScript = true
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child, theme)
		}
	}
	visit(doc, false)
	if !hasSelect || !hasScript || !options["Light"] || !options["Dark"] || !options["System"] {
		t.Error("page lacks theme choices and bundled theme script")
	}
}

func TestSourceRegistrationRefusesUnsafeInput(t *testing.T) {
	_, b := openApp(t, filepath.Join(t.TempDir(), "refusals.sqlite"))
	b.login()
	cases := []url.Values{
		{"source_kind": {"git"}, "source_url": {"https://synthetic-user:synthetic-url-secret@example.invalid/mcp.git"}, "source_entrypoint": {"python"}},
		{"source_kind": {"git"}, "source_url": {"ssh://git:synthetic-url-secret@example.invalid/mcp.git"}, "source_entrypoint": {"python"}},
		{"source_kind": {"git"}, "source_url": {"file:///tmp/mcp.git"}, "source_entrypoint": {"python"}},
		{"source_kind": {"git"}, "source_url": {"git clone https://example.invalid/mcp.git"}, "source_entrypoint": {"python"}},
		{"source_kind": {"git"}, "source_url": {"https://example.invalid/mcp.git"}, "source_entrypoint": {"python; echo forbidden"}},
		{"source_kind": {"uvx"}, "source_package": {"uvx synthetic-mcp; echo forbidden"}},
		{"source_kind": {"npx"}, "source_package": {"npx -y @synthetic/mcp && echo forbidden"}},
		{"source_kind": {"local"}, "python": {"relative-python"}},
		{"source_kind": {"git"}, "source_url": {"https://example.invalid/mcp.git"}, "source_entrypoint": {"python"}, "source_args": {`"--stdio"`}},
		{"source_kind": {"catalog"}, "catalog_id": {"unknown-server"}},
	}
	for i, form := range cases {
		id := fmt.Sprintf("refused-%d", i)
		form.Set("id", id)
		form.Set("name", id)
		form.Set("mode", "global")
		form.Set("csrf", csrf(t, b.get("/servers/new")))
		status, body, headers := b.request(http.MethodPost, "/servers", form, b.server.URL)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("unsafe source %d: got %d, want 422", i, status)
		}
		assertNoSecret(t, body+headers.Get("Location"), "synthetic-url-secret")
		status, _, _ = b.request(http.MethodGet, "/servers/"+id, nil, "")
		if status != http.StatusNotFound {
			t.Errorf("refused source %d has a saved record (status %d)", i, status)
		}
	}
}

func TestGenericSourceConfigurationSecretsAndRoles(t *testing.T) {
	database := filepath.Join(t.TempDir(), "generic.sqlite")
	app, b := openApp(t, database)
	b.login()
	b.save("/servers", "/servers/new", url.Values{"id": {"generic"}, "name": {"Generic MCP"}, "mode": {"per-user"}, "source_kind": {"npx"}, "source_package": {"@synthetic/generic-mcp"}})
	config := "/servers/generic?tab=configuration"
	personal := config + "&owner=alice"
	sharedSecret, userSecret := "synthetic-shared-token-804", "synthetic-personal-token-804"
	b.save("/servers/generic/configuration", config, url.Values{"owner": {"global"}, "values": {`{"ENDPOINT":"https://service.invalid"}`}, "secrets": {`{"SHARED_TOKEN":"` + sharedSecret + `"}`}})
	b.save("/servers/generic/configuration", personal, url.Values{"owner": {"alice"}, "values": {`{"REGION":"lab"}`}, "secrets": {`{"API_TOKEN":"` + userSecret + `"}`}})
	b.save("/servers/generic/configuration", personal, url.Values{"owner": {"alice"}, "values": {`{"REGION":"changed"}`}, "secrets": {""}})
	for _, override := range []url.Values{
		{"values": {`{"ENDPOINT":"https://override.invalid"}`}, "secrets": {""}},
		{"values": {`{"SHARED_TOKEN":"override"}`}, "secrets": {""}},
		{"values": {`{"REGION":"must-not-save"}`}, "secrets": {`{"ENDPOINT":"override"}`}},
		{"values": {`{"REGION":"must-not-save"}`}, "secrets": {`{"SHARED_TOKEN":"override"}`}},
	} {
		override.Set("owner", "alice")
		override.Set("csrf", csrf(t, b.get(personal)))
		status, body, _ := b.request(http.MethodPost, "/servers/generic/configuration", override, b.server.URL)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("personal shared-name override: got %d, want 422", status)
		}
		assertNoSecret(t, body, sharedSecret, userSecret)
	}
	access := "/servers/generic?tab=access"
	roles := `{"lookup":["support-reader"],"inspect":["support-reader","support-operator"]}`
	b.save("/servers/generic/tools", access, url.Values{"tool_roles": {roles}})
	b.server.Close()
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(database)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, string(data), sharedSecret, userSecret)
	_, reopened := openApp(t, database)
	reopened.login()
	assertJSONFormField(t, reopened.get(config), "values", `{"ENDPOINT":"https://service.invalid"}`)
	page := reopened.get(personal)
	assertJSONFormField(t, page, "values", `{"REGION":"changed"}`)
	if !strings.Contains(page, "API_TOKEN") {
		t.Error("blank secrets did not preserve a visible masked secret name after restart")
	}
	accessPage := reopened.get(access)
	for _, want := range []string{"lookup&#9;support-reader", "inspect&#9;support-reader", "inspect&#9;support-operator"} {
		if !strings.Contains(accessPage, `value="`+want+`" checked`) {
			t.Errorf("expected checked grant %q on access tab after restart", want)
		}
	}
	for _, path := range []string{"/servers/generic", config, personal, access, "/activity"} {
		page := reopened.get(path)
		assertNoSecret(t, page, sharedSecret, userSecret)
		if path != "/activity" {
			for _, hpe := range []string{"HPE MSA", "server_status", "list_arrays", "check_connectivity", `name="array_name"`} {
				if strings.Contains(page, hpe) {
					t.Errorf("generic source page displays HPE-specific %q", hpe)
				}
			}
		}
	}
}

func assertJSONFormField(t *testing.T, body, name, expected string) {
	t.Helper()
	var want any
	if err := json.Unmarshal([]byte(expected), &want); err != nil {
		t.Fatal(err)
	}
	for _, input := range inputs(t, body) {
		if input["name"] == name {
			var got any
			if json.Unmarshal([]byte(input["value"]), &got) == nil && reflect.DeepEqual(got, want) {
				return
			}
		}
	}
	t.Errorf("saved JSON field %s is missing or differs", name)
}
