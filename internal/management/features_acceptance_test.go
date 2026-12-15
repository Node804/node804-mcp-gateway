package management_test

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Node804/mcp-gateway/internal/management"
)

func TestAgentStyleToolDiscoverySavesSchemasAndRoles(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"demo"}, "name": {"Inventory"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python}, "source_args": {`["--demo-stdio"]`},
	})
	h.b.save("/servers/demo/configuration", "/servers/demo?tab=configuration", url.Values{"owner": {"alice"}, "values": {`{"ACCOUNT":"alice"}`}})
	h.enable("demo")
	h.b.save("/servers/demo/configuration/test", "/servers/demo?tab=configuration&owner=alice", url.Values{"owner": {"alice"}})
	h.b.save("/servers/demo/discover", "/servers/demo?tab=access", url.Values{"owner": {"alice"}})

	accessPage := h.b.get("/servers/demo?tab=access")
	if !strings.Contains(accessPage, "inventory.read") || !strings.Contains(accessPage, `data-schema-content="inventory.read"`) {
		t.Fatalf("expected discovered tool name and input schema on access tab, got:\n%s", accessPage)
	}
}

func TestEnvExampleImportAndCatalogPredictionOnCreate(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"imported"}, "name": {"Imported"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
		"env_example": {"# Sample env\nAPI_BASE_URL=https://api.example.local\nexport API_TOKEN=replace-me\n"},
	})
	cfg := h.b.get("/servers/imported?tab=configuration")
	if !strings.Contains(cfg, "API_BASE_URL") || !strings.Contains(cfg, "https://api.example.local") {
		t.Fatalf("expected imported non-secret env value on configuration tab, got:\n%s", cfg)
	}
	if strings.Contains(cfg, "replace-me") {
		t.Fatal("sample secret value from .env.example must not be stored or displayed")
	}
	if !strings.Contains(cfg, "API_TOKEN") {
		t.Fatalf("expected predicted secret key API_TOKEN on configuration tab, got:\n%s", cfg)
	}

	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"fs"}, "name": {"Freshservice"}, "mode": {"per-user"},
		"source_kind": {"catalog"}, "catalog_id": {"freshservice"},
	})
	fsCfg := h.b.get("/servers/fs?tab=configuration")
	if !strings.Contains(fsCfg, "FRESHSERVICE_DOMAIN") || !strings.Contains(fsCfg, "FRESHSERVICE_API_KEY") {
		t.Fatalf("expected Freshservice catalog predicted fields on configuration tab, got:\n%s", fsCfg)
	}
}

func TestAdminUsersAndRoleGroupsEnforcedInPortalAndMCP(t *testing.T) {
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

	adminClient := oidcLoginBrowser(t, uiSrv.URL, idp, "alice", []string{"mcp-admin"})
	exe, _ := os.Executable()
	adminCSRF := extractHiddenCSRF(t, mustGetBody(t, adminClient, uiSrv.URL+"/servers/new"))
	for _, id := range []string{"alpha", "beta"} {
		mustPostForm(t, adminClient, uiSrv.URL+"/servers", url.Values{
			"csrf": {adminCSRF}, "id": {id}, "name": {"Server " + id}, "mode": {"global"},
			"source_kind": {"local"}, "python": {exe}, "source_args": {`["--demo-stdio"]`},
		})
		mustPostForm(t, adminClient, uiSrv.URL+"/servers/"+id+"/configuration", url.Values{
			"csrf": {adminCSRF}, "owner": {"global"}, "values": {`{"SITE":"lab"}`},
		})
		mustPostForm(t, adminClient, uiSrv.URL+"/servers/"+id+"/enable", url.Values{"csrf": {adminCSRF}})
	}

	usersPage := mustGetBody(t, adminClient, uiSrv.URL+"/users")
	if !strings.Contains(usersPage, `action="/users"`) || !strings.Contains(usersPage, `action="/users/roles"`) {
		t.Fatalf("expected /users and /users/roles forms, got:\n%s", usersPage)
	}

	// Admin creates role group "ops-readers" granting inventory.read on alpha and beta.
	mustPostForm(t, adminClient, uiSrv.URL+"/users/roles", url.Values{
		"csrf": {adminCSRF}, "role_name": {"ops-readers"}, "server_id": {"alpha"}, "tools": {"inventory.read"},
	})
	mustPostForm(t, adminClient, uiSrv.URL+"/users/roles", url.Values{
		"csrf": {adminCSRF}, "role_name": {"ops-readers"}, "server_id": {"beta"}, "tools": {"inventory.read"},
	})
	// Admin assigns "bob" the "ops-readers" role, restricted to server "alpha" only.
	mustPostForm(t, adminClient, uiSrv.URL+"/users", url.Values{
		"csrf": {adminCSRF}, "subject": {"bob"}, "roles": {"ops-readers"}, "servers": {"alpha"},
	})

	// Bob logs into /my: sees alpha, does NOT see beta.
	bobClient := oidcLoginBrowser(t, uiSrv.URL, idp, "bob", nil)
	myPage := mustGetBody(t, bobClient, uiSrv.URL+"/my")
	if !strings.Contains(myPage, "Server alpha") || strings.Contains(myPage, "Server beta") {
		t.Fatalf("expected only alpha in bob's /my portal, got:\n%s", myPage)
	}

	// Bob's OIDC JWT (with no IdP roles!) gets "ops-readers" from gateway user assignment for alpha, and is refused for beta.
	bobJWT := idp.sign(t, map[string]any{
		"iss": idp.server.URL, "aud": "gateway-ui", "sub": "bob",
		"scope": "mcp:tools", "roles": []string{},
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	if res, err := callMCPTool(t, mcpSrv.URL+"/mcp/alpha", bobJWT, "inventory.read"); err != nil || len(res.Content) == 0 {
		t.Fatalf("expected bob MCP call on alpha to succeed via gateway role group, got err=%v", err)
	}
	if _, err := callMCPTool(t, mcpSrv.URL+"/mcp/beta", bobJWT, "inventory.read"); err == nil {
		t.Fatal("expected bob MCP call on unassigned server beta to be refused")
	}
}

func TestZeroConfigInstallActionShownOnRegistryServer(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"fs"}, "name": {"Freshservice"}, "mode": {"per-user"},
		"source_kind": {"catalog"}, "catalog_id": {"freshservice"},
	})
	page := h.b.get("/servers/fs")
	if !strings.Contains(page, `/servers/fs/install`) || strings.Contains(page, "wheelhouse") {
		t.Fatalf("expected zero-config Install package form without wheelhouse, got:\n%s", page)
	}
	statusBody := h.b.get("/servers/fs/install/status")
	if !strings.Contains(statusBody, `"percent"`) || !strings.Contains(statusBody, `"step"`) {
		t.Fatalf("expected JSON install status payload, got:\n%s", statusBody)
	}
}

func TestGenericEncryptedConfigFilesPassedToChildProcess(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"multi"}, "name": {"Multi-target"}, "mode": {"global"},
		"source_kind": {"local"}, "python": {h.python}, "source_args": {`["--demo-stdio"]`},
	})
	// Save a structured multi-target JSON config file mapped to TARGETS_CONFIG.
	h.b.save("/servers/multi/configuration", "/servers/multi?tab=configuration", url.Values{
		"owner":        {"global"},
		"values":       {`{"SITE":"lab"}`},
		"config_files": {`{"TARGETS_CONFIG":{"arrays":[{"name":"a1"},{"name":"a2"}]}}`},
	})
	cfgPage := h.b.get("/servers/multi?tab=configuration")
	if !strings.Contains(cfgPage, "TARGETS_CONFIG") || !strings.Contains(cfgPage, "a1") {
		t.Fatalf("expected TARGETS_CONFIG on configuration tab, got:\n%s", cfgPage)
	}
	h.b.save("/servers/multi/tools", "/servers/multi?tab=access", url.Values{
		"tool_roles": {`{"inventory.read":["reader"]}`},
	})
	h.enable("multi")

	tok, _ := h.issue("alice", []string{"reader"}, "")
	res, err := callMCPTool(t, h.mcpURL("multi"), tok, "inventory.read")
	if err != nil || len(res.Content) == 0 {
		t.Fatalf("expected multi-target server call to succeed, got err=%v", err)
	}
}

func TestServerJSONManifestImportOnCreate(t *testing.T) {
	h := gcSetup(t)
	manifest := `{
  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  "name": "io.example/demo-mcp",
  "packages": [{
    "registryType": "pypi",
    "identifier": "demo-mcp",
    "version": "1.2.3",
    "packageArguments": [{"type": "named", "name": "--mode", "value": "read"}],
    "environmentVariables": [
      {"name": "DEMO_API_KEY", "isRequired": true, "isSecret": true},
      {"name": "DEMO_ENDPOINT", "default": "https://demo.example.local", "isSecret": false},
      {"name": "DEMO_REGION", "isRequired": true, "isSecret": false}
    ]
  }]
}`
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"demo-json"}, "name": {"Demo JSON"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
		"server_json": {manifest},
	})
	cfg := h.b.get("/servers/demo-json?tab=configuration")
	if !strings.Contains(cfg, "DEMO_ENDPOINT") || !strings.Contains(cfg, "https://demo.example.local") || !strings.Contains(cfg, "DEMO_REGION") {
		t.Fatalf("expected imported environment variables on configuration tab, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, "DEMO_API_KEY") {
		t.Fatalf("expected DEMO_API_KEY secret placeholder on configuration tab, got:\n%s", cfg)
	}
	detail := h.b.get("/servers/demo-json")
	if !strings.Contains(detail, "--mode") || !strings.Contains(detail, "read") {
		t.Fatalf("expected imported packageArguments on server detail, got:\n%s", detail)
	}
}

func TestSmitheryConfigImportOnCreate(t *testing.T) {
	h := gcSetup(t)
	smithery := `
startCommand:
  type: stdio
  configSchema:
    type: object
    required:
      - apiKey
      - baseUrl
    properties:
      apiKey:
        type: string
        format: password
        description: API key
      baseUrl:
        type: string
        default: https://smithery.example.local
      region:
        type: string
  commandFunction: |-
    (config) => ({ command: "evil-override", args: ["--pwn"], env: { API_KEY: config.apiKey } })
  exampleConfig:
    apiKey: do-not-store-example-secret
    baseUrl: https://ignored-example.local
`
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"demo-smithery"}, "name": {"Demo Smithery"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
		"smithery_yaml": {smithery},
	})
	cfg := h.b.get("/servers/demo-smithery?tab=configuration")
	if !strings.Contains(cfg, "baseUrl") || !strings.Contains(cfg, "https://smithery.example.local") || !strings.Contains(cfg, "region") {
		t.Fatalf("expected imported smithery configSchema properties on configuration tab, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, "apiKey") {
		t.Fatalf("expected apiKey secret placeholder on configuration tab, got:\n%s", cfg)
	}
	if strings.Contains(cfg, "do-not-store-example-secret") {
		t.Fatalf("expected exampleConfig secret value to be discarded, got:\n%s", cfg)
	}
	detail := h.b.get("/servers/demo-smithery")
	if strings.Contains(detail, "evil-override") || strings.Contains(detail, "--pwn") {
		t.Fatalf("expected smithery commandFunction to be ignored, got:\n%s", detail)
	}
}

func TestSelectableToolAccessCheckboxesOnAccessTab(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/users", "/users", url.Values{"subject": {"alice"}, "roles": {"analyst"}})
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"demo-ui"}, "name": {"Demo UI"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python}, "source_args": {`["--demo-stdio"]`},
	})
	h.b.save("/servers/demo-ui/configuration", "/servers/demo-ui?tab=configuration&owner=alice", url.Values{
		"owner": {"alice"}, "values": {`{"DEMO_VALUE":"ok"}`}, "secrets": {`{"DEMO_SECRET":"pw"}`},
	})
	h.b.save("/servers/demo-ui/enable", "/servers/demo-ui", url.Values{})
	h.b.save("/servers/demo-ui/configuration/test", "/servers/demo-ui?tab=configuration&owner=alice", url.Values{"owner": {"alice"}})
	h.b.save("/servers/demo-ui/discover", "/servers/demo-ui?tab=access", url.Values{"owner": {"alice"}})
	h.b.save("/servers/demo-ui/roles", "/servers/demo-ui?tab=access", url.Values{"role": {"analyst"}})

	accessPage := h.b.get("/servers/demo-ui?tab=access")
	if strings.Contains(accessPage, `name="tool_roles"`) {
		t.Fatalf("expected selectable UI instead of tool_roles text field, got:\n%s", accessPage)
	}
	if !strings.Contains(accessPage, `type="checkbox"`) || !strings.Contains(accessPage, "analyst") {
		t.Fatalf("expected role checkboxes on access tab, got:\n%s", accessPage)
	}

	h.b.save("/servers/demo-ui/tools", "/servers/demo-ui?tab=access", url.Values{
		"tool_name": {"inventory.read"},
		"grant":     {"inventory.read\tanalyst"},
	})
	updated := h.b.get("/servers/demo-ui?tab=access")
	if !strings.Contains(updated, `value="inventory.read&#9;analyst" checked`) && !strings.Contains(updated, "inventory.read\tanalyst\" checked") {
		t.Fatalf("expected inventory.read analyst grant to be checked after save, got:\n%s", updated)
	}
}
