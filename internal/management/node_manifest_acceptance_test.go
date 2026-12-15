package management_test

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeYAMLManifestImportOnCreate(t *testing.T) {
	h := gcSetup(t)
	manifest := `
schema: node804/mcp-manifest/v1
id: com.example/demo-node
title: Demo Node Manifest
description: Declarative node.yaml test server
runtime:
  type: local
  identifier: ` + h.python + `
  version: "1.0.0"
  runner: exec
  transport: stdio
mode: per-user
allowedModes: [per-user]
args:
  - kind: fixed
    value: "--stdio"
  - kind: named
    flag: "--timeout"
    description: Timeout
    default: "30"
env:
  - name: DEMO_FIXED
    fixed: read
  - name: DEMO_ENDPOINT
    description: Endpoint
    default: https://node.example.local
  - name: DEMO_TOKEN
    description: API token
    secret: true
    scope: per-user
configFiles:
  - id: targets
    format: json
    deliver: { env: DEMO_TARGETS_CONFIG }
    scope: shared
    default: { targets: [{ name: primary, host: 10.0.0.10 }] }
    schema:
      type: object
      properties:
        targets: { type: array }
`
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"demo-node"}, "name": {"Demo Node"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
		"node_yaml": {manifest},
	})
	cfg := h.b.get("/servers/demo-node?tab=configuration")
	for _, want := range []string{"DEMO_FIXED", "read", "DEMO_ENDPOINT", "https://node.example.local", "DEMO_TOKEN", "DEMO_TARGETS_CONFIG", "10.0.0.10"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("expected %q on configuration tab, got:\n%s", want, cfg)
		}
	}
	detail := h.b.get("/servers/demo-node")
	for _, want := range []string{"--stdio", "--timeout", "30"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("expected %q on server detail, got:\n%s", want, detail)
		}
	}

	// Reject YAML anchors/aliases and shared mode with per-user secrets.
	badAnchor := strings.Replace(manifest, "version: \"1.0.0\"", "version: &v \"1.0.0\"\n  x-ref: *v", 1)
	if code, _, _ := h.post("/servers", "/servers/new", url.Values{
		"id": {"bad-anchor"}, "name": {"Bad Anchor"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python}, "node_yaml": {badAnchor},
	}); code != 422 {
		t.Fatalf("expected 422 for YAML anchor/alias, got %d", code)
	}
	badMode := strings.Replace(manifest, "allowedModes: [per-user]", "allowedModes: [shared]", 1)
	if code, _, _ := h.post("/servers", "/servers/new", url.Values{
		"id": {"bad-mode"}, "name": {"Bad Mode"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python}, "node_yaml": {badMode},
	}); code != 422 {
		t.Fatalf("expected 422 for shared allowedModes with per-user secret, got %d", code)
	}
}

func TestCuratedCatalogRegistryLoadsManifests(t *testing.T) {
	dir := t.TempDir()
	manifestDir := filepath.Join(dir, "manifests", "com.example", "third-party-mcp")
	if err := os.MkdirAll(manifestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nodeYAML := `
schema: node804/mcp-manifest/v1
id: com.example/third-party-mcp
title: Third Party MCP
description: Curated manifest for an external MCP server
runtime:
  type: pypi
  identifier: third-party-mcp
  version: "2.1.0"
  runner: wheelhouse
mode: per-user
allowedModes: [per-user]
env:
  - name: THIRD_PARTY_URL
    description: Service URL
    default: https://api.thirdparty.local
  - name: THIRD_PARTY_KEY
    description: Service key
    secret: true
    scope: per-user
`
	if err := os.WriteFile(filepath.Join(manifestDir, "node.yaml"), []byte(nodeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_GATEWAY_CATALOG_DIR", dir)

	h := gcSetup(t)
	newPage := h.b.get("/servers/new")
	if !strings.Contains(newPage, "Third Party MCP") || (!strings.Contains(newPage, "com.example/third-party-mcp") && !strings.Contains(newPage, "com.example%2fthird-party-mcp")) {
		t.Fatalf("expected curated catalog manifest on /servers/new, got:\n%s", newPage)
	}
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"third-party"}, "name": {"Third Party"}, "mode": {"per-user"},
		"source_kind": {"catalog"}, "catalog_id": {"com.example/third-party-mcp"},
	})
	cfg := h.b.get("/servers/third-party?tab=configuration")
	if !strings.Contains(cfg, "THIRD_PARTY_URL") || !strings.Contains(cfg, "https://api.thirdparty.local") || !strings.Contains(cfg, "THIRD_PARTY_KEY") {
		t.Fatalf("expected curated manifest config on configuration tab, got:\n%s", cfg)
	}
}

func seedTestRegistry(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	entries := []struct{ id, title, pkg, ver, py, desc string }{
		{"hpe-msa", "HPE MSA", "node804-hpe-msa", "0.1.0", "3.13+", "Read-only visibility for HPE storage arrays."},
		{"freshservice", "Freshservice", "node804-freshservice-mcp", "1.4.1", "3.11+", "Permission-gated tools for Freshservice ITSM."},
		{"panos", "PAN-OS & Panorama", "node804-panos-mcp", "0.2.0", "3.13+", "Focused tools for Palo Alto Networks operations."},
		{"claude-code", "Claude Code history", "node804-claude-code-mcp", "1.0.0", "3.11+", "Read local Claude Code projects and session history."},
		{"switch", "Network switches", "node804-switch", "1.5.0", "3.13+", "Read-only fleet and interface visibility."},
		{"prtg", "PRTG Network Monitor", "node804-prtg", "2.0.0", "3.13+", "Monitoring status, inventory and operational context."},
	}
	for _, e := range entries {
		sub := filepath.Join(dir, "manifests", "dev.node804", e.id)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		yaml := "schema: node804/mcp-manifest/v1\nid: " + e.id + "\ntitle: " + e.title + "\ndescription: " + e.desc + "\nhomepage: https://github.com/Node804/" + e.pkg + "\nruntime:\n  type: pypi\n  identifier: " + e.pkg + "\n  version: \"" + e.ver + "\"\n  python: \"" + e.py + "\"\n"
		if err := os.WriteFile(filepath.Join(sub, "node.yaml"), []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestStructuredConfigWizardUIForNodeManifest(t *testing.T) {
	h := gcSetup(t)
	manifest := `
schema: node804/mcp-manifest/v1
id: com.example/wizard-demo
title: Wizard Demo
description: Structured wizard UI test server
runtime:
  type: local
  identifier: ` + h.python + `
  version: "1.0.0"
  runner: exec
mode: per-user
allowedModes: [per-user]
env:
  - name: TLS_VERIFY
    description: Verify TLS certificates
    format: boolean
    default: "true"
    scope: shared
  - name: LOG_LEVEL
    description: Log verbosity
    choices: [info, debug, warn]
    default: info
    scope: shared
  - name: TIMEOUT
    description: Timeout seconds
    format: number
    default: "30"
    scope: shared
  - name: API_TOKEN
    description: User API token
    secret: true
    scope: per-user
configFiles:
  - id: targets
    format: json
    deliver: { env: TARGETS_CONFIG }
    scope: shared
    default: { arrays: [{ name: san-a, host: 10.0.0.10 }] }
    schema:
      type: object
      required: [arrays]
      properties:
        arrays:
          type: array
          x-node804-key: name
          items:
            type: object
            required: [name, host]
            properties:
              name: { type: string, title: Name }
              host: { type: string, title: Host }
`
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"wizard-demo"}, "name": {"Wizard Demo"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
		"node_yaml": {manifest},
	})

	globalCfg := h.b.get("/servers/wizard-demo?tab=configuration")
	for _, want := range []string{`data-wizard-step`, `name="env_val_TLS_VERIFY"`, `name="env_val_LOG_LEVEL"`, `<option value="debug"`, `type="number"`, `TARGETS_CONFIG`, `san-a`, `10.0.0.10`} {
		if !strings.Contains(globalCfg, want) {
			t.Fatalf("expected %q in structured global configuration UI, got:\n%s", want, globalCfg)
		}
	}

	// Save structured global configuration (add a second array item and toggle values).
	h.b.save("/servers/wizard-demo/configuration", "/servers/wizard-demo?tab=configuration", url.Values{
		"owner":                  {"global"},
		"form_mode":              {"structured"},
		"env_name":               {"TLS_VERIFY", "LOG_LEVEL", "TIMEOUT"},
		"env_bool_TLS_VERIFY":    {"present"},
		"env_val_LOG_LEVEL":      {"debug"},
		"env_val_TIMEOUT":        {"45"},
		"cf_id":                  {"targets"},
		"cf_deliver_targets":     {"TARGETS_CONFIG"},
		"cf_array_key_targets":   {"arrays"},
		"cf_row_targets":         {"0", "1"},
		"cf_cell_targets_0_name": {"san-a"},
		"cf_cell_targets_0_host": {"10.0.0.10"},
		"cf_cell_targets_1_name": {"san-b"},
		"cf_cell_targets_1_host": {"10.0.0.20"},
	})
	afterGlobal := h.b.get("/servers/wizard-demo?tab=configuration")
	for _, want := range []string{`value="debug" selected`, `value="45"`, `san-b`, `10.0.0.20`} {
		if !strings.Contains(afterGlobal, want) {
			t.Fatalf("expected %q after structured save, got:\n%s", want, afterGlobal)
		}
	}

	// Save per-user secret via password input.
	h.b.save("/servers/wizard-demo/configuration", "/servers/wizard-demo?tab=configuration&owner=alice", url.Values{
		"owner":                {"alice"},
		"form_mode":            {"structured"},
		"secret_name":          {"API_TOKEN"},
		"secret_val_API_TOKEN": {"alice-super-secret-token"},
	})
	aliceCfg := h.b.get("/servers/wizard-demo?tab=configuration&owner=alice")
	if strings.Contains(aliceCfg, "alice-super-secret-token") {
		t.Fatalf("secret value leaked into configuration HTML")
	}
	if !strings.Contains(aliceCfg, "API_TOKEN") || !strings.Contains(aliceCfg, `type="password"`) {
		t.Fatalf("expected password field for API_TOKEN on alice config, got:\n%s", aliceCfg)
	}
}

func TestDeleteServerAndRefusals(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{
		"id": {"to-delete"}, "name": {"To Delete"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
	})
	detail := h.b.get("/servers/to-delete")
	if !strings.Contains(detail, `/servers/to-delete/delete`) {
		t.Fatalf("expected delete form on server settings tab, got:\n%s", detail)
	}
	if code, _, _ := h.post("/servers/unknown-id/delete", "/servers/to-delete", url.Values{}); code != 404 {
		t.Fatalf("expected 404 deleting unknown server, got %d", code)
	}
	h.b.save("/servers/to-delete/delete", "/servers/to-delete", url.Values{})
	servers := h.b.get("/servers")
	if strings.Contains(servers, "/servers/to-delete") {
		t.Fatalf("expected deleted server to be removed from /servers, got:\n%s", servers)
	}
}

func TestTwoStepRegistrationWorkflow(t *testing.T) {
	h := gcSetup(t)
	step1 := h.b.get("/servers/new")
	if !strings.Contains(step1, `/servers/new?custom=1`) || !strings.Contains(step1, `/servers/new?catalog=`) {
		t.Fatalf("expected registry cards and custom server card on /servers/new, got:\n%s", step1)
	}
	if strings.Contains(step1, `data-registration-form`) {
		t.Fatalf("expected registration form to be hidden on step 1 of /servers/new")
	}
	step2Catalog := h.b.get("/servers/new?catalog=freshservice")
	if !strings.Contains(step2Catalog, `data-registration-form`) || !strings.Contains(step2Catalog, `Freshservice`) {
		t.Fatalf("expected pre-populated registration form on step 2 catalog, got:\n%s", step2Catalog)
	}
	step2Custom := h.b.get("/servers/new?custom=1")
	if !strings.Contains(step2Custom, `data-registration-form`) {
		t.Fatalf("expected registration form on step 2 custom, got:\n%s", step2Custom)
	}
}

func TestGlobalModeOverridesPerUserManifestScope(t *testing.T) {
	h := gcSetup(t)
	manifest := `
schema: node804/mcp-manifest/v1
id: com.example/global-override
title: Global Override
description: Server with per-user fields registered in global mode
runtime:
  type: local
  identifier: ` + h.python + `
  version: "1.0.0"
  runner: exec
mode: per-user
allowedModes: [per-user]
env:
  - name: SHARED_URL
    description: Shared URL
    default: https://shared.example.local
    scope: shared
  - name: USER_LABEL
    description: Per-user label
    scope: per-user
  - name: USER_SECRET
    description: Per-user secret
    secret: true
    scope: per-user
`
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"global-ov"}, "name": {"Global Override"}, "mode": {"global"},
		"source_kind": {"local"}, "python": {h.python},
		"node_yaml": {manifest},
	})
	cfg := h.b.get("/servers/global-ov?tab=configuration")
	for _, want := range []string{`name="env_val_SHARED_URL"`, `name="env_val_USER_LABEL"`, `name="secret_val_USER_SECRET"`} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("expected %q on global configuration tab when mode=global, got:\n%s", want, cfg)
		}
	}
}
