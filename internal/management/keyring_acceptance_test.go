package management

import (
	"strings"
	"testing"
)

func TestManifestKeyringParsingAndMaterialization(t *testing.T) {
	manifest := `schema: node804/mcp-manifest/v1
id: io.github.Node804/switch-test
title: Switch Test
description: Keyring test manifest
runtime:
  type: pypi
  identifier: node804-switch
  version: "1.5.0"
  runner: uvx
mode: per-user
keyring:
  - service: switch-mcp
    username: __default__
    description: Default switch credential
    scope: per-user
configFiles:
  - id: switches
    format: json
    deliver: { env: SWITCH_SWITCHES_CONFIG }
    scope: shared
    default: { switches: [] }
    schema:
      type: object
      properties:
        switches:
          type: array
          x-node804-key: name
          items:
            type: object
            properties:
              name: { type: string }
              host: { type: string }
              password: { type: string, writeOnly: true }
    secrets:
      - path: /switches/*/password
        scope: per-user
        inject: keyring
        keyringService: switch-mcp
        keyringUsername: "{name}"
`
	m, err := parseNodeManifest(manifest)
	if err != nil {
		t.Fatalf("parseNodeManifest: %v", err)
	}
	if len(m.Keyring) != 1 || m.Keyring[0].Service != "switch-mcp" {
		t.Fatalf("unexpected keyring entries: %#v", m.Keyring)
	}

	// Missing keyringService/keyringUsername with inject: keyring is rejected.
	bad := strings.Replace(manifest, "keyringService: switch-mcp\n", "", 1)
	if _, err := parseNodeManifest(bad); err == nil {
		t.Fatal("expected error for inject: keyring without keyringService")
	}

	rec := record{
		ID:               "switch-test",
		Mode:             "per-user",
		NodeManifestYAML: manifest,
		GenericConfigurations: map[string]environmentConfiguration{
			"alice": {
				Secrets: map[string]string{
					"KEYRING::switch-mcp::__default__": "default-keyring-canary",
				},
				ConfigFiles: map[string]string{
					"SWITCH_SWITCHES_CONFIG": `{"switches":[{"name":"core-1","host":"10.0.0.1","password":"switch-keyring-canary"}]}`,
				},
			},
		},
	}
	cfg, err := buildInstalledConfig(rec, "alice")
	if err != nil {
		t.Fatalf("buildInstalledConfig: %v", err)
	}
	if cfg.Keyring["switch-mcp"]["core-1"] != "switch-keyring-canary" {
		t.Fatalf("expected core-1 keyring secret, got %#v", cfg.Keyring)
	}
	if cfg.Keyring["switch-mcp"]["__default__"] != "default-keyring-canary" {
		t.Fatalf("expected __default__ keyring secret, got %#v", cfg.Keyring)
	}
	if _, leaked := cfg.Fields["KEYRING::switch-mcp::__default__"]; leaked {
		t.Fatal("synthetic KEYRING:: key should not remain in env Fields")
	}
	if strings.Contains(cfg.ConfigFiles["SWITCH_SWITCHES_CONFIG"], "switch-keyring-canary") {
		t.Fatalf("plaintext password leaked into materialized config file: %s", cfg.ConfigFiles["SWITCH_SWITCHES_CONFIG"])
	}
}

func TestPerUserNodeYAMLDoesNotPolluteGlobalEnv(t *testing.T) {
	manifest := `schema: node804/mcp-manifest/v1
id: io.github.Node804/switch-per-user
title: Switch Per-User
description: Per-user env test
runtime:
  type: pypi
  identifier: node804-switch
  version: "1.5.0"
  runner: uvx
mode: per-user
env:
  - name: SWITCH_PLATFORM
    description: Shared platform
    default: auto
    scope: shared
  - name: SWITCH_USERNAME
    description: Per-user username
    scope: per-user
`
	rec := record{ID: "sw", Mode: "per-user"}
	if err := applyNodeYAML(&rec, manifest); err != nil {
		t.Fatalf("applyNodeYAML: %v", err)
	}
	if _, exists := rec.GenericConfigurations["global"].Values["SWITCH_USERNAME"]; exists {
		t.Fatal("per-user env var SWITCH_USERNAME must not be seeded into global configuration")
	}
	if rec.GenericConfigurations["global"].Values["SWITCH_PLATFORM"] != "auto" {
		t.Fatalf("expected shared SWITCH_PLATFORM=auto in global, got %#v", rec.GenericConfigurations["global"].Values)
	}
	if err := checkGenericOwnerConflicts(&rec, "alice", map[string]string{"SWITCH_USERNAME": "alice"}, nil); err != nil {
		t.Fatalf("unexpected conflict saving per-user SWITCH_USERNAME: %v", err)
	}
}
