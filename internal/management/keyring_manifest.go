package management

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

func mergeNodeKeyring(rec *record, entries []nodeKeyringEntry) {
	for _, k := range entries {
		key := "KEYRING::" + k.Service + "::" + k.Username
		if !containsString(rec.PredictedSecrets, key) {
			rec.PredictedSecrets = append(rec.PredictedSecrets, key)
		}
	}
	sort.Strings(rec.PredictedSecrets)
}

func materializeManifestKeyring(rec record, cfg *gateway.Configuration) {
	for k, v := range cfg.Fields {
		if !strings.HasPrefix(k, "KEYRING::") {
			continue
		}
		parts := strings.SplitN(strings.TrimPrefix(k, "KEYRING::"), "::", 2)
		delete(cfg.Fields, k)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" && v != "" {
			addKeyringEntry(cfg, parts[0], parts[1], v)
		}
	}
	if strings.TrimSpace(rec.NodeManifestYAML) == "" {
		return
	}
	m, err := parseNodeManifest(rec.NodeManifestYAML)
	if err != nil {
		return
	}
	for _, cf := range m.ConfigFiles {
		if cf.Deliver.Env == "" {
			continue
		}
		raw, ok := cfg.ConfigFiles[cf.Deliver.Env]
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		updated, changed := extractConfigFileKeyring(raw, cf.Secrets, cfg)
		if changed {
			cfg.ConfigFiles[cf.Deliver.Env] = updated
		}
	}
}

func addKeyringEntry(cfg *gateway.Configuration, service, username, secret string) {
	if cfg.Keyring == nil {
		cfg.Keyring = map[string]map[string]string{}
	}
	if cfg.Keyring[service] == nil {
		cfg.Keyring[service] = map[string]string{}
	}
	cfg.Keyring[service][username] = secret
	cfg.SecretValues = append(cfg.SecretValues, secret)
}

func extractConfigFileKeyring(raw string, secrets []nodeFileSecret, cfg *gateway.Configuration) (string, bool) {
	var doc map[string]any
	if json.Unmarshal([]byte(raw), &doc) != nil || doc == nil {
		return raw, false
	}
	changed := false
	for _, s := range secrets {
		if s.Inject == "keyring" && s.KeyringService != "" && s.KeyringUsername != "" {
			if extractArrayKeyringSecret(doc, s, cfg) {
				changed = true
			}
		}
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw, false
	}
	return string(out), true
}

func extractArrayKeyringSecret(doc map[string]any, s nodeFileSecret, cfg *gateway.Configuration) bool {
	parts := strings.Split(strings.TrimPrefix(s.Path, "/"), "/")
	if len(parts) != 3 || parts[1] != "*" {
		return false
	}
	arr, ok := doc[parts[0]].([]any)
	if !ok {
		return false
	}
	changed := false
	for _, itemRaw := range arr {
		item, ok := itemRaw.(map[string]any)
		if !ok {
			continue
		}
		secret, _ := item[parts[2]].(string)
		user := resolveKeyringTemplate(s.KeyringUsername, item)
		if secret != "" && user != "" {
			addKeyringEntry(cfg, s.KeyringService, user, secret)
			delete(item, parts[2])
			changed = true
		}
	}
	return changed
}

func resolveKeyringTemplate(tmpl string, item map[string]any) string {
	out := tmpl
	for k, v := range item {
		if s, ok := v.(string); ok {
			out = strings.ReplaceAll(out, "{"+k+"}", s)
		}
	}
	return out
}
