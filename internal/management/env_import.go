package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

var catalogPredictions = map[string]struct {
	values  []string
	secrets []string
}{
	"hpe-msa":      {values: []string{"MSA_MODE", "MSA_TLS_VERIFY"}, secrets: []string{"MSA_USERNAME", "MSA_PASSWORD"}},
	"freshservice": {values: []string{"FRESHSERVICE_DOMAIN"}, secrets: []string{"FRESHSERVICE_API_KEY"}},
	"panos":        {values: []string{"PANOS_HOST"}, secrets: []string{"PANOS_API_KEY"}},
	"switch":       {values: []string{"SWITCH_HOST", "SWITCH_USERNAME"}, secrets: []string{"SWITCH_PASSWORD"}},
	"prtg":         {values: []string{"PRTG_URL"}, secrets: []string{"PRTG_API_TOKEN"}},
}

func isSecretEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, token := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASS"} {
		if strings.Contains(upper, token) {
			return true
		}
	}
	return false
}

func parseEnvExample(raw string) (map[string]string, []string, error) {
	values := map[string]string{}
	var secrets []string
	seenSecrets := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if !environmentName.MatchString(key) || len(val) > 8192 || strings.ContainsRune(val, '\x00') {
			return nil, nil, errors.New("Use valid environment names and values in .env.example.")
		}
		if len(values)+len(secrets) >= 100 {
			return nil, nil, errors.New(".env.example exceeds 100 entries.")
		}
		if isSecretEnvKey(key) {
			if !seenSecrets[key] {
				seenSecrets[key] = true
				secrets = append(secrets, key)
			}
			continue
		}
		values[key] = val
	}
	sort.Strings(secrets)
	return values, secrets, nil
}

func applyPredictedConfiguration(rec *record, rawEnv string) error {
	values, secrets, err := parseEnvExample(rawEnv)
	if err != nil {
		return err
	}
	if pred, ok := catalogPredictions[rec.Source.CatalogID]; ok {
		for _, k := range pred.values {
			if _, exists := values[k]; !exists {
				values[k] = ""
			}
		}
		for _, k := range pred.secrets {
			if !containsString(secrets, k) {
				secrets = append(secrets, k)
			}
		}
		sort.Strings(secrets)
	}
	if len(secrets) > 0 {
		rec.PredictedSecrets = secrets
	}
	nonEmpty := map[string]string{}
	var emptyKeys []string
	for k, v := range values {
		if v != "" {
			nonEmpty[k] = v
		} else {
			emptyKeys = append(emptyKeys, k)
		}
	}
	sort.Strings(emptyKeys)
	if len(emptyKeys) > 0 {
		rec.PredictedValues = emptyKeys
	}
	if len(nonEmpty) > 0 {
		if rec.GenericConfigurations == nil {
			rec.GenericConfigurations = map[string]environmentConfiguration{}
		}
		rec.GenericConfigurations["global"] = environmentConfiguration{Values: nonEmpty}
	}
	return nil
}

type serverJSONManifest struct {
	Packages []serverJSONPackage `json:"packages"`
}

type serverJSONPackage struct {
	PackageArguments []struct {
		Name    string `json:"name"`
		Value   string `json:"value"`
		Default string `json:"default"`
	} `json:"packageArguments"`
	EnvironmentVariables []struct {
		Name     string `json:"name"`
		Default  string `json:"default"`
		IsSecret bool   `json:"isSecret"`
	} `json:"environmentVariables"`
}

func applyServerJSON(rec *record, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var manifest serverJSONManifest
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		return errors.New("Invalid server.json manifest: expected JSON matching the MCP server schema.")
	}
	if len(manifest.Packages) == 0 {
		return nil
	}
	pkg := manifest.Packages[0]
	if len(rec.Source.Arguments) == 0 {
		rec.Source.Arguments = extractServerJSONArgs(pkg)
	}
	mergeServerJSONEnv(rec, pkg)
	return nil
}

func extractServerJSONArgs(pkg serverJSONPackage) []string {
	var args []string
	for _, arg := range pkg.PackageArguments {
		if name := strings.TrimSpace(arg.Name); name != "" {
			args = append(args, name)
		}
		val := strings.TrimSpace(arg.Value)
		if val == "" {
			val = strings.TrimSpace(arg.Default)
		}
		if val != "" {
			args = append(args, val)
		}
	}
	return args
}

func mergeServerJSONEnv(rec *record, pkg serverJSONPackage) {
	for _, env := range pkg.EnvironmentVariables {
		name := strings.TrimSpace(env.Name)
		if name == "" {
			continue
		}
		if env.IsSecret || isSecretEnvKey(name) {
			if !containsString(rec.PredictedSecrets, name) {
				rec.PredictedSecrets = append(rec.PredictedSecrets, name)
			}
			continue
		}
		ensureGlobalConfig(rec)[name] = env.Default
	}
	sort.Strings(rec.PredictedSecrets)
}

func ensureGlobalConfig(rec *record) map[string]string {
	if rec.GenericConfigurations == nil {
		rec.GenericConfigurations = map[string]environmentConfiguration{}
	}
	cfg := rec.GenericConfigurations["global"]
	if cfg.Values == nil {
		cfg.Values = map[string]string{}
	}
	rec.GenericConfigurations["global"] = cfg
	return cfg.Values
}

type smitheryManifest struct {
	StartCommand struct {
		ConfigSchema struct {
			Properties map[string]smitheryProperty `yaml:"properties" json:"properties"`
		} `yaml:"configSchema" json:"configSchema"`
		ExampleConfig map[string]any `yaml:"exampleConfig" json:"exampleConfig"`
	} `yaml:"startCommand" json:"startCommand"`
}

type smitheryProperty struct {
	Format    string `yaml:"format" json:"format"`
	WriteOnly bool   `yaml:"writeOnly" json:"writeOnly"`
	Default   any    `yaml:"default" json:"default"`
}

func applySmitheryYAML(rec *record, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var manifest smitheryManifest
	if err := yaml.Unmarshal([]byte(raw), &manifest); err != nil {
		return errors.New("Invalid smithery.yaml manifest: expected valid YAML.")
	}
	props := manifest.StartCommand.ConfigSchema.Properties
	if len(props) > 0 {
		mergeSmitheryProperties(rec, props)
		return nil
	}
	mergeSmitheryExampleKeys(rec, manifest.StartCommand.ExampleConfig)
	return nil
}

func mergeSmitheryProperties(rec *record, props map[string]smitheryProperty) {
	for key, prop := range props {
		name := strings.TrimSpace(key)
		if name == "" {
			continue
		}
		if prop.Format == "password" || prop.WriteOnly || isSecretEnvKey(name) {
			if !containsString(rec.PredictedSecrets, name) {
				rec.PredictedSecrets = append(rec.PredictedSecrets, name)
			}
			continue
		}
		val := ""
		if prop.Default != nil {
			val = fmt.Sprint(prop.Default)
		}
		ensureGlobalConfig(rec)[name] = val
	}
	sort.Strings(rec.PredictedSecrets)
}

func mergeSmitheryExampleKeys(rec *record, example map[string]any) {
	for key := range example {
		name := strings.TrimSpace(key)
		if name == "" {
			continue
		}
		if isSecretEnvKey(name) {
			if !containsString(rec.PredictedSecrets, name) {
				rec.PredictedSecrets = append(rec.PredictedSecrets, name)
			}
			continue
		}
		if _, exists := ensureGlobalConfig(rec)[name]; !exists {
			ensureGlobalConfig(rec)[name] = ""
		}
	}
	sort.Strings(rec.PredictedSecrets)
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
