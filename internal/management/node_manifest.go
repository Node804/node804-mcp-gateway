package management

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

type nodeManifest struct {
	Schema       string             `yaml:"schema" json:"schema"`
	ID           string             `yaml:"id" json:"id"`
	Title        string             `yaml:"title" json:"title"`
	Description  string             `yaml:"description" json:"description"`
	Homepage     string             `yaml:"homepage" json:"homepage"`
	Mode         string             `yaml:"mode" json:"mode"`
	AllowedModes []string           `yaml:"allowedModes" json:"allowedModes"`
	Runtime      nodeRuntime        `yaml:"runtime" json:"runtime"`
	Env          []nodeEnvVar       `yaml:"env" json:"env"`
	Args         []nodeArg          `yaml:"args" json:"args"`
	Keyring      []nodeKeyringEntry `yaml:"keyring" json:"keyring"`
	ConfigFiles  []nodeConfigFile   `yaml:"configFiles" json:"configFiles"`
}

type nodeKeyringEntry struct {
	Service     string `yaml:"service" json:"service"`
	Username    string `yaml:"username" json:"username"`
	Description string `yaml:"description" json:"description"`
	Scope       string `yaml:"scope" json:"scope"`
	Required    bool   `yaml:"required" json:"required"`
	Lockable    bool   `yaml:"lockable" json:"lockable"`
}

type nodeRuntime struct {
	Type       string `yaml:"type" json:"type"`
	Identifier string `yaml:"identifier" json:"identifier"`
	Version    string `yaml:"version" json:"version"`
	Runner     string `yaml:"runner" json:"runner"`
	Entrypoint string `yaml:"entrypoint" json:"entrypoint"`
	Python     string `yaml:"python" json:"python"`
}

type nodeEnvVar struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Format      string   `yaml:"format" json:"format"`
	Choices     []string `yaml:"choices" json:"choices"`
	Default     string   `yaml:"default" json:"default"`
	Fixed       string   `yaml:"fixed" json:"fixed"`
	Required    bool     `yaml:"required" json:"required"`
	Secret      bool     `yaml:"secret" json:"secret"`
	Scope       string   `yaml:"scope" json:"scope"`
	Lockable    bool     `yaml:"lockable" json:"lockable"`
	Hidden      bool     `yaml:"hidden" json:"hidden"`
}

type nodeArg struct {
	Kind    string `yaml:"kind" json:"kind"`
	Value   string `yaml:"value" json:"value"`
	Flag    string `yaml:"flag" json:"flag"`
	Default string `yaml:"default" json:"default"`
	Secret  bool   `yaml:"secret" json:"secret"`
	Scope   string `yaml:"scope" json:"scope"`
}

type nodeConfigFile struct {
	ID      string `yaml:"id" json:"id"`
	Format  string `yaml:"format" json:"format"`
	Scope   string `yaml:"scope" json:"scope"`
	Deliver struct {
		Env string `yaml:"env" json:"env"`
		Arg string `yaml:"arg" json:"arg"`
	} `yaml:"deliver" json:"deliver"`
	Default     any              `yaml:"default" json:"default"`
	Schema      map[string]any   `yaml:"schema" json:"schema"`
	FieldScopes []nodeFieldScope `yaml:"fieldScopes" json:"fieldScopes"`
	Secrets     []nodeFileSecret `yaml:"secrets" json:"secrets"`
}

type nodeFieldScope struct {
	Path  string `yaml:"path" json:"path"`
	Scope string `yaml:"scope" json:"scope"`
}

type nodeFileSecret struct {
	Path            string `yaml:"path" json:"path"`
	Scope           string `yaml:"scope" json:"scope"`
	Inject          string `yaml:"inject" json:"inject"`
	AllowInline     bool   `yaml:"allowInline" json:"allowInline"`
	KeyringService  string `yaml:"keyringService" json:"keyringService"`
	KeyringUsername string `yaml:"keyringUsername" json:"keyringUsername"`
}

func parseNodeManifest(raw string) (nodeManifest, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &root); err != nil {
		return nodeManifest{}, errors.New("Invalid node.yaml manifest: expected valid YAML or JSON.")
	}
	if err := checkNoAnchorsOrTags(&root); err != nil {
		return nodeManifest{}, err
	}
	var m nodeManifest
	if err := root.Decode(&m); err != nil {
		return nodeManifest{}, errors.New("Invalid node.yaml manifest structure.")
	}
	if err := validateNodeManifest(m); err != nil {
		return nodeManifest{}, err
	}
	return m, nil
}

func checkNoAnchorsOrTags(node *yaml.Node) error {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return errors.New("YAML anchors and aliases are not allowed in node.yaml.")
	}
	if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
		return errors.New("Custom YAML tags are not allowed in node.yaml.")
	}
	for _, child := range node.Content {
		if err := checkNoAnchorsOrTags(child); err != nil {
			return err
		}
	}
	return nil
}

func validateNodeManifest(m nodeManifest) error {
	if m.Schema != "node804/mcp-manifest/v1" {
		return errors.New("Manifest schema must be node804/mcp-manifest/v1.")
	}
	if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.Title) == "" || strings.TrimSpace(m.Description) == "" {
		return errors.New("Manifest requires id, title, and description.")
	}
	if err := validateNodeRuntime(m.Runtime); err != nil {
		return err
	}
	hasPerUser, err := validateNodeValues(m)
	if err != nil {
		return err
	}
	if hasPerUser && slices.Contains(m.AllowedModes, "shared") {
		return errors.New("Manifest cannot allow shared mode when per-user fields or secrets are declared.")
	}
	return nil
}

func validateNodeRuntime(rt nodeRuntime) error {
	if rt.Identifier == "" || rt.Version == "" {
		return errors.New("Manifest runtime requires type, identifier, and version.")
	}
	switch rt.Type {
	case "pypi", "npm", "oci":
		return nil
	case "local":
		if !filepath.IsAbs(rt.Identifier) {
			return errors.New("Manifest local runtime identifier must be an absolute path.")
		}
		return nil
	default:
		return errors.New("Manifest runtime type must be pypi, npm, oci, or local.")
	}
}

func validateNodeValues(m nodeManifest) (bool, error) {
	hasPerUser, err := validateNodeEnv(m.Env)
	if err != nil {
		return false, err
	}
	for _, a := range m.Args {
		if a.Scope == "per-user" || (a.Secret && a.Scope == "") {
			hasPerUser = true
		}
	}
	for _, k := range m.Keyring {
		if strings.TrimSpace(k.Service) == "" || strings.TrimSpace(k.Username) == "" || strings.TrimSpace(k.Description) == "" {
			return false, errors.New("Manifest keyring entries require service, username, and description.")
		}
		if k.Scope == "per-user" || k.Scope == "" {
			hasPerUser = true
		}
	}
	if filePerUser, err := validateNodeConfigFiles(m.ConfigFiles); err != nil {
		return false, err
	} else if filePerUser {
		hasPerUser = true
	}
	return hasPerUser, nil
}

func validateNodeEnv(envs []nodeEnvVar) (bool, error) {
	hasPerUser := false
	seen := map[string]bool{}
	for _, e := range envs {
		if e.Name == "" || seen[e.Name] {
			return false, errors.New("Manifest env names must be unique and non-empty.")
		}
		seen[e.Name] = true
		if e.Secret && (e.Default != "" || e.Fixed != "") {
			return false, errors.New("Manifest secret env vars cannot define default or fixed values.")
		}
		if e.Scope == "per-user" || (e.Secret && e.Scope == "") {
			hasPerUser = true
		}
	}
	return hasPerUser, nil
}

func validateNodeConfigFiles(files []nodeConfigFile) (bool, error) {
	hasPerUser := false
	seen := map[string]bool{}
	for _, cf := range files {
		if cf.ID == "" || seen[cf.ID] {
			return false, errors.New("Manifest configFiles IDs must be unique and non-empty.")
		}
		seen[cf.ID] = true
		if cf.Scope == "per-user" {
			hasPerUser = true
		}
		for _, fs := range cf.FieldScopes {
			if fs.Scope == "per-user" {
				hasPerUser = true
			}
		}
		for _, s := range cf.Secrets {
			if s.Inject == "inline" && !s.AllowInline {
				return false, errors.New("Config file secret with inject: inline requires allowInline: true.")
			}
			if s.Inject == "keyring" && (strings.TrimSpace(s.KeyringService) == "" || strings.TrimSpace(s.KeyringUsername) == "") {
				return false, errors.New("Config file secret with inject: keyring requires keyringService and keyringUsername.")
			}
			if s.Scope == "per-user" || s.Scope == "" {
				hasPerUser = true
			}
		}
	}
	return hasPerUser, nil
}

func applyNodeYAML(rec *record, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	m, err := parseNodeManifest(raw)
	if err != nil {
		return err
	}
	rec.NodeManifestYAML = raw
	if len(rec.Source.Arguments) == 0 {
		rec.Source.Arguments = extractNodeArgs(m.Args)
	}
	mergeNodeEnv(rec, m.Env)
	mergeNodeKeyring(rec, m.Keyring)
	mergeNodeConfigFiles(rec, m.ConfigFiles)
	return nil
}

func extractNodeArgs(args []nodeArg) []string {
	var out []string
	for _, a := range args {
		switch a.Kind {
		case "fixed":
			if a.Value != "" {
				out = append(out, a.Value)
			}
		case "named":
			if a.Flag != "" && a.Default != "" {
				out = append(out, a.Flag, a.Default)
			}
		case "positional":
			if a.Default != "" {
				out = append(out, a.Default)
			}
		}
	}
	return out
}

func mergeNodeEnv(rec *record, envs []nodeEnvVar) {
	for _, e := range envs {
		if e.Secret {
			if !containsString(rec.PredictedSecrets, e.Name) {
				rec.PredictedSecrets = append(rec.PredictedSecrets, e.Name)
			}
			continue
		}
		if rec.Mode != "global" && e.Scope == "per-user" {
			continue
		}
		val := e.Default
		if e.Fixed != "" {
			val = e.Fixed
		}
		ensureGlobalConfig(rec)[e.Name] = val
	}
	sort.Strings(rec.PredictedSecrets)
}

func mergeNodeConfigFiles(rec *record, files []nodeConfigFile) {
	for _, cf := range files {
		if cf.Deliver.Env == "" || cf.Default == nil {
			continue
		}
		encoded, err := json.MarshalIndent(cf.Default, "", "  ")
		if err != nil {
			continue
		}
		if rec.GenericConfigurations == nil {
			rec.GenericConfigurations = map[string]environmentConfiguration{}
		}
		cfg := rec.GenericConfigurations["global"]
		if cfg.ConfigFiles == nil {
			cfg.ConfigFiles = map[string]string{}
		}
		cfg.ConfigFiles[cf.Deliver.Env] = string(encoded)
		rec.GenericConfigurations["global"] = cfg
	}
}
