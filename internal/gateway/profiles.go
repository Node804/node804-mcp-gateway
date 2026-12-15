package gateway

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
)

type Profile string

const Installed Profile = "installed-stdio"

const HPEMSA Profile = "node804-hpe-msa"

// HPEMSARegistration is deliberately limited to three read/diagnostic tools.
// The broader upstream catalog never automatically becomes a gateway grant.
func HPEMSARegistration(python string, mode Mode) Registration {
	return Registration{Mode: mode, Profile: HPEMSA, Command: python, Args: []string{"-I", "-m", "hpe_msa_mcp"},
		Tools: []Tool{{Name: "server_status", Roles: []string{"msa-reader"}},
			{Name: "list_arrays", Roles: []string{"msa-reader"}},
			{Name: "check_connectivity", Roles: []string{"msa-operator"}}}}
}

func validateProfile(reg Registration) error {
	if reg.Profile != "" && reg.Profile != HPEMSA && reg.Profile != Installed {
		return errors.New("unknown server profile")
	}
	if len(reg.GlobalFields) > 0 && (reg.Profile != HPEMSA || reg.Mode != PerUser) {
		return errors.New("global fields require per-user MSA profile")
	}
	for i, field := range reg.GlobalFields {
		if slices.Contains(reg.GlobalFields[:i], field) {
			return errors.New("duplicate global field policy")
		}
		if field != "MSA_HOST" && field != "MSA_TLS_CA" {
			return errors.New("only MSA host and CA may be fixed globally in this spike")
		}
	}
	if reg.Profile == HPEMSA && (len(reg.Environment) > 0 || !slices.Equal(reg.Args, []string{"-I", "-m", "hpe_msa_mcp"})) {
		return errors.New("MSA profile requires isolated module launch")
	}
	return nil
}

func resolveConfiguration(snap Snapshot, subject string) (Configuration, error) {
	reg := snap.Registration
	owner := subject
	if reg.Mode == Global {
		owner = "global"
	}
	c, err := snap.Configuration(owner)
	if err != nil {
		return Configuration{}, err
	}
	// Never write into the source's copy.
	if c.Fields != nil {
		fields := make(map[string]string, len(c.Fields))
		for k, v := range c.Fields {
			fields[k] = v
		}
		c.Fields = fields
	}
	if len(reg.GlobalFields) == 0 {
		return c, nil
	}
	shared, err := snap.Configuration("global")
	if err != nil {
		return Configuration{}, err
	}
	if c.Fields == nil {
		return Configuration{}, errors.New("personal MSA fields required")
	}
	for _, field := range reg.GlobalFields {
		if _, exists := c.Fields[field]; exists {
			return Configuration{}, errors.New("globally fixed field cannot be overridden")
		}
		value := shared.Fields[field]
		if value == "" {
			return Configuration{}, errors.New("globally fixed field missing")
		}
		c.Fields[field] = value
	}
	return c, nil
}

type childConfig struct {
	dir     string
	env     []string
	secrets []string
}

func (c childConfig) close() {
	if c.dir != "" {
		_ = os.RemoveAll(c.dir)
	}
}

func prepareChild(reg Registration, c Configuration) (childConfig, error) {
	child := childConfig{env: append([]string{}, reg.Environment...)}
	if runtime.GOOS == "windows" {
		child.env = append(child.env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	if reg.Profile == Installed {
		return prepareInstalled(child, c)
	}
	if reg.Profile == "" {
		if c.APIKey == "" || c.Zone == "" {
			return child, errors.New("fixture configuration required")
		}
		child.env = append(child.env, "UPSTREAM_API_KEY="+c.APIKey, "UPSTREAM_ZONE="+c.Zone)
		child.secrets = []string{c.APIKey}
		return child, nil
	}
	f := c.Fields
	for name := range f {
		if !slices.Contains([]string{"MSA_NAME", "MSA_HOST", "MSA_USERNAME", "MSA_PASSWORD", "MSA_TLS_CA"}, name) {
			return child, errors.New("unknown MSA field")
		}
	}
	for _, field := range []string{"MSA_NAME", "MSA_HOST", "MSA_USERNAME", "MSA_PASSWORD"} {
		if f[field] == "" {
			return child, errors.New("required MSA field missing")
		}
	}
	// The integration spike is constrained to a local simulator, not real IT assets.
	u, err := url.Parse("https://" + f["MSA_HOST"])
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" || !net.ParseIP(u.Hostname()).IsLoopback() {
		return child, errors.New("MSA spike requires a loopback host and port")
	}
	child.dir, err = os.MkdirTemp("", "mcp-gateway-msa-")
	if err != nil {
		return child, err
	}
	ok := false
	defer func() {
		if !ok {
			child.close()
		}
	}()
	data, err := json.Marshal(map[string]any{"arrays": []any{map[string]any{"name": f["MSA_NAME"], "host": f["MSA_HOST"], "username": f["MSA_USERNAME"]}}})
	if err != nil {
		return child, err
	}
	configPath := filepath.Join(child.dir, "arrays.json")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		return child, err
	}
	child.env = append(child.env, "HOME="+child.dir, "USERPROFILE="+child.dir, "APPDATA="+child.dir, "LOCALAPPDATA="+child.dir,
		"XDG_CONFIG_HOME="+child.dir, "PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring",
		"MSA_MODE=read", "MSA_TLS_VERIFY=true", "MSA_API_TIMEOUT=3", "MSA_ARRAYS_CONFIG="+configPath,
		"MSA_USERNAME="+f["MSA_USERNAME"], "MSA_PASSWORD="+f["MSA_PASSWORD"])
	if ca := f["MSA_TLS_CA"]; ca != "" {
		// #nosec G304 -- ca is an administrator-configured absolute regular file path.
		data, err := os.ReadFile(ca)
		if err != nil {
			return child, err
		}
		path := filepath.Join(child.dir, "ca.pem")
		// #nosec G703 -- path joins a fresh MkdirTemp directory with constant "ca.pem".
		if err := os.WriteFile(path, data, 0600); err != nil {
			return child, err
		}
		child.env = append(child.env, "MSA_TLS_CA="+path)
	}
	child.secrets = []string{f["MSA_PASSWORD"]}
	ok = true
	return child, nil
}

func prepareInstalled(child childConfig, c Configuration) (childConfig, error) {
	dir, err := os.MkdirTemp("", "mcp-gateway-stdio-")
	if err != nil {
		return child, err
	}
	child.dir = dir
	child.env = append(child.env,
		"HOME="+dir, "USERPROFILE="+dir, "APPDATA="+dir, "LOCALAPPDATA="+dir,
		"XDG_CONFIG_HOME="+dir, "TMP="+dir, "TEMP="+dir,
	)
	for k, v := range c.Fields {
		child.env = append(child.env, k+"="+v)
	}
	if err := writeConfigFiles(&child, c.ConfigFiles); err != nil {
		child.close()
		return child, err
	}
	if err := setupKeyring(&child, c.Keyring, c.Fields["PYTHONPATH"]); err != nil {
		child.close()
		return child, err
	}
	child.secrets = slices.Clone(c.SecretValues)
	for _, accounts := range c.Keyring {
		for _, secret := range accounts {
			if secret != "" {
				child.secrets = append(child.secrets, secret)
			}
		}
	}
	return child, nil
}

const gatewayKeyringPy = `import json, os
from keyring.backend import KeyringBackend

class GatewayKeyring(KeyringBackend):
    priority = 10

    def _load(self):
        path = os.path.join(os.path.dirname(__file__), ".gateway-keyring.json")
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except OSError:
            return {}

    def get_password(self, service, username):
        return self._load().get(service, {}).get(username)

    def set_password(self, service, username, password):
        raise RuntimeError("GatewayKeyring is read-only")

    def delete_password(self, service, username):
        raise RuntimeError("GatewayKeyring is read-only")
`

func setupKeyring(child *childConfig, entries map[string]map[string]string, existingPYPath string) error {
	if len(entries) == 0 {
		child.env = append(child.env, "PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring")
		return nil
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(child.dir, ".gateway-keyring.json"), data, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(child.dir, "gateway_keyring.py"), []byte(gatewayKeyringPy), 0600); err != nil {
		return err
	}
	pyPath := child.dir
	if existingPYPath != "" {
		pyPath = child.dir + string(os.PathListSeparator) + existingPYPath
	}
	child.env = append(child.env,
		"PYTHON_KEYRING_BACKEND=gateway_keyring.GatewayKeyring",
		"PYTHONPATH="+pyPath,
	)
	return nil
}

func writeConfigFiles(child *childConfig, files map[string]string) error {
	idx := 0
	for envName, content := range files {
		idx++
		path := filepath.Join(child.dir, "cfg-"+string(rune('a'+(idx%26)))+".json")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			return err
		}
		child.env = append(child.env, envName+"="+path)
	}
	return nil
}
