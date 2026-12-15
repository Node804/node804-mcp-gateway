package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

func parseStructuredConfiguration(form url.Values) (map[string]string, map[string]string, map[string]string, error) {
	values, err := parseStructuredEnvValues(form)
	if err != nil {
		return nil, nil, nil, err
	}
	secrets, err := parseStructuredSecrets(form)
	if err != nil {
		return nil, nil, nil, err
	}
	configFiles, err := parseStructuredConfigFiles(form)
	if err != nil {
		return nil, nil, nil, err
	}
	return values, secrets, configFiles, nil
}

func parseStructuredEnvValues(form url.Values) (map[string]string, error) {
	values := map[string]string{}
	for _, name := range form["env_name"] {
		if !environmentName.MatchString(name) {
			return nil, errors.New("Use valid environment variable names.")
		}
		if form.Has("env_bool_" + name) {
			if form.Get("env_val_"+name) == "on" || strings.EqualFold(form.Get("env_val_"+name), "true") {
				values[name] = "true"
			} else {
				values[name] = "false"
			}
			continue
		}
		val := form.Get("env_val_" + name)
		if len(val) > 8192 || strings.ContainsRune(val, '\x00') {
			return nil, errors.New("Environment values must be up to 8192 bytes without null bytes.")
		}
		values[name] = val
	}
	if key := strings.TrimSpace(form.Get("custom_env_key")); key != "" {
		if !environmentName.MatchString(key) {
			return nil, errors.New("Use valid environment variable names.")
		}
		values[key] = form.Get("custom_env_val")
	}
	return values, nil
}

func parseStructuredSecrets(form url.Values) (map[string]string, error) {
	secrets := map[string]string{}
	for _, name := range form["secret_name"] {
		if !environmentName.MatchString(name) {
			return nil, errors.New("Use valid secret names.")
		}
		if val := form.Get("secret_val_" + name); val != "" {
			if len(val) > 8192 || strings.ContainsRune(val, '\x00') {
				return nil, errors.New("Secret values must be up to 8192 bytes without null bytes.")
			}
			secrets[name] = val
		}
	}
	if key := strings.TrimSpace(form.Get("custom_secret_key")); key != "" {
		if !environmentName.MatchString(key) {
			return nil, errors.New("Use valid secret names.")
		}
		if val := form.Get("custom_secret_val"); val != "" {
			secrets[key] = val
		}
	}
	return secrets, nil
}

func parseStructuredConfigFiles(form url.Values) (map[string]string, error) {
	out := map[string]string{}
	for _, id := range form["cf_id"] {
		envName := strings.TrimSpace(form.Get("cf_deliver_" + id))
		if !environmentName.MatchString(envName) {
			return nil, errors.New("Use valid environment variable names for config files.")
		}
		arrayKey := strings.TrimSpace(form.Get("cf_array_key_" + id))
		if arrayKey == "" {
			if raw := strings.TrimSpace(form.Get("cf_raw_" + id)); raw != "" {
				out[envName] = raw
			}
			continue
		}
		encoded, err := assembleArrayConfigJSON(form, id, arrayKey)
		if err != nil {
			return nil, err
		}
		out[envName] = encoded
	}
	return out, nil
}

func assembleArrayConfigJSON(form url.Values, id, arrayKey string) (string, error) {
	prefix := "cf_cell_" + id + "_"
	rowIDs := slices.Clone(form["cf_row_"+id])
	var items []map[string]any
	for _, rowID := range rowIDs {
		item := map[string]any{}
		rowPrefix := prefix + rowID + "_"
		for key, vals := range form {
			if !strings.HasPrefix(key, rowPrefix) || len(vals) == 0 {
				continue
			}
			col := strings.TrimPrefix(key, rowPrefix)
			if v := strings.TrimSpace(vals[0]); v != "" {
				if n, err := strconv.Atoi(v); err == nil && (col == "port" || col == "v2_port") {
					item[col] = n
				} else {
					item[col] = v
				}
			}
		}
		if len(item) > 0 {
			items = append(items, item)
		}
	}
	if items == nil {
		items = []map[string]any{}
	}
	b, err := json.MarshalIndent(map[string]any{arrayKey: items}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func buildRoleToolChecks(srv record, roleName string, g roleGroup) []roleToolCheck {
	seen := map[string]bool{}
	var names []string
	for name := range srv.DiscoveredTools {
		seen[name] = true
		names = append(names, name)
	}
	for name := range srv.Tools {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]roleToolCheck, 0, len(names))
	for _, toolName := range names {
		checked := slices.Contains(srv.Tools[toolName], roleName) || slices.Contains(g.Grants[srv.ID], toolName)
		out = append(out, roleToolCheck{Name: toolName, Description: srv.DiscoveredTools[toolName].Description, Checked: checked})
	}
	return out
}

func (a *App) testConfiguration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	if rec.Mode == gateway.Global || owner == "" {
		owner = "global"
	}
	if !rec.runnable() || !ownerID.MatchString(owner) {
		r.URL.RawQuery = url.Values{"tab": {"configuration"}, "owner": {owner}}.Encode()
		a.detail(w, r, "Install or configure an executable before testing configuration.", 422)
		return
	}
	if rec.Mode == gateway.PerUser && owner != "global" {
		if _, hasPersonal := rec.GenericConfigurations[owner]; !hasPersonal {
			r.URL.RawQuery = url.Values{"tab": {"configuration"}, "owner": {owner}}.Encode()
			a.detail(w, r, "No personal configuration saved for "+owner+". Save configuration for "+owner+" first.", 422)
			return
		}
	}
	tools, diag, err := a.mcp.DiagnoseInstalled(r.Context(), installedSnapshot(rec), owner)
	if err != nil {
		_ = a.repo.save(record{ID: id}, "Configuration test failed", func(current *record) error {
			current.ConfigVerified = false
			current.ConfigVerifiedAt = ""
			current.ConfigTestLog = diag
			return nil
		})
		r.URL.RawQuery = url.Values{"tab": {"configuration"}, "owner": {owner}}.Encode()
		a.detail(w, r, "Configuration test failed. Verify your endpoint, credentials, and approved command.", 422)
		return
	}
	_ = a.repo.save(record{ID: id}, "Configuration verified", func(current *record) error {
		current.ConfigVerified = true
		current.ConfigVerifiedAt = time.Now().UTC().Format("Jan 2, 15:04 UTC")
		current.ConfigTestLog = fmt.Sprintf("Connected cleanly; %d tools reported.", len(tools))
		return nil
	})
	redirectSaved(w, r, configLocation(id, owner))
}
