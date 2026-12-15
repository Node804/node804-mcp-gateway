package management

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

type environmentConfiguration struct {
	Values, Secrets map[string]string
	ConfigFiles     map[string]string `json:"ConfigFiles,omitempty"`
}

var genericToolName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
var environmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func environmentJSON(raw string) (map[string]string, error) {
	values := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return values, nil
	}
	if json.Unmarshal([]byte(raw), &values) != nil || values == nil || len(values) > 100 {
		return nil, errors.New("Use a JSON object of up to 100 environment names and string values.")
	}
	for key, value := range values {
		if !environmentName.MatchString(key) || len(value) > 8192 || strings.ContainsRune(value, '\x00') {
			return nil, errors.New("Use valid environment names and string values of up to 8192 bytes.")
		}
	}
	return values, nil
}
func configFilesJSON(raw string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	var parsed map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &parsed) != nil || parsed == nil || len(parsed) > 16 {
		return nil, errors.New("Use a JSON object mapping up to 16 environment variable names to config file contents.")
	}
	for key, val := range parsed {
		if !environmentName.MatchString(key) || len(val) > 64*1024 {
			return nil, errors.New("Use valid environment names and config file contents of up to 64 KB.")
		}
		var str string
		if json.Unmarshal(val, &str) == nil {
			out[key] = str
		} else {
			out[key] = strings.TrimSpace(string(val))
		}
	}
	return out, nil
}

func (a *App) saveGenericConfiguration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	var values, secrets, configFiles map[string]string
	var err error
	if r.PostFormValue("form_mode") == "structured" {
		values, secrets, configFiles, err = parseStructuredConfiguration(r.PostForm)
	} else {
		values, err = environmentJSON(r.PostFormValue("values"))
		if err == nil {
			secrets, err = environmentJSON(r.PostFormValue("secrets"))
		}
		if err == nil {
			configFiles, err = configFilesJSON(r.PostFormValue("config_files"))
		}
	}
	if !ownerID.MatchString(owner) {
		err = errors.New("Enter a valid configuration owner.")
	}
	if err == nil {
		err = a.repo.save(record{ID: id}, "Configuration saved", func(rec *record) error {
			if rec.Mode == gateway.Global && owner != "global" {
				return errors.New("This server uses global configuration.")
			}
			if rec.GenericConfigurations == nil {
				rec.GenericConfigurations = map[string]environmentConfiguration{}
			}
			saved := rec.GenericConfigurations[owner]
			if saved.Secrets == nil {
				saved.Secrets = map[string]string{}
			}
			for key, value := range secrets {
				if value != "" {
					saved.Secrets[key] = value
				}
			}
			for key := range values {
				if _, exists := saved.Secrets[key]; exists {
					return errors.New("An environment name cannot be both a visible value and a secret.")
				}
			}
			for key := range configFiles {
				if _, exists := values[key]; exists {
					return errors.New("An environment name cannot be both a value and a config file.")
				}
				if _, exists := saved.Secrets[key]; exists {
					return errors.New("An environment name cannot be both a secret and a config file.")
				}
			}
			if err := checkGenericOwnerConflicts(rec, owner, values, saved.Secrets); err != nil {
				return err
			}
			saved.Values = values
			saved.ConfigFiles = configFiles
			rec.GenericConfigurations[owner] = saved
			rec.ConfigVerified = false
			rec.ConfigVerifiedAt = ""
			return nil
		})
	}
	if err != nil {
		r.URL.RawQuery = url.Values{"tab": {"configuration"}, "owner": {owner}}.Encode()
		a.detail(w, r, err.Error(), 422)
		return
	}
	redirectSaved(w, r, configLocation(id, owner))
}

func checkGenericOwnerConflicts(rec *record, owner string, values, secrets map[string]string) error {
	if rec.Mode == gateway.PerUser && owner != "global" {
		shared := rec.GenericConfigurations["global"]
		for _, set := range []map[string]string{values, secrets} {
			for key := range set {
				if _, exists := shared.Values[key]; exists {
					return errors.New("Personal configuration cannot override a globally fixed environment name.")
				}
				if _, exists := shared.Secrets[key]; exists {
					return errors.New("Personal configuration cannot override a globally fixed environment name.")
				}
			}
		}
		return nil
	}
	for other, personal := range rec.GenericConfigurations {
		if other == "global" {
			continue
		}
		for _, set := range []map[string]string{values, secrets} {
			for key := range set {
				if _, exists := personal.Values[key]; exists {
					return errors.New("That shared name already exists in personal configuration. Resolve the conflict before making it global.")
				}
				if _, exists := personal.Secrets[key]; exists {
					return errors.New("That shared name already exists in personal configuration. Resolve the conflict before making it global.")
				}
			}
		}
	}
	return nil
}

// discover imports names with no roles. Recheck the approved command in the save
// transaction because the administrator may have edited it during discovery.
func (a *App) discover(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	if rec.Mode == gateway.Global {
		owner = "global"
	}
	state, _ := rec.state()
	if state != stateEnabled || !ownerID.MatchString(owner) || (rec.Mode == gateway.PerUser && strings.EqualFold(owner, "global")) {
		http.Error(w, "Enable the server and select a configuration owner.", 422)
		return
	}
	if !rec.ConfigVerified {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Test your configuration on the Configuration tab before discovering tools.", 422)
		return
	}
	if rec.Mode == gateway.PerUser {
		if _, hasPersonal := rec.GenericConfigurations[owner]; !hasPersonal {
			r.URL.RawQuery = "tab=access"
			a.detail(w, r, "No personal configuration saved for "+owner+". Save configuration for "+owner+" on the Configuration tab first.", 422)
			return
		}
	}
	snap := installedSnapshot(rec)
	discovered, err := a.mcp.DiscoverInstalledTools(r.Context(), snap, owner)
	if err == nil {
		err = a.saveDiscoveredTools(id, rec, discovered)
	}
	if err != nil {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Tool discovery failed. Check the approved command and configuration.", 422)
		return
	}
	redirectSaved(w, r, "/servers/"+id+"?tab=access")
}

func (a *App) saveDiscoveredTools(id string, rec record, discovered []gateway.DiscoveredTool) error {
	return a.repo.save(record{ID: id}, "Tool names discovered", func(current *record) error {
		state, _ := current.state()
		if state != stateEnabled || current.Mode != rec.Mode || !slices.Equal(current.command(), rec.command()) {
			return errors.New("Server approval changed.")
		}
		if current.Tools == nil {
			current.Tools = map[string][]string{}
		}
		if current.DiscoveredTools == nil {
			current.DiscoveredTools = map[string]gateway.DiscoveredTool{}
		}
		for _, tool := range discovered {
			current.DiscoveredTools[tool.Name] = tool
			if _, ok := current.Tools[tool.Name]; !ok {
				current.Tools[tool.Name] = []string{}
			}
		}
		if len(current.Tools) > 100 {
			return errors.New("Tool catalog exceeds 100 entries.")
		}
		return nil
	})
}

func (a *App) saveGenericTools(w http.ResponseWriter, r *http.Request) {
	var grants map[string][]string
	var err error
	if raw := strings.TrimSpace(r.PostFormValue("tool_roles")); raw != "" {
		grants, err = parseJSONToolGrants(raw)
	} else {
		grants, err = parseSelectedToolGrants(r.PostForm)
	}
	if err == nil {
		err = a.repo.save(record{ID: r.PathValue("id")}, "Tool role grants updated", func(rec *record) error { rec.Tools = grants; return nil })
	}
	if err != nil {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Role grants could not be saved. Use valid tool and role names.", 422)
		return
	}
	redirectSaved(w, r, "/servers/"+r.PathValue("id")+"?tab=access")
}

func parseJSONToolGrants(raw string) (map[string][]string, error) {
	var grants map[string][]string
	if err := json.Unmarshal([]byte(raw), &grants); err != nil || grants == nil || len(grants) > 100 {
		return nil, errors.New("Use a JSON object mapping tool names to arrays of role names (up to 100 tools).")
	}
	for tool, roles := range grants {
		if !genericToolName.MatchString(tool) || len(roles) > 50 {
			return nil, errors.New("Use valid tool and role names, with up to 50 roles per tool.")
		}
		for _, role := range roles {
			if !ownerID.MatchString(role) {
				return nil, errors.New("Use valid tool and role names.")
			}
		}
	}
	return grants, nil
}

func parseSelectedToolGrants(form url.Values) (map[string][]string, error) {
	grants := map[string][]string{}
	for _, tool := range form["tool_name"] {
		if !genericToolName.MatchString(tool) {
			return nil, errors.New("Use valid tool names.")
		}
		if _, ok := grants[tool]; !ok {
			grants[tool] = []string{}
		}
	}
	for _, item := range form["grant"] {
		tool, role, ok := strings.Cut(item, "\t")
		if !ok || !genericToolName.MatchString(tool) || !ownerID.MatchString(role) {
			return nil, errors.New("Use valid tool and role names.")
		}
		if !slices.Contains(grants[tool], role) {
			grants[tool] = append(grants[tool], role)
		}
		sort.Strings(grants[tool])
	}
	if len(grants) > 100 {
		return nil, errors.New("Tool catalog exceeds 100 entries.")
	}
	return grants, nil
}

func (a *App) addServerRole(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	role := strings.TrimSpace(r.PostFormValue("role"))
	if !ownerID.MatchString(role) {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Enter a valid role name (for example reader or analyst).", 422)
		return
	}
	g, ok, _ := a.repo.getRoleGroup(role)
	if !ok || g.Grants == nil {
		g = roleGroup{Name: role, Grants: map[string][]string{}}
	}
	if _, exists := g.Grants[id]; !exists {
		g.Grants[id] = []string{}
	}
	if err := a.repo.saveRoleGroup(g); err != nil {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Could not save role.", 500)
		return
	}
	redirectSaved(w, r, "/servers/"+id+"?tab=access")
}
