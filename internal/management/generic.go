package management

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

type environmentConfiguration struct{ Values, Secrets map[string]string }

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
func (a *App) saveGenericConfiguration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	values, err := environmentJSON(r.PostFormValue("values"))
	var secrets map[string]string
	if err == nil {
		secrets, err = environmentJSON(r.PostFormValue("secrets"))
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
			if owner != "global" {
				shared := rec.GenericConfigurations["global"]
				for _, set := range []map[string]string{values, saved.Secrets} {
					for key := range set {
						if _, exists := shared.Values[key]; exists {
							return errors.New("Personal configuration cannot override a globally fixed environment name.")
						}
						if _, exists := shared.Secrets[key]; exists {
							return errors.New("Personal configuration cannot override a globally fixed environment name.")
						}
					}
				}
			} else {
				for other, personal := range rec.GenericConfigurations {
					if other == "global" {
						continue
					}
					for _, set := range []map[string]string{values, saved.Secrets} {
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
			}
			saved.Values = values
			rec.GenericConfigurations[owner] = saved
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
	if state != stateEnabled || rec.Source.Kind != "local" || !ownerID.MatchString(owner) || (rec.Mode == gateway.PerUser && strings.EqualFold(owner, "global")) {
		http.Error(w, "Enable the server and select a configuration owner.", 422)
		return
	}
	snap := installedSnapshot(rec)
	names, err := a.mcp.DiscoverInstalled(r.Context(), snap, owner)
	if err == nil {
		err = a.repo.save(record{ID: id}, "Tool names discovered", func(current *record) error {
			state, _ := current.state()
			if state != stateEnabled || current.Source.Kind != "local" || current.Mode != rec.Mode || !slices.Equal(current.command(), rec.command()) {
				return errors.New("Server approval changed.")
			}
			if current.Tools == nil {
				current.Tools = map[string][]string{}
			}
			for _, name := range names {
				if _, ok := current.Tools[name]; !ok {
					current.Tools[name] = []string{}
				}
			}
			if len(current.Tools) > 100 {
				return errors.New("Tool catalog exceeds 100 entries.")
			}
			return nil
		})
	}
	if err != nil {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Tool discovery failed. Check the approved command and configuration.", 422)
		return
	}
	redirectSaved(w, r, "/servers/"+id+"?tab=access")
}

func (a *App) saveGenericTools(w http.ResponseWriter, r *http.Request) {
	var grants map[string][]string
	err := json.Unmarshal([]byte(r.PostFormValue("tool_roles")), &grants)
	if err != nil || grants == nil || len(grants) > 100 {
		err = errors.New("Use a JSON object mapping tool names to arrays of role names (up to 100 tools).")
	} else {
		for tool, roles := range grants {
			if !genericToolName.MatchString(tool) || len(roles) > 50 {
				err = errors.New("Use valid tool and role names, with up to 50 roles per tool.")
				break
			}
			for _, role := range roles {
				if !ownerID.MatchString(role) {
					err = errors.New("Use valid tool and role names.")
					break
				}
			}
		}
	}
	if err == nil {
		err = a.repo.save(record{ID: r.PathValue("id")}, "Tool role grants updated", func(rec *record) error { rec.Tools = grants; return nil })
	}
	if err != nil {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Role grants could not be saved. Use valid JSON, tool names and role names.", 422)
		return
	}
	redirectSaved(w, r, "/servers/"+r.PathValue("id")+"?tab=access")
}
