package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

type userServerView struct {
	ID, Name, Mode, EndpointURL string
	PerUser, Selected           bool
	Config                      configurationView
}

func (a *App) userPortalPage(w http.ResponseWriter, r *http.Request, s session, message string, status int) {
	records, err := a.repo.list()
	if err != nil {
		a.failure(w, r)
		return
	}
	selections := a.repo.userSelections(s.subject)
	roles := a.repo.effectiveRoles(s.subject, s.roles)
	var servers []userServerView
	for _, rec := range records {
		if !userCanAccessServer(rec, roles) || !a.repo.isUserAllowedServer(s.subject, rec.ID) {
			continue
		}
		selected, exists := selections[rec.ID]
		if !exists {
			selected = true
		}
		endpointBase := "http://" + a.mcpAddress
		if a.broker != nil {
			if pub, _ := a.broker.publicMCPURL.Load().(string); pub != "" {
				endpointBase = pub
			}
		}
		v := userServerView{
			ID: rec.ID, Name: rec.Name, Mode: string(rec.Mode),
			EndpointURL: endpointBase + "/mcp/" + rec.ID,
			PerUser:     rec.Mode == gateway.PerUser,
			Selected:    selected,
		}
		if v.PerUser {
			v.Config = userConfigView(rec, s.subject)
		}
		servers = append(servers, v)
	}
	a.render(w, r, pageData{
		Page:        "portal",
		Title:       "My MCP servers",
		Subtitle:    "Choose which servers your AI clients may use and manage your personal credentials.",
		UserPortal:  true,
		UserSubject: s.subject,
		UserServers: servers,
		Error:       message,
	}, status)
}

func userConfigView(rec record, subject string) configurationView {
	cfg := rec.GenericConfigurations[subject]
	vals := cfg.Values
	if vals == nil {
		vals = map[string]string{}
	}
	raw, _ := json.MarshalIndent(vals, "", "  ")
	names := make([]string, 0, len(cfg.Secrets))
	for k := range cfg.Secrets {
		names = append(names, k)
	}
	sort.Strings(names)
	return configurationView{Owner: subject, ValuesJSON: string(raw), SecretNames: names}
}

func userCanAccessServer(rec record, roles []string) bool {
	state, _ := rec.state()
	if state != stateEnabled {
		return false
	}
	for _, granted := range rec.Tools {
		for _, role := range granted {
			if slices.Contains(roles, role) {
				return true
			}
		}
	}
	return false
}

func (a *App) userSelectServer(w http.ResponseWriter, r *http.Request, s session) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	roles := a.repo.effectiveRoles(s.subject, s.roles)
	if err != nil || !userCanAccessServer(rec, roles) || !a.repo.isUserAllowedServer(s.subject, id) {
		http.Error(w, "Server not available.", http.StatusForbidden)
		return
	}
	selected := r.PostFormValue("selected") == "true"
	if err := a.repo.setUserSelection(s.subject, id, selected); err != nil {
		a.userPortalPage(w, r, s, "Could not update server selection.", http.StatusInternalServerError)
		return
	}
	redirectSaved(w, r, "/my")
}

func (a *App) userSaveConfig(w http.ResponseWriter, r *http.Request, s session) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	roles := a.repo.effectiveRoles(s.subject, s.roles)
	if err != nil || !userCanAccessServer(rec, roles) || !a.repo.isUserAllowedServer(s.subject, id) || rec.Mode != gateway.PerUser {
		http.Error(w, "Configuration not available.", http.StatusForbidden)
		return
	}
	err = a.saveUserGenericConfig(r, id, s.subject)
	if err != nil {
		a.userPortalPage(w, r, s, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	redirectSaved(w, r, "/my")
}

func (a *App) saveUserGenericConfig(r *http.Request, id, subject string) error {
	values, err := environmentJSON(r.PostFormValue("values"))
	if err != nil {
		return err
	}
	secrets, err := environmentJSON(r.PostFormValue("secrets"))
	if err != nil {
		return err
	}
	return a.repo.save(record{ID: id}, "User configuration saved", func(rec *record) error {
		if rec.GenericConfigurations == nil {
			rec.GenericConfigurations = map[string]environmentConfiguration{}
		}
		existing := rec.GenericConfigurations[subject]
		mergedSecrets := map[string]string{}
		for k, v := range existing.Secrets {
			mergedSecrets[k] = v
		}
		for k, v := range secrets {
			if v != "" {
				mergedSecrets[k] = v
			}
		}
		for k := range values {
			if _, exists := mergedSecrets[k]; exists {
				return errors.New("An environment name cannot be both a visible value and a secret.")
			}
		}
		if err := checkGenericOwnerConflicts(rec, subject, values, mergedSecrets); err != nil {
			return err
		}
		rec.GenericConfigurations[subject] = environmentConfiguration{Values: values, Secrets: mergedSecrets, ConfigFiles: existing.ConfigFiles}
		return nil
	})
}

func (a *App) dispatchUser(w http.ResponseWriter, r *http.Request, s session) {
	if s.subject == "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, s))
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		if r.ParseForm() != nil {
			http.Error(w, "Form is too large or invalid", http.StatusBadRequest)
			return
		}
		if !csrfValid(r, s) {
			http.Error(w, "Refresh the page and try again", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/logout":
			a.revoke(r)
			// #nosec G124 -- SecureCookies is false only on loopback HTTP development listeners.
			http.SetCookie(w, &http.Cookie{Name: "gateway_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.secureCookies})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case strings.HasPrefix(r.URL.Path, "/my/servers/") && strings.HasSuffix(r.URL.Path, "/select"):
			a.userSelectServer(w, r, s)
		case strings.HasPrefix(r.URL.Path, "/my/servers/") && strings.HasSuffix(r.URL.Path, "/configuration"):
			a.userSaveConfig(w, r, s)
		default:
			http.Error(w, "Forbidden", http.StatusForbidden)
		}
		return
	}
	if r.URL.Path == "/my" {
		a.userPortalPage(w, r, s, "", http.StatusOK)
		return
	}
	http.Error(w, "Forbidden", http.StatusForbidden)
}
