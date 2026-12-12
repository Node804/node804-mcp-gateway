package management

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var ownerID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,127}$`)
var arrayName = regexp.MustCompile(`^[A-Za-z0-9._ -]{1,63}$`)
var toolCatalog = []toolView{
	{Name: "server_status", Title: "Server status", Description: "Inspect the server's read mode, TLS posture and configuration."},
	{Name: "list_arrays", Title: "List arrays", Description: "View configured array names and monitoring accounts."},
	{Name: "check_connectivity", Title: "Check connectivity", Description: "Authenticate to an array and read its system information."},
}

func validateServer(name, python, mode string) error {
	if err := validateNameMode(name, mode); err != nil {
		return err
	}
	return validateExecutable(python)
}
func validateNameMode(name, mode string) error {
	if strings.TrimSpace(name) == "" || len(name) > 100 {
		return errors.New("Enter a display name of up to 100 characters.")
	}
	if mode != "global" && mode != "per-user" {
		return errors.New("Select a supported credential mode.")
	}
	return nil
}
func validateExecutable(python string) error {
	if !filepath.IsAbs(python) {
		return errors.New("Use the absolute path to a Python executable.")
	}
	stat, err := os.Stat(python)
	if err != nil || !stat.Mode().IsRegular() {
		return errors.New("The Python executable must be an existing file.")
	}
	return nil
}
func (a *App) create(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm
	rec := record{ID: strings.TrimSpace(form.Get("id")), Name: strings.TrimSpace(form.Get("name")), Python: strings.TrimSpace(form.Get("python")), Mode: gateway.Mode(form.Get("mode")), Configurations: map[string]gateway.Configuration{}, Tools: map[string][]string{"server_status": {"msa-reader"}, "list_arrays": {"msa-reader"}, "check_connectivity": {"msa-operator"}}}
	err := validateNameMode(rec.Name, string(rec.Mode))
	if err == nil {
		rec.Source, err = parseSource(form)
	}
	if !rec.isMSA() {
		rec.Tools = map[string][]string{}
	}
	if rec.Source.Kind != "" && rec.Source.Kind != "local" {
		rec.Python = ""
	}
	if !identifier.MatchString(rec.ID) {
		err = errors.New("Use a server ID starting with a lowercase letter, followed by lowercase letters, numbers or hyphens (up to 48 characters).")
	}
	if err == nil {
		err = a.repo.save(rec, "Server registered", nil)
	}
	if err != nil {
		a.render(w, r, pageData{Page: "new", Title: "Register a server", Server: view(rec), Error: err.Error()}, 422)
		return
	}
	redirectSaved(w, r, "/servers/"+rec.ID+"?tab=configuration")
}
func (a *App) saveSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.TrimSpace(r.PostFormValue("name"))
	python := strings.TrimSpace(r.PostFormValue("python"))
	mode := r.PostFormValue("mode")
	err := validateNameMode(name, mode)
	var updatedSource source
	changeSource := r.PostForm.Has("source_kind")
	if err == nil && changeSource {
		updatedSource, err = parseSource(r.PostForm)
	}
	if err == nil {
		err = a.repo.save(record{ID: id}, "Server settings updated", func(rec *record) error {
			if string(rec.Mode) != mode && (len(rec.Configurations) > 0 || len(rec.GenericConfigurations) > 0) {
				return errors.New("Credential mode cannot change after configuration is saved. Register a separate server to use another mode.")
			}
			if changeSource {
				candidate := *rec
				candidate.Source = updatedSource
				if candidate.isMSA() != rec.isMSA() && (len(rec.Configurations) > 0 || len(rec.GenericConfigurations) > 0) {
					return errors.New("Register a separate server to change the configuration profile after settings have been saved.")
				}
				rec.Source = updatedSource
				if updatedSource.Kind != "local" && updatedSource.Kind != "" {
					python = ""
				} else {
					python = updatedSource.Entrypoint
				}
			} else if rec.Source.Kind == "" {
				if err := validateExecutable(python); err != nil {
					return err
				}
				rec.Source.Entrypoint = python
			}
			rec.Name = name
			rec.Python = python
			rec.Mode = gateway.Mode(mode)
			return nil
		})
	}
	if err != nil {
		a.detail(w, r, err.Error(), 422)
		return
	}
	redirectSaved(w, r, "/servers/"+id)
}
func normalizedHost(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("Enter an HTTPS array endpoint with no credentials, path or query.")
	}
	return u.Host, nil
}
func (a *App) saveConfiguration(w http.ResponseWriter, r *http.Request) {
	if rec, err := a.repo.get(r.PathValue("id")); err == nil && !rec.isMSA() {
		a.saveGenericConfiguration(w, r)
		return
	}
	id := r.PathValue("id")
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	err := error(nil)
	if !ownerID.MatchString(owner) {
		err = errors.New("Enter a valid configuration owner.")
	}
	if err == nil {
		err = a.repo.save(record{ID: id}, "Configuration saved", func(rec *record) error {
			if rec.Mode == gateway.Global && owner != "global" {
				return errors.New("This server uses global credentials.")
			}
			fields := map[string]string{}
			sharedOnly := rec.Mode == gateway.PerUser && owner == "global"
			if owner == "global" {
				host, err := normalizedHost(r.PostFormValue("host"))
				if err != nil {
					return err
				}
				fields["MSA_HOST"] = host
				ca := strings.TrimSpace(r.PostFormValue("ca"))
				if len(ca) > 4096 {
					return errors.New("The CA bundle reference is too long.")
				}
				if ca != "" {
					fields["MSA_TLS_CA"] = ca
				}
			} else if r.PostFormValue("host") != "" || r.PostFormValue("ca") != "" {
				return errors.New("The endpoint and CA are fixed globally and cannot be overridden by a user.")
			}
			if sharedOnly {
				if r.PostFormValue("password") != "" || r.PostFormValue("username") != "" || r.PostFormValue("array_name") != "" {
					return errors.New("Save personal credentials under a user owner, not the shared configuration.")
				}
			} else {
				name := strings.TrimSpace(r.PostFormValue("array_name"))
				user := strings.TrimSpace(r.PostFormValue("username"))
				password := r.PostFormValue("password")
				if !arrayName.MatchString(name) || user == "" || len(user) > 128 {
					return errors.New("Enter a valid array name and monitoring username.")
				}
				if password == "" {
					password = rec.Configurations[owner].Fields["MSA_PASSWORD"]
				}
				if password == "" || len(password) > 4096 || strings.ContainsAny(password, "\x00\r\n") {
					return errors.New("A monitoring password is required (up to 4096 bytes, without line breaks).")
				}
				fields["MSA_NAME"] = name
				fields["MSA_USERNAME"] = user
				fields["MSA_PASSWORD"] = password
			}
			rec.Configurations[owner] = gateway.Configuration{Fields: fields}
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
func (a *App) saveTools(w http.ResponseWriter, r *http.Request) {
	if rec, err := a.repo.get(r.PathValue("id")); err == nil && !rec.isMSA() {
		a.saveGenericTools(w, r)
		return
	}
	id := r.PathValue("id")
	err := a.repo.save(record{ID: id}, "Tool role grants updated", func(rec *record) error {
		grants := map[string][]string{}
		for _, tool := range toolCatalog {
			for _, role := range r.PostForm[tool.Name] {
				if role != "msa-reader" && role != "msa-operator" {
					return errors.New("Choose one of the available roles.")
				}
				if !slices.Contains(grants[tool.Name], role) {
					grants[tool.Name] = append(grants[tool.Name], role)
				}
			}
		}
		rec.Tools = grants
		return nil
	})
	if err != nil {
		r.URL.RawQuery = "tab=access"
		a.detail(w, r, "Role grants could not be saved. Choose the available roles and try again.", 422)
		return
	}
	redirectSaved(w, r, "/servers/"+id+"?tab=access")
}
