package management

import (
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var ownerID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,127}$`)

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
		return errors.New("Use the absolute path to a local executable.")
	}
	// #nosec G703 -- python is checked with filepath.IsAbs immediately above.
	stat, err := os.Stat(python)
	if err != nil || !stat.Mode().IsRegular() {
		return errors.New("The local executable must be an existing file.")
	}
	return nil
}
func (a *App) create(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm
	rec := record{ID: strings.TrimSpace(form.Get("id")), Name: strings.TrimSpace(form.Get("name")), Python: strings.TrimSpace(form.Get("python")), Mode: gateway.Mode(form.Get("mode")), Configurations: map[string]gateway.Configuration{}, Tools: map[string][]string{}}
	err := validateNameMode(rec.Name, string(rec.Mode))
	if err == nil {
		rec.Source, err = parseSource(form, a.catalogDir())
	}
	if !rec.Source.localExecutable() {
		rec.Python = ""
	}
	if err == nil {
		err = applyPredictedConfiguration(&rec, form.Get("env_example"))
	}
	if err == nil {
		err = applyServerJSON(&rec, form.Get("server_json"))
	}
	if err == nil {
		err = applySmitheryYAML(&rec, form.Get("smithery_yaml"))
	}
	if err == nil && rec.Source.CatalogID != "" {
		if entry, ok := findCatalogInDir(a.catalogDir(), rec.Source.CatalogID); ok && entry.ManifestRaw != "" {
			err = applyNodeYAML(&rec, entry.ManifestRaw)
		}
	}
	if err == nil {
		err = applyNodeYAML(&rec, form.Get("node_yaml"))
	}
	if !identifier.MatchString(rec.ID) {
		err = errors.New("Use a server ID starting with a lowercase letter, followed by lowercase letters, numbers or hyphens (up to 48 characters).")
	}
	if err == nil {
		err = a.repo.save(rec, "Server registered", nil)
	}
	if err != nil {
		a.render(w, r, pageData{Page: "new", Title: "Register a server", Server: view(rec), Error: err.Error(), ShowForm: true}, 422)
		return
	}
	redirectSaved(w, r, "/servers/"+rec.ID+"?tab=configuration")
}

func (a *App) deleteServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !identifier.MatchString(id) {
		a.render(w, r, pageData{Page: "error", Title: "Server not found", Error: "That server registration was not found."}, 404)
		return
	}
	err := a.repo.delete(id)
	if errors.Is(err, sql.ErrNoRows) {
		a.render(w, r, pageData{Page: "error", Title: "Server not found", Error: "That server registration was not found."}, 404)
		return
	}
	if err != nil {
		a.failure(w, r)
		return
	}
	redirectSaved(w, r, "/servers")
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
		updatedSource, err = parseSource(r.PostForm, a.catalogDir())
	}
	if err == nil {
		err = a.repo.save(record{ID: id}, "Server settings updated", func(rec *record) error {
			if string(rec.Mode) != mode && (len(rec.Configurations) > 0 || len(rec.GenericConfigurations) > 0) {
				return errors.New("Credential mode cannot change after configuration is saved. Register a separate server to use another mode.")
			}
			if changeSource {
				if rec.Installed != "" {
					return errors.New("Register a separate package to change an installed source.")
				}
				rec.Source = updatedSource
				if !updatedSource.localExecutable() {
					python = ""
				} else {
					python = updatedSource.Entrypoint
				}
			} else if rec.Source.localExecutable() {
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
func (a *App) saveConfiguration(w http.ResponseWriter, r *http.Request) {
	a.saveGenericConfiguration(w, r)
}
func (a *App) saveTools(w http.ResponseWriter, r *http.Request) {
	a.saveGenericTools(w, r)
}
