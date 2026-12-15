package management

import (
	"context"
	"net/http"
	"slices"
	"strings"
)

func (a *App) managedServers(s session) []string {
	if s.admin || s.subject == "" {
		return nil
	}
	u, ok, err := a.repo.getUser(s.subject)
	if err != nil || !ok {
		return nil
	}
	return u.ManagedServers
}

func (a *App) dispatchServerAdmin(w http.ResponseWriter, r *http.Request, s session, managed []string) {
	if r.URL.Path == "/my" || strings.HasPrefix(r.URL.Path, "/my/servers/") || r.URL.Path == "/logout" {
		a.dispatchUser(w, r, s)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, s))
	if r.Method == http.MethodGet {
		switch {
		case r.URL.Path == "/" || r.URL.Path == "/servers":
			a.overview(w, r)
		case strings.HasPrefix(r.URL.Path, "/servers/") && r.URL.Path != "/servers/new":
			id := r.PathValue("id")
			if !slices.Contains(managed, id) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/install/status") {
				a.installStatus(w, r)
				return
			}
			a.detail(w, r, "", 200)
		default:
			http.Error(w, "Forbidden", http.StatusForbidden)
		}
		return
	}
	if r.Method == http.MethodPost {
		a.dispatchServerAdminPost(w, r, s, managed)
		return
	}
	http.Error(w, "Forbidden", http.StatusForbidden)
}

func (a *App) dispatchServerAdminPost(w http.ResponseWriter, r *http.Request, s session, managed []string) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if r.ParseForm() != nil {
		http.Error(w, "Form is too large or invalid", http.StatusBadRequest)
		return
	}
	if !csrfValid(r, s) {
		http.Error(w, "Refresh the page and try again", http.StatusForbidden)
		return
	}
	id := r.PathValue("id")
	if id == "" || !slices.Contains(managed, id) || strings.HasSuffix(r.URL.Path, "/delete") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if !isAllowedServerAdminPost(r.URL.Path) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	a.dispatchServerPost(w, r)
}

func isAllowedServerAdminPost(path string) bool {
	for _, suffix := range []string{
		"/enable", "/disable", "/configuration/test", "/configuration",
		"/install", "/check-updates", "/discover", "/tools", "/roles", "/settings",
	} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}
