package management

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
)

func (a *App) dispatchAdminPost(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/idp":
		a.saveIDP(w, r)
	case r.URL.Path == "/idp/activate":
		a.activateIDP(w, r)
	case r.URL.Path == "/users":
		a.saveUserHandler(w, r)
	case r.URL.Path == "/users/roles":
		a.saveRoleGroupHandler(w, r)
	case strings.HasPrefix(r.URL.Path, "/users/") && strings.HasSuffix(r.URL.Path, "/delete"):
		a.deleteUserHandler(w, r)
	case strings.HasPrefix(r.URL.Path, "/users/"):
		a.saveUserProfileHandler(w, r)
	case r.URL.Path == "/roles":
		a.createRoleHandler(w, r)
	case strings.HasPrefix(r.URL.Path, "/roles/") && strings.HasSuffix(r.URL.Path, "/delete"):
		a.deleteRoleHandler(w, r)
	case strings.HasPrefix(r.URL.Path, "/roles/") && strings.Contains(r.URL.Path, "/servers/"):
		a.saveRoleServerHandler(w, r)
	case strings.HasPrefix(r.URL.Path, "/roles/"):
		a.saveRoleDetailHandler(w, r)
	}
}

func (r *repository) saveRoleGroup(g roleGroup) error {
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	payload := r.cipher.EncryptString(string(data))
	_, err = r.db.Exec("INSERT INTO management_role_groups(name,payload) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload", g.Name, payload)
	return err
}

func (r *repository) getRoleGroup(name string) (roleGroup, bool, error) {
	var payload string
	if err := r.db.QueryRow("SELECT payload FROM management_role_groups WHERE name=?", name).Scan(&payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return roleGroup{}, false, nil
		}
		return roleGroup{}, false, err
	}
	plain, err := r.cipher.DecryptString(payload)
	if err != nil {
		return roleGroup{}, false, err
	}
	var g roleGroup
	if json.Unmarshal([]byte(plain), &g) != nil {
		return roleGroup{}, false, errors.New("invalid role group")
	}
	return g, true, nil
}

func (r *repository) listRoleGroups() ([]roleGroup, error) {
	rows, err := r.db.Query("SELECT payload FROM management_role_groups ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []roleGroup
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		plain, err := r.cipher.DecryptString(payload)
		if err != nil {
			return nil, err
		}
		var g roleGroup
		if json.Unmarshal([]byte(plain), &g) == nil {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

func (r *repository) deleteRoleGroup(name string) error {
	res, err := r.db.Exec("DELETE FROM management_role_groups WHERE name=?", name)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (a *App) allKnownRoleNames() []string {
	set := map[string]bool{}
	if groups, err := a.repo.listRoleGroups(); err == nil {
		for _, g := range groups {
			set[g.Name] = true
		}
	}
	if users, err := a.repo.listUsers(); err == nil {
		for _, u := range users {
			for _, r := range u.Roles {
				set[r] = true
			}
		}
	}
	if servers, err := a.repo.list(); err == nil {
		for _, srv := range servers {
			for _, roles := range srv.Tools {
				for _, r := range roles {
					set[r] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for name := range set {
		if name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (a *App) rolesPage(w http.ResponseWriter, r *http.Request, message string, status int) {
	groups, err := a.repo.listRoleGroups()
	if err != nil {
		a.failure(w, r)
		return
	}
	a.render(w, r, pageData{
		Page:       "roles",
		Title:      "Roles",
		Subtitle:   "Create roles and assign which MCP servers and tools each role can access.",
		Error:      message,
		RoleGroups: groups,
	}, status)
}

func (a *App) createRoleHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if !ownerID.MatchString(name) {
		a.rolesPage(w, r, "Enter a valid role name (for example ops or reader).", http.StatusUnprocessableEntity)
		return
	}
	g, ok, _ := a.repo.getRoleGroup(name)
	if !ok || g.Grants == nil {
		g = roleGroup{Name: name, Grants: map[string][]string{}}
	}
	if err := a.repo.saveRoleGroup(g); err != nil {
		a.rolesPage(w, r, "Could not create role.", http.StatusInternalServerError)
		return
	}
	_ = a.repo.note("Role created", name)
	redirectSaved(w, r, "/roles/"+url.PathEscape(name))
}

func (a *App) roleDetailPage(w http.ResponseWriter, r *http.Request, name, message string, status int) {
	g, ok, err := a.repo.getRoleGroup(name)
	if err != nil {
		a.failure(w, r)
		return
	}
	if !ok {
		a.render(w, r, pageData{Page: "error", Title: "Role not found", Error: "That role was not found."}, 404)
		return
	}
	servers, err := a.repo.list()
	if err != nil {
		a.failure(w, r)
		return
	}
	var serverViews []roleServerView
	for _, srv := range servers {
		tools, granted := g.Grants[srv.ID]
		serverViews = append(serverViews, roleServerView{ID: srv.ID, Name: srv.Name, Granted: granted, ToolCount: len(tools)})
	}
	a.render(w, r, pageData{
		Page:       "role-detail",
		Title:      name,
		Subtitle:   "Select which MCP servers this role can access, then configure tool access per server.",
		Error:      message,
		RoleDetail: roleDetailView{Name: name, Servers: serverViews},
	}, status)
}

func (a *App) roleServerPage(w http.ResponseWriter, r *http.Request, roleName, serverID, message string, status int) {
	g, ok, err := a.repo.getRoleGroup(roleName)
	if err != nil || !ok {
		a.render(w, r, pageData{Page: "error", Title: "Role not found", Error: "That role was not found."}, 404)
		return
	}
	srv, err := a.repo.get(serverID)
	if err != nil {
		a.render(w, r, pageData{Page: "error", Title: "Server not found", Error: "That server was not found."}, 404)
		return
	}
	a.render(w, r, pageData{
		Page:       "role-server",
		Title:      roleName + " · " + srv.Name,
		Subtitle:   "Select which tools on " + srv.Name + " the " + roleName + " role can call.",
		Error:      message,
		RoleDetail: roleDetailView{Name: roleName, ServerID: srv.ID, ServerName: srv.Name, Tools: buildRoleToolChecks(srv, roleName, g)},
	}, status)
}

func (a *App) saveRoleDetailHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	g, ok, err := a.repo.getRoleGroup(name)
	if err != nil || !ok {
		a.render(w, r, pageData{Page: "error", Title: "Role not found", Error: "That role was not found."}, 404)
		return
	}
	grants := map[string][]string{}
	for _, srvID := range r.PostForm["servers"] {
		if !identifier.MatchString(srvID) {
			a.roleDetailPage(w, r, name, "Invalid server selection.", http.StatusUnprocessableEntity)
			return
		}
		if existing, exists := g.Grants[srvID]; exists {
			grants[srvID] = existing
		} else {
			grants[srvID] = []string{}
		}
	}
	g.Grants = grants
	if err := a.repo.saveRoleGroup(g); err != nil {
		a.roleDetailPage(w, r, name, "Could not save role.", http.StatusInternalServerError)
		return
	}
	if err := a.syncRoleAcrossServers(name, grants); err != nil {
		a.roleDetailPage(w, r, name, "Role saved, but server tool sync failed.", http.StatusInternalServerError)
		return
	}
	_ = a.repo.note("Role servers updated", name)
	redirectSaved(w, r, "/roles/"+url.PathEscape(name))
}

func (a *App) saveRoleServerHandler(w http.ResponseWriter, r *http.Request) {
	roleName := strings.TrimSpace(r.PathValue("name"))
	serverID := strings.TrimSpace(r.PathValue("id"))
	g, ok, err := a.repo.getRoleGroup(roleName)
	if err != nil || !ok {
		a.render(w, r, pageData{Page: "error", Title: "Role not found", Error: "That role was not found."}, 404)
		return
	}
	var wanted []string
	for _, toolName := range r.PostForm["grant"] {
		if !genericToolName.MatchString(toolName) {
			a.roleServerPage(w, r, roleName, serverID, "Invalid tool selection.", http.StatusUnprocessableEntity)
			return
		}
		if !slices.Contains(wanted, toolName) {
			wanted = append(wanted, toolName)
		}
	}
	sort.Strings(wanted)
	if g.Grants == nil {
		g.Grants = map[string][]string{}
	}
	g.Grants[serverID] = wanted
	if err := a.repo.saveRoleGroup(g); err != nil || a.syncRoleAcrossServers(roleName, g.Grants) != nil {
		a.roleServerPage(w, r, roleName, serverID, "Could not save role tool grants.", http.StatusInternalServerError)
		return
	}
	_ = a.repo.note("Role tool grants updated", roleName+"/"+serverID)
	redirectSaved(w, r, "/roles/"+url.PathEscape(roleName)+"/servers/"+url.PathEscape(serverID))
}

func (a *App) syncRoleAcrossServers(roleName string, grants map[string][]string) error {
	servers, err := a.repo.list()
	if err != nil {
		return err
	}
	for _, srv := range servers {
		wanted := grants[srv.ID]
		if err := a.repo.save(record{ID: srv.ID}, "Role grants synced", func(rec *record) error {
			if rec.Tools == nil {
				rec.Tools = map[string][]string{}
			}
			for toolName, roles := range rec.Tools {
				if !slices.Contains(wanted, toolName) {
					rec.Tools[toolName] = removeString(roles, roleName)
				}
			}
			for _, toolName := range wanted {
				if !slices.Contains(rec.Tools[toolName], roleName) {
					rec.Tools[toolName] = append(rec.Tools[toolName], roleName)
					sort.Strings(rec.Tools[toolName])
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) deleteRoleHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	err := a.repo.deleteRoleGroup(name)
	if errors.Is(err, sql.ErrNoRows) {
		a.render(w, r, pageData{Page: "error", Title: "Role not found", Error: "That role was not found."}, 404)
		return
	}
	if err != nil {
		a.failure(w, r)
		return
	}
	_ = a.syncRoleAcrossServers(name, map[string][]string{})
	_ = a.repo.note("Role deleted", name)
	redirectSaved(w, r, "/roles")
}

func removeString(items []string, target string) []string {
	var out []string
	for _, item := range items {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}
