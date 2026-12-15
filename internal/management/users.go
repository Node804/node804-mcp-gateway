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
	"time"

	"go.laravel.com/hash"
)

type userRecord struct {
	Subject        string   `json:"subject"`
	PasswordHash   string   `json:"password_hash,omitempty"`
	HasPassword    bool     `json:"-"`
	GatewayAdmin   bool     `json:"gateway_admin,omitempty"`
	ManagedServers []string `json:"managed_servers,omitempty"`
	Roles          []string `json:"roles,omitempty"`
	AllowedServers []string `json:"allowed_servers,omitempty"`
	LastSeen       string   `json:"last_seen,omitempty"`
}

type roleGroup struct {
	Name   string              `json:"name"`
	Grants map[string][]string `json:"grants,omitempty"`
}

func (r *repository) saveUser(u userRecord) error {
	data, err := json.Marshal(u)
	if err != nil {
		return err
	}
	payload := r.cipher.EncryptString(string(data))
	_, err = r.db.Exec("INSERT INTO management_users(subject,payload) VALUES(?,?) ON CONFLICT(subject) DO UPDATE SET payload=excluded.payload", u.Subject, payload)
	return err
}

func (r *repository) getUser(subject string) (userRecord, bool, error) {
	var payload string
	if err := r.db.QueryRow("SELECT payload FROM management_users WHERE subject=?", subject).Scan(&payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return userRecord{}, false, nil
		}
		return userRecord{}, false, err
	}
	plain, err := r.cipher.DecryptString(payload)
	if err != nil {
		return userRecord{}, false, err
	}
	var u userRecord
	if json.Unmarshal([]byte(plain), &u) != nil {
		return userRecord{}, false, errors.New("invalid user record")
	}
	u.HasPassword = u.PasswordHash != ""
	return u, true, nil
}

func (r *repository) listUsers() ([]userRecord, error) {
	rows, err := r.db.Query("SELECT payload FROM management_users ORDER BY subject")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []userRecord
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		plain, err := r.cipher.DecryptString(payload)
		if err != nil {
			return nil, err
		}
		var u userRecord
		if json.Unmarshal([]byte(plain), &u) == nil {
			u.HasPassword = u.PasswordHash != ""
			out = append(out, u)
		}
	}
	return out, rows.Err()
}

func (r *repository) hasGatewayAdmin() bool {
	users, err := r.listUsers()
	if err != nil {
		return false
	}
	for _, u := range users {
		if u.GatewayAdmin && u.HasPassword {
			return true
		}
	}
	return false
}

func (r *repository) recordUserLogin(subject string) {
	u, ok, err := r.getUser(subject)
	if err != nil {
		return
	}
	if !ok {
		u = userRecord{Subject: subject}
	}
	u.LastSeen = time.Now().UTC().Format("Jan 2, 15:04 UTC")
	_ = r.saveUser(u)
}

func (r *repository) effectiveRoles(subject string, tokenRoles []string) []string {
	merged := slices.Clone(tokenRoles)
	if u, ok, err := r.getUser(subject); err == nil && ok {
		for _, role := range u.Roles {
			if !slices.Contains(merged, role) {
				merged = append(merged, role)
			}
		}
	}
	return merged
}

func (r *repository) isUserAllowedServer(subject, server string) bool {
	u, ok, err := r.getUser(subject)
	if err != nil {
		return false
	}
	if !ok {
		return true
	}
	return slices.Contains(u.AllowedServers, server)
}

func (a *App) usersPage(w http.ResponseWriter, r *http.Request, message string, status int) {
	users, err := a.repo.listUsers()
	if err != nil {
		a.failure(w, r)
		return
	}
	groups, err := a.repo.listRoleGroups()
	if err != nil {
		a.failure(w, r)
		return
	}
	a.render(w, r, pageData{
		Page:       "users",
		Title:      "Users & roles",
		Subtitle:   "View OIDC users, manage role groups, and assign server access.",
		Users:      users,
		RoleGroups: groups,
		Error:      message,
	}, status)
}

func (a *App) saveUserHandler(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PostFormValue("subject"))
	if !ownerID.MatchString(subject) || strings.EqualFold(subject, "global") {
		a.usersPage(w, r, "Enter a valid user subject (not global).", http.StatusUnprocessableEntity)
		return
	}
	u, _, _ := a.repo.getUser(subject)
	u.Subject = subject
	if pw := r.PostFormValue("password"); pw != "" {
		if len(pw) < 8 || len(pw) > 72 {
			a.usersPage(w, r, "Local user password must be 8 to 72 bytes.", http.StatusUnprocessableEntity)
			return
		}
		hashed, err := (hash.Hasher{Rounds: 12}).Make(pw)
		if err != nil {
			a.usersPage(w, r, "Could not hash local user password.", http.StatusInternalServerError)
			return
		}
		u.PasswordHash = hashed
	}
	u.Roles = parseCSV(r.PostFormValue("roles"))
	u.AllowedServers = parseCSV(r.PostFormValue("servers"))
	if err := a.repo.saveUser(u); err != nil {
		a.usersPage(w, r, "Could not save user assignment.", http.StatusInternalServerError)
		return
	}
	_ = a.repo.note("User access updated", subject)
	redirectSaved(w, r, "/users")
}

func (a *App) saveRoleGroupHandler(w http.ResponseWriter, r *http.Request) {
	roleName := strings.TrimSpace(r.PostFormValue("role_name"))
	serverID := strings.TrimSpace(r.PostFormValue("server_id"))
	tools := parseCSV(r.PostFormValue("tools"))
	if !ownerID.MatchString(roleName) || !identifier.MatchString(serverID) || len(tools) == 0 {
		a.usersPage(w, r, "Provide a valid role name, server ID, and at least one tool.", http.StatusUnprocessableEntity)
		return
	}
	g, ok, _ := a.repo.getRoleGroup(roleName)
	if !ok || g.Grants == nil {
		g = roleGroup{Name: roleName, Grants: map[string][]string{}}
	}
	g.Grants[serverID] = tools
	if err := a.repo.saveRoleGroup(g); err != nil {
		a.usersPage(w, r, "Could not save role group.", http.StatusInternalServerError)
		return
	}
	err := a.repo.save(record{ID: serverID}, "Role group grant applied", func(rec *record) error {
		if rec.Tools == nil {
			rec.Tools = map[string][]string{}
		}
		for _, tool := range tools {
			if !slices.Contains(rec.Tools[tool], roleName) {
				rec.Tools[tool] = append(rec.Tools[tool], roleName)
			}
		}
		return nil
	})
	if err != nil {
		a.usersPage(w, r, "Role group saved, but server was not found.", http.StatusUnprocessableEntity)
		return
	}
	redirectSaved(w, r, "/users")
}

func (r *repository) deleteUser(subject string) error {
	res, err := r.db.Exec("DELETE FROM management_users WHERE subject=?", subject)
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

func (a *App) userProfilePage(w http.ResponseWriter, r *http.Request, message string, status int) {
	subject := strings.TrimSpace(r.PathValue("subject"))
	u, ok, err := a.repo.getUser(subject)
	if err != nil {
		a.failure(w, r)
		return
	}
	if !ok {
		a.render(w, r, pageData{Page: "error", Title: "User not found", Error: "That user was not found."}, 404)
		return
	}
	roles := a.allKnownRoleNames()
	roleChecks := make([]toolRoleGrant, 0, len(roles))
	for _, role := range roles {
		roleChecks = append(roleChecks, toolRoleGrant{Role: role, Checked: slices.Contains(u.Roles, role)})
	}
	servers, err := a.repo.list()
	if err != nil {
		a.failure(w, r)
		return
	}
	serverChecks := make([]serverCheckView, 0, len(servers))
	managedChecks := make([]serverCheckView, 0, len(servers))
	for _, srv := range servers {
		serverChecks = append(serverChecks, serverCheckView{ID: srv.ID, Name: srv.Name, Checked: slices.Contains(u.AllowedServers, srv.ID)})
		managedChecks = append(managedChecks, serverCheckView{ID: srv.ID, Name: srv.Name, Checked: slices.Contains(u.ManagedServers, srv.ID)})
	}
	a.render(w, r, pageData{
		Page:        "user-profile",
		Title:       u.Subject,
		Subtitle:    "Manage local password, gateway roles, and allowed MCP servers.",
		Error:       message,
		UserProfile: userProfileView{User: u, RoleChecks: roleChecks, ServerChecks: serverChecks, ManagedServerChecks: managedChecks},
	}, status)
}

func (a *App) saveUserProfileHandler(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PathValue("subject"))
	u, ok, err := a.repo.getUser(subject)
	if err != nil || !ok {
		a.render(w, r, pageData{Page: "error", Title: "User not found", Error: "That user was not found."}, 404)
		return
	}
	if pw := r.PostFormValue("password"); pw != "" {
		if len(pw) < 8 || len(pw) > 72 {
			a.userProfilePage(w, r, "Local user password must be 8 to 72 bytes.", http.StatusUnprocessableEntity)
			return
		}
		hashed, hashErr := (hash.Hasher{Rounds: 12}).Make(pw)
		if hashErr != nil {
			a.userProfilePage(w, r, "Could not hash local user password.", http.StatusInternalServerError)
			return
		}
		u.PasswordHash = hashed
	}
	u.GatewayAdmin = r.PostFormValue("gateway_admin") == "1"
	u.ManagedServers = uniqueSorted(r.PostForm["managed_servers"])
	u.Roles = uniqueSorted(r.PostForm["roles"])
	u.AllowedServers = uniqueSorted(r.PostForm["servers"])
	if err := a.repo.saveUser(u); err != nil {
		a.userProfilePage(w, r, "Could not save user profile.", http.StatusInternalServerError)
		return
	}
	_ = a.repo.note("User profile updated", subject)
	redirectSaved(w, r, "/users/"+url.PathEscape(subject))
}

func (a *App) deleteUserHandler(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PathValue("subject"))
	err := a.repo.deleteUser(subject)
	if errors.Is(err, sql.ErrNoRows) {
		a.render(w, r, pageData{Page: "error", Title: "User not found", Error: "That user was not found."}, 404)
		return
	}
	if err != nil {
		a.failure(w, r)
		return
	}
	_ = a.repo.note("User deleted", subject)
	redirectSaved(w, r, "/users")
}

func uniqueSorted(items []string) []string {
	var out []string
	for _, item := range items {
		if s := strings.TrimSpace(item); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func parseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
