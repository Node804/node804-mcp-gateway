package management

import (
	"encoding/json"
	"errors"

	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

// Server states shown in the UI. Only "enabled" is served over MCP.
const (
	stateSaved      = "saved"
	stateNeedsConf  = "needs-configuration"
	stateReady      = "ready-to-enable"
	stateEnabled    = "enabled"
	stateDisabled   = "disabled"
	notRunnableText = "Runnable after package installation is supported."
)

var stateWords = map[string]string{stateSaved: "Saved", stateNeedsConf: "Needs configuration", stateReady: "Ready to enable", stateEnabled: "Enabled", stateDisabled: "Disabled"}

// runnable reports whether this registration can be served in this increment:
// an installed local executable has a concrete command to approve.
func (rec record) runnable() bool {
	return rec.Source.localExecutable() && rec.Python != ""
}

// command is the exact argument list an approval covers.
func (rec record) command() []string {
	if rec.Source.Kind == "local" {
		return append([]string{rec.Python}, rec.Source.Arguments...)
	}
	return append([]string{rec.Python}, gateway.HPEMSARegistration(rec.Python, rec.Mode).Args...)
}

// missing lists what prevents enabling, by name only, never by value.
func (rec record) missing() []string {
	var out []string
	if validateExecutable(rec.Python) != nil {
		out = append(out, "Executable: an existing file at the saved absolute path")
	}
	if !rec.isMSA() {
		return out
	}
	shared := rec.Configurations["global"].Fields
	if rec.Mode == gateway.Global {
		for _, f := range []struct{ key, label string }{{"MSA_HOST", "Array endpoint"}, {"MSA_NAME", "Array name"}, {"MSA_USERNAME", "Monitoring username"}, {"MSA_PASSWORD", "Monitoring password"}} {
			if shared[f.key] == "" {
				out = append(out, f.label+" in the global configuration")
			}
		}
	} else if shared["MSA_HOST"] == "" {
		out = append(out, "Array endpoint in the shared settings")
	}
	if host := shared["MSA_HOST"]; host != "" && !loopbackHostPort(host) {
		out = append(out, "A loopback array endpoint with a port (synthetic targets only)")
	}
	granted := false
	for _, tool := range toolCatalog {
		granted = granted || len(rec.Tools[tool.Name]) > 0
	}
	if !granted {
		out = append(out, "At least one tool role grant")
	}
	return out
}
func loopbackHostPort(host string) bool {
	h, port, err := net.SplitHostPort(host)
	return err == nil && port != "" && net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback()
}

// state derives the server state; an approval applies only to the exact
// command and credential mode it was given for.
func (rec record) state() (string, []string) {
	if !rec.runnable() {
		return stateSaved, nil
	}
	if missing := rec.missing(); len(missing) > 0 {
		return stateNeedsConf, missing
	}
	if !slices.Equal(rec.Approved, rec.command()) || rec.ApprovedMode != rec.Mode {
		return stateReady, nil
	}
	if rec.Enabled {
		return stateEnabled, nil
	}
	return stateDisabled, nil
}

func (a *App) enable(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := a.repo.save(record{ID: id}, "Server enabled", func(rec *record) error {
		if !rec.runnable() {
			return errors.New(notRunnableText)
		}
		if missing := rec.missing(); len(missing) > 0 {
			return errors.New("This server cannot be enabled yet: " + strings.Join(missing, "; ") + ".")
		}
		rec.Approved, rec.ApprovedMode, rec.Enabled = rec.command(), rec.Mode, true
		return nil
	})
	a.afterServing(w, r, id, err)
}
func (a *App) disable(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := a.repo.save(record{ID: id}, "Server disabled", func(rec *record) error {
		if !rec.Enabled {
			return errors.New("This server is not enabled.")
		}
		rec.Enabled = false
		return nil
	})
	a.afterServing(w, r, id, err)
}
func (a *App) afterServing(w http.ResponseWriter, r *http.Request, id string, err error) {
	if err != nil {
		if _, getErr := a.repo.get(id); getErr != nil {
			http.NotFound(w, r)
			return
		}
		r.URL.RawQuery = ""
		a.detail(w, r, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	redirectSaved(w, r, "/servers/"+id)
}

// storeSource gives the gateway runtime read-only access to the management
// store. Each lookup decodes the current record, so UI changes apply to the
// next request and call.
type storeSource struct{ repo *repository }

func (s storeSource) Lookup(server string) (gateway.Snapshot, bool) {
	rec, err := s.repo.get(server)
	if err != nil {
		return gateway.Snapshot{}, false
	}
	if st, _ := rec.state(); st != stateEnabled {
		return gateway.Snapshot{}, false
	}
	if !rec.isMSA() {
		return installedSnapshot(rec), true
	}
	reg := gateway.HPEMSARegistration(rec.Python, rec.Mode)
	reg.Tools = nil
	for _, tool := range toolCatalog {
		if roles := rec.Tools[tool.Name]; len(roles) > 0 {
			reg.Tools = append(reg.Tools, gateway.Tool{Name: tool.Name, Roles: slices.Clone(roles)})
		}
	}
	if rec.Mode == gateway.PerUser {
		for _, field := range []string{"MSA_HOST", "MSA_TLS_CA"} {
			if rec.Configurations["global"].Fields[field] != "" {
				reg.GlobalFields = append(reg.GlobalFields, field)
			}
		}
	}
	configurations := rec.Configurations
	return gateway.Snapshot{Registration: reg, Configuration: func(owner string) (gateway.Configuration, error) {
		c, ok := configurations[owner]
		if !ok || len(c.Fields) == 0 {
			return gateway.Configuration{}, errors.New("configuration unavailable")
		}
		return c, nil
	}}, true
}

// installedSnapshot uses the administrator's environment and grants for any local stdio server.
func installedSnapshot(rec record) gateway.Snapshot {
	reg := gateway.Registration{Command: rec.Python, Args: rec.Source.Arguments, Mode: rec.Mode, Profile: gateway.Installed}
	for name, roles := range rec.Tools {
		if len(roles) > 0 {
			reg.Tools = append(reg.Tools, gateway.Tool{Name: name, Roles: roles})
		}
	}
	return gateway.Snapshot{Registration: reg, Configuration: func(owner string) (gateway.Configuration, error) {
		personal, ok := rec.GenericConfigurations[owner]
		if !ok && owner != "global" {
			return gateway.Configuration{}, errors.New("personal configuration required")
		}
		cfg := gateway.Configuration{Fields: map[string]string{}}
		seen := map[string]bool{}
		add := func(env environmentConfiguration) error {
			for _, group := range []struct {
				fields map[string]string
				secret bool
			}{{env.Values, false}, {env.Secrets, true}} {
				for k, v := range group.fields {
					folded := strings.ToUpper(k)
					if seen[folded] || !environmentName.MatchString(k) || folded == "SYSTEMROOT" {
						return errors.New("conflicting environment name")
					}
					seen[folded] = true
					cfg.Fields[k] = v
					if group.secret && v != "" {
						cfg.SecretValues = append(cfg.SecretValues, v)
					}
				}
			}
			return nil
		}
		if owner != "global" {
			if err := add(rec.GenericConfigurations["global"]); err != nil {
				return gateway.Configuration{}, err
			}
		}
		err := add(personal)
		return cfg, err
	}}
}

// Agent access tokens: local test tokens, in memory only.

type tokenView struct {
	ID, Subject, Roles, Expires, ExpiresLabel string
}

func (a *App) grantedRoles() ([]string, error) {
	records, err := a.repo.list()
	if err != nil {
		return nil, err
	}
	var roles []string
	for _, rec := range records {
		for _, granted := range rec.Tools {
			for _, role := range granted {
				if !slices.Contains(roles, role) {
					roles = append(roles, role)
				}
			}
		}
	}
	sort.Strings(roles)
	return roles, nil
}
func (a *App) tokensPage(w http.ResponseWriter, r *http.Request, data pageData, status int) {
	roles, err := a.grantedRoles()
	if err != nil {
		a.failure(w, r)
		return
	}
	data.Page, data.Title = "tokens", "Agent tokens"
	data.Subtitle = "Local test tokens for MCP clients on this machine."
	data.Roles = roles
	data.MCPAddress = a.mcpAddress
	for _, t := range a.tokens.List() {
		data.Tokens = append(data.Tokens, tokenView{ID: t.ID, Subject: t.Subject, Roles: strings.Join(t.Roles, " "),
			Expires: t.Expires.UTC().Format(time.RFC3339), ExpiresLabel: t.Expires.UTC().Format("Jan 2, 15:04 UTC")})
	}
	a.render(w, r, data, status)
}
func (a *App) issueToken(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PostFormValue("subject"))
	lifetime := 60
	var err error
	if raw := strings.TrimSpace(r.PostFormValue("lifetime")); raw != "" {
		lifetime, err = strconv.Atoi(raw)
		if err != nil || lifetime < 1 || lifetime > 480 {
			err = errors.New("Choose a lifetime from 1 to 480 minutes.")
		}
	}
	known, listErr := a.grantedRoles()
	if listErr != nil {
		a.failure(w, r)
		return
	}
	var roles []string
	for _, role := range r.PostForm["roles"] {
		if !slices.Contains(known, role) {
			err = errors.New("Choose roles that are granted to at least one tool.")
		} else if !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
	}
	if len(roles) == 0 && err == nil {
		err = errors.New("Choose at least one role.")
	}
	if !ownerID.MatchString(subject) || strings.EqualFold(subject, "global") {
		err = errors.New("Enter a subject identifier other than \"global\".")
	}
	if err != nil {
		a.tokensPage(w, r, pageData{Error: err.Error()}, http.StatusUnprocessableEntity)
		return
	}
	token, info := a.tokens.IssueWithInfo(gateway.Principal{Subject: subject, Roles: roles}, time.Duration(lifetime)*time.Minute)
	if err := a.repo.note("Agent token issued for "+subject+" ("+info.ID+")", ""); err != nil {
		a.tokens.RevokeID(info.ID)
		a.failure(w, r)
		return
	}
	a.tokensPage(w, r, pageData{IssuedToken: token, IssuedSubject: subject}, http.StatusOK)
}
func (a *App) revokeToken(w http.ResponseWriter, r *http.Request) {
	info, ok := a.tokens.RevokeID(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	_ = a.repo.note("Agent token revoked for "+info.Subject+" ("+info.ID+")", "")
	http.Redirect(w, r, "/tokens?saved=1", http.StatusSeeOther)
}

// approvalCommand is the exact command line shown for approval.
func approvalCommand(rec record) string {
	if rec.Source.Kind == "local" {
		data, _ := json.Marshal(rec.command())
		return string(data)
	}
	return strings.Join(rec.command(), " ")
}
