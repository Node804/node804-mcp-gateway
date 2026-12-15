package management

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
)

type serverView struct {
	ID, Name, Python, Mode, Updated, Status         string
	CredentialCount, EnabledTools                   int
	ProfileLabel, SourceKind, LaunchPlan, ArgsJSON  string
	Source                                          source
	State, StateWord, ApprovalCommand               string
	Missing                                         []string
	Runnable                                        bool
	LocalExecutable                                 bool
	CanInstall                                      bool
	CanCheckUpdates, InstallActive                  bool
	InstallPercent                                  int
	InstallStep                                     string
	Installed                                       string
	UpdateStatus, AvailableVersion, UpdateCheckedAt string
}
type configurationView struct {
	Owner, ArrayName, Host, Username, CA   string
	PasswordConfigured, Shared, GlobalMode bool
	HasManifest, ConfigVerified            bool
	ConfigVerifiedAt, ConfigTestLog        string
	Owners                                 []string
	ValuesJSON, ConfigFilesJSON            string
	SecretNames                            []string
	PredictedSecrets                       []string
	EnvFields                              []envFieldView
	SecretFields                           []secretFieldView
	ConfigFiles                            []configFileView
}
type toolView struct {
	Name, Title, Description string
	Reader, Operator         bool
}
type toolRoleGrant struct {
	Role    string
	Checked bool
}
type genericToolView struct {
	Name, Description, SchemaJSON, RolesCSV string
	Grants                                  []toolRoleGrant
}
type userProfileView struct {
	User                userRecord
	RoleChecks          []toolRoleGrant
	ServerChecks        []serverCheckView
	ManagedServerChecks []serverCheckView
}
type serverCheckView struct {
	ID, Name string
	Checked  bool
}
type roleDetailView struct {
	Name, ServerID, ServerName string
	Servers                    []roleServerView
	Tools                      []roleToolCheck
}
type roleServerView struct {
	ID, Name  string
	Granted   bool
	ToolCount int
}
type roleToolCheck struct {
	Name, Description string
	Checked           bool
}
type pageData struct {
	Page, Title, Subtitle, CSRF, Error, Notice, Tab string
	Admin, ServerAdmin, OIDCMode                    bool
	Servers                                         []serverView
	Server                                          serverView
	Config                                          configurationView
	Tools                                           []toolView
	Events                                          []event
	ServerCount, CredentialCount, EnabledTools      int
	Catalog                                         []catalogEntry
	CatalogSync                                     catalogSyncView
	ToolRolesJSON                                   string
	GenericTools                                    []genericToolView
	Calls                                           []callEvent
	Tokens                                          []tokenView
	IDP                                             idpView
	UserPortal                                      bool
	ShowForm                                        bool
	UserSubject                                     string
	UserServers                                     []userServerView
	Roles                                           []string
	UnassignedRoles                                 []string
	IssuedToken, IssuedSubject, MCPAddress          string
	Users                                           []userRecord
	RoleGroups                                      []roleGroup
	UserProfile                                     userProfileView
	RoleDetail                                      roleDetailView
}

func view(rec record) serverView {
	v := serverView{ID: rec.ID, Name: rec.Name, Python: rec.Python, Mode: string(rec.Mode), Updated: rec.Updated.Format("Jan 2, 15:04 UTC"), CredentialCount: len(rec.GenericConfigurations), Status: "Setup needed"}
	v.Installed = rec.Installed
	v.UpdateStatus = rec.UpdateStatus
	v.AvailableVersion = rec.AvailableVersion
	v.UpdateCheckedAt = rec.UpdateCheckedAt
	v.CanCheckUpdates = rec.Source.Kind != "" && rec.Source.Kind != "local"
	v.Source = rec.Source
	v.SourceKind = rec.Source.Kind
	v.LocalExecutable = rec.Source.localExecutable()
	if v.SourceKind == "" {
		v.SourceKind = "local"
		v.Source.Entrypoint = rec.Python
	}
	v.ProfileLabel = "Custom MCP · " + v.SourceKind
	if c, ok := findCatalog(rec.Source.CatalogID); ok {
		v.ProfileLabel = c.Name
	}
	v.LaunchPlan = v.Source.plan()
	args, _ := json.Marshal(v.Source.Arguments)
	v.ArgsJSON = string(args)
	if v.ArgsJSON == "null" {
		v.ArgsJSON = "[]"
	}
	if v.CredentialCount > 0 {
		v.Status = "Configuration saved"
	}
	v.State, v.Missing = rec.state()
	v.StateWord = stateWords[v.State]
	v.Runnable = rec.runnable()
	if v.Runnable {
		v.ApprovalCommand = approvalCommand(rec)
	}
	for _, roles := range rec.Tools {
		if len(roles) > 0 {
			v.EnabledTools++
		}
	}
	return v
}
func (a *App) render(w http.ResponseWriter, r *http.Request, data pageData, status int) {
	s, ok := r.Context().Value(sessionContextKey{}).(session)
	if !ok {
		s, _ = a.current(r)
	}
	data.Admin = s.admin
	data.ServerAdmin = !s.admin && len(a.managedServers(s)) > 0
	if data.ServerAdmin && data.UserSubject == "" {
		data.UserSubject = s.subject
	}
	data.OIDCMode = a.oidc.Load() != nil
	data.Catalog = loadCatalogEntriesFromDir(a.catalogDir())
	data.CSRF = s.csrf
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Changes saved."
	}
	var body bytes.Buffer
	if err := a.templates.ExecuteTemplate(&body, "layout", data); err != nil {
		http.Error(w, "Page could not be displayed", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}
func (a *App) failure(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, pageData{Page: "error", Title: "Something went wrong", Error: "Saved information could not be read. Check the application configuration and try again."}, 500)
}
func (a *App) overview(w http.ResponseWriter, r *http.Request) {
	records, err := a.repo.list()
	if err != nil {
		a.failure(w, r)
		return
	}
	data := pageData{Page: "overview", Title: "Overview", Subtitle: "Your on-premises MCP workspace, in one place."}
	if r.URL.Path == "/servers" {
		data.Page = "servers"
		data.Title = "MCP servers"
		data.Subtitle = "Register servers and manage how your team connects."
	}
	s, _ := r.Context().Value(sessionContextKey{}).(session)
	managed := a.managedServers(s)
	for _, rec := range records {
		if !s.admin && !slices.Contains(managed, rec.ID) {
			continue
		}
		v := view(rec)
		data.Servers = append(data.Servers, v)
		data.CredentialCount += v.CredentialCount
		data.EnabledTools += v.EnabledTools
	}
	data.ServerCount = len(data.Servers)
	if data.Page == "overview" {
		data.Events, err = a.repo.events()
		if err != nil {
			a.failure(w, r)
			return
		}
		if len(data.Events) > 4 {
			data.Events = data.Events[:4]
		}
	}
	a.render(w, r, data, 200)
}
func (a *App) detail(w http.ResponseWriter, r *http.Request, message string, status int) {
	rec, err := a.repo.get(r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.failure(w, r)
		return
	}
	owner := r.URL.Query().Get("owner")
	if owner == "" {
		owner = "global"
	}
	data := pageData{Page: "detail", Title: rec.Name, Server: view(rec), Error: message, Tab: r.URL.Query().Get("tab")}
	data.Server.CanInstall = a.installer != nil && rec.Installed == "" && a.installer.supports(rec.Source)
	if data.Server.CanInstall {
		if p := a.installer.getProgress(rec.ID); p.Active {
			data.Server.InstallActive = true
			data.Server.InstallPercent = p.Percent
			data.Server.InstallStep = p.Step
		}
	}
	data.Subtitle = data.Server.ProfileLabel + " · " + data.Server.StateWord
	if data.Tab != "configuration" && data.Tab != "access" {
		data.Tab = "settings"
	}
	data.Config = configurationView{Owner: owner, Shared: owner == "global", GlobalMode: string(rec.Mode) == "global", ConfigTestLog: rec.ConfigTestLog}
	a.fillGenericDetail(&data, rec, owner)
	a.render(w, r, data, status)
}
func redirectSaved(w http.ResponseWriter, r *http.Request, path string) {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	// #nosec G710 -- path is an internal route constructed by management handlers.
	http.Redirect(w, r, path+separator+"saved=1", 303)
}
func configLocation(id, owner string) string {
	return "/servers/" + id + "?tab=configuration&owner=" + url.QueryEscape(owner)
}

func buildGenericToolViews(rec record, roles []string) []genericToolView {
	seen := map[string]bool{}
	names := make([]string, 0, len(rec.DiscoveredTools)+len(rec.Tools))
	for name := range rec.DiscoveredTools {
		seen[name] = true
		names = append(names, name)
	}
	for name := range rec.Tools {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]genericToolView, 0, len(names))
	for _, name := range names {
		dt := rec.DiscoveredTools[name]
		var schemaJSON string
		if dt.InputSchema != nil {
			schema, _ := json.MarshalIndent(dt.InputSchema, "", "  ")
			schemaJSON = string(schema)
		}
		grants := make([]toolRoleGrant, 0, len(roles))
		for _, role := range roles {
			grants = append(grants, toolRoleGrant{Role: role, Checked: slices.Contains(rec.Tools[name], role)})
		}
		out = append(out, genericToolView{
			Name:        name,
			Description: dt.Description,
			SchemaJSON:  schemaJSON,
			RolesCSV:    strings.Join(rec.Tools[name], ", "),
			Grants:      grants,
		})
	}
	return out
}

func (a *App) fillGenericDetail(data *pageData, rec record, owner string) {
	cfg := rec.GenericConfigurations[owner]
	if cfg.Values == nil {
		cfg.Values = map[string]string{}
	}
	if len(cfg.Values) == 0 && owner == "global" && len(rec.PredictedValues) > 0 {
		for _, k := range rec.PredictedValues {
			cfg.Values[k] = ""
		}
	}
	values, _ := json.MarshalIndent(cfg.Values, "", "  ")
	data.Config.ValuesJSON = string(values)
	data.Config.ConfigFilesJSON = marshalConfigFiles(cfg.ConfigFiles)
	data.Config.PredictedSecrets = rec.PredictedSecrets
	for key := range cfg.Secrets {
		data.Config.SecretNames = append(data.Config.SecretNames, key)
	}
	sort.Strings(data.Config.SecretNames)
	data.Config.Owners = nil
	for name := range rec.GenericConfigurations {
		if name != "global" {
			data.Config.Owners = append(data.Config.Owners, name)
		}
	}
	sort.Strings(data.Config.Owners)
	grants := rec.Tools
	if grants == nil {
		grants = map[string][]string{}
	}
	roles, _ := json.MarshalIndent(grants, "", "  ")
	data.ToolRolesJSON = string(roles)
	data.Roles, data.UnassignedRoles = a.availableRoles(rec)
	data.GenericTools = buildGenericToolViews(rec, data.Roles)
	data.Config.ConfigVerified = rec.ConfigVerified
	data.Config.ConfigVerifiedAt = rec.ConfigVerifiedAt
	buildConfigurationWizard(rec, owner, cfg, &data.Config)
}

func marshalConfigFiles(files map[string]string) string {
	if len(files) == 0 {
		return "{}"
	}
	rawMap := map[string]any{}
	for k, v := range files {
		var parsed any
		if json.Unmarshal([]byte(v), &parsed) == nil {
			rawMap[k] = parsed
		} else {
			rawMap[k] = v
		}
	}
	out, _ := json.MarshalIndent(rawMap, "", "  ")
	return string(out)
}
