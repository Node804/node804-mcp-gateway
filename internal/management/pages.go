package management

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type serverView struct {
	ID, Name, Python, Mode, Updated, Status        string
	CredentialCount, EnabledTools                  int
	IsMSA                                          bool
	ProfileLabel, SourceKind, LaunchPlan, ArgsJSON string
	Source                                         source
	State, StateWord, ApprovalCommand              string
	Missing                                        []string
	Runnable                                       bool
	LocalExecutable                                bool
}
type configurationView struct {
	Owner, ArrayName, Host, Username, CA   string
	PasswordConfigured, Shared, GlobalMode bool
	Owners                                 []string
	ValuesJSON                             string
	SecretNames                            []string
}
type toolView struct {
	Name, Title, Description string
	Reader, Operator         bool
}
type pageData struct {
	Page, Title, Subtitle, CSRF, Error, Notice, Tab string
	Admin                                           bool
	Servers                                         []serverView
	Server                                          serverView
	Config                                          configurationView
	Tools                                           []toolView
	Events                                          []event
	ServerCount, CredentialCount, EnabledTools      int
	Catalog                                         []catalogEntry
	ToolRolesJSON                                   string
	Calls                                           []callEvent
	Tokens                                          []tokenView
	Roles                                           []string
	IssuedToken, IssuedSubject, MCPAddress          string
}

func view(rec record) serverView {
	v := serverView{ID: rec.ID, Name: rec.Name, Python: rec.Python, Mode: string(rec.Mode), Updated: rec.Updated.Format("Jan 2, 15:04 UTC"), CredentialCount: len(rec.Configurations), Status: "Setup needed"}
	v.CredentialCount += len(rec.GenericConfigurations)
	v.IsMSA = rec.isMSA()
	v.Source = rec.Source
	v.SourceKind = rec.Source.Kind
	v.LocalExecutable = rec.Source.localExecutable()
	if v.SourceKind == "" {
		v.SourceKind = "local"
		v.Source.Entrypoint = rec.Python
		if len(v.Source.Arguments) == 0 {
			v.Source.Arguments = []string{"-I", "-m", "hpe_msa_mcp"}
		}
	}
	v.ProfileLabel = "Custom MCP · " + v.SourceKind
	if c, ok := findCatalog(rec.Source.CatalogID); ok {
		v.ProfileLabel = c.Name
	} else if v.IsMSA {
		v.ProfileLabel = "HPE MSA"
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
	data.Catalog = catalog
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
	for _, rec := range records {
		v := view(rec)
		data.Servers = append(data.Servers, v)
		data.CredentialCount += v.CredentialCount
		data.EnabledTools += v.EnabledTools
	}
	data.ServerCount = len(records)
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
	data.Subtitle = data.Server.ProfileLabel + " · " + data.Server.StateWord
	if data.Tab != "configuration" && data.Tab != "access" {
		data.Tab = "settings"
	}
	c := rec.Configurations[owner]
	data.Config = configurationView{Owner: owner, Shared: owner == "global", GlobalMode: string(rec.Mode) == "global", ArrayName: c.Fields["MSA_NAME"], Username: c.Fields["MSA_USERNAME"], CA: c.Fields["MSA_TLS_CA"], PasswordConfigured: c.Fields["MSA_PASSWORD"] != ""}
	if host := c.Fields["MSA_HOST"]; host != "" {
		data.Config.Host = "https://" + host
	}
	for name := range rec.Configurations {
		if name != "global" {
			data.Config.Owners = append(data.Config.Owners, name)
		}
	}
	sort.Strings(data.Config.Owners)
	if !rec.isMSA() {
		cfg := rec.GenericConfigurations[owner]
		if cfg.Values == nil {
			cfg.Values = map[string]string{}
		}
		values, _ := json.MarshalIndent(cfg.Values, "", "  ")
		data.Config.ValuesJSON = string(values)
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
	}
	for _, tool := range toolCatalog {
		for _, role := range rec.Tools[tool.Name] {
			if role == "msa-reader" {
				tool.Reader = true
			}
			if role == "msa-operator" {
				tool.Operator = true
			}
		}
		data.Tools = append(data.Tools, tool)
	}
	a.render(w, r, data, status)
}
func redirectSaved(w http.ResponseWriter, r *http.Request, path string) {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	http.Redirect(w, r, path+separator+"saved=1", 303)
}
func configLocation(id, owner string) string {
	return "/servers/" + id + "?tab=configuration&owner=" + url.QueryEscape(owner)
}
