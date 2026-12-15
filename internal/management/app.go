package management

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
	"go.laravel.com/hash"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Options struct {
	DatabasePath, EncryptionKey, AdminPassword string
	SecureCookies                              bool
	OIDC                                       *OIDCOptions
	DevLocalAuth                               bool
	PublicMCPURL                               string
	// MCPAddress is shown on the tokens page as the agent endpoint base.
	MCPAddress string
}
type App struct {
	installer     *packageInstaller
	repo          *repository
	dbPath        string
	auth          authentication
	oidc          atomic.Pointer[oidcClient]
	oidcLocked    bool
	templates     *template.Template
	handler       http.Handler
	secureCookies bool
	tokens        *gateway.TokenStore
	mcp           *gateway.Gateway
	broker        *oauthBroker
	mcpAddress    string
}
type sessionContextKey struct{}

func New(o Options) (*App, error) {
	if o.DatabasePath == "" {
		return nil, errors.New("management database path required")
	}
	installer, err := newPackageInstaller(o.DatabasePath)
	if err != nil {
		return nil, err
	}
	repo, err := openRepository(o.DatabasePath, o.EncryptionKey)
	if err != nil {
		return nil, err
	}
	oidcClient, password, locked, err := initCredentials(o, repo)
	if err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	templates, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	tokens, runtime, err := initGatewayRuntime(repo, oidcClient)
	if err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	if o.MCPAddress == "" {
		o.MCPAddress = "127.0.0.1:8081"
	}
	a := &App{installer: installer, repo: repo, dbPath: o.DatabasePath, templates: templates, secureCookies: o.SecureCookies, tokens: tokens, oidcLocked: locked, mcp: runtime, mcpAddress: o.MCPAddress,
		auth: authentication{password: password, sessions: map[[32]byte]session{}, failures: map[string]failures{}}}
	if oidcClient != nil {
		a.oidc.Store(oidcClient)
	}
	if err := initAppOAuthBroker(a, o.PublicMCPURL, oidcClient); err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	h, err := a.buildHandler()
	if err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	a.handler = h
	return a, nil
}

func initCredentials(o Options, repo *repository) (*oidcClient, string, bool, error) {
	if o.OIDC != nil {
		c, err := newOIDCClient(context.Background(), *o.OIDC)
		return c, "", true, err
	}
	if saved, ok, err := repo.getIDP(); err != nil {
		return nil, "", false, err
	} else if ok {
		c, err := newOIDCClient(context.Background(), saved)
		return c, "", false, err
	}
	if o.AdminPassword == "" && repo.hasGatewayAdmin() {
		return nil, "", false, nil
	}
	if len(o.AdminPassword) < 16 || len(o.AdminPassword) > 72 {
		return nil, "", false, errors.New("OIDC configuration, an existing Gateway Admin user, or a 16–72 byte administrator password is required")
	}
	password, err := (hash.Hasher{Rounds: 12}).Make(o.AdminPassword)
	return nil, password, false, err
}

func initGatewayRuntime(repo *repository, oidcClient *oidcClient) (*gateway.TokenStore, *gateway.Gateway, error) {
	gwOpts := gateway.Options{
		Source:       storeSource{repo},
		Audit:        repo.recordCall,
		ResolveRoles: repo.effectiveRoles,
		Timeout:      30 * time.Second,
	}
	var tokens *gateway.TokenStore
	if oidcClient != nil {
		gwOpts.OIDC = &gateway.OIDCConfig{
			Issuer:        oidcClient.opts.Issuer,
			Audience:      oidcClient.opts.Audience,
			RequiredScope: oidcClient.opts.Scope,
			RolesClaim:    oidcClient.opts.RolesClaim,
		}
	} else {
		tokens = gateway.NewTokenStore()
		gwOpts.Tokens = tokens
	}
	runtime, err := gateway.New(gwOpts)
	return tokens, runtime, err
}

func (a *App) buildHandler() (http.Handler, error) {
	router := routing.New()
	patterns := []string{"GET /", "GET /login", "POST /login", "POST /logout", "GET /auth/callback", "GET /idp", "POST /idp", "POST /idp/activate", "POST /catalog/check", "POST /catalog/update", "GET /users", "POST /users", "POST /users/roles", "GET /users/{subject}", "POST /users/{subject}", "POST /users/{subject}/delete", "GET /roles", "POST /roles", "GET /roles/{name}", "POST /roles/{name}", "POST /roles/{name}/delete", "GET /roles/{name}/servers/{id}", "POST /roles/{name}/servers/{id}", "GET /my", "POST /my/servers/{id}/select", "POST /my/servers/{id}/configuration", "GET /servers", "GET /servers/new", "POST /servers", "GET /servers/{id}", "POST /servers/{id}/settings", "POST /servers/{id}/configuration", "POST /servers/{id}/configuration/test", "POST /servers/{id}/tools", "POST /servers/{id}/roles", "POST /servers/{id}/discover", "POST /servers/{id}/install", "GET /servers/{id}/install/status", "POST /servers/{id}/check-updates", "POST /servers/{id}/enable", "POST /servers/{id}/disable", "POST /servers/{id}/delete", "GET /activity", "GET /tokens", "POST /tokens", "POST /tokens/{id}/revoke"}
	for _, pattern := range patterns {
		router.Handle(pattern, http.HandlerFunc(a.dispatch))
	}
	for path, contentType := range map[string]string{"app.css": "text/css; charset=utf-8", "brand.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "node804-logo.png": "image/png",
		"fonts/space-grotesk-latin-variable.woff2": "font/woff2", "fonts/ibm-plex-mono-latin-400.woff2": "font/woff2", "fonts/ibm-plex-mono-latin-500.woff2": "font/woff2", "fonts/ibm-plex-mono-latin-600.woff2": "font/woff2"} {
		router.Handle("GET /static/"+path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data, err := assets.ReadFile("static/" + path)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", contentType)
			_, _ = w.Write(data)
		}))
	}
	h, err := router.Handler()
	if err != nil {
		return nil, err
	}
	return http.NewCrossOriginProtection().Handler(&web.Kernel{Handler: h, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}), nil
}
func (a *App) Close() error { return a.repo.db.Close() }

// MCP serves /mcp/{server-id} and OAuth 2.1 broker endpoints on the separate
// loopback MCP listener. It accepts bearer tokens only; the UI session cookie
// is never identity there.
func (a *App) MCP() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/mcp/") || r.URL.Path == "/.well-known/oauth-protected-resource" {
			a.mcp.ServeHTTP(w, r)
			return
		}
		if a.broker.serveHTTP(w, r) {
			return
		}
		http.NotFound(w, r)
	})
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	a.handler.ServeHTTP(w, r)
}
func (a *App) dispatch(w http.ResponseWriter, r *http.Request) {
	if a.tryDispatchOIDC(w, r) {
		return
	}
	s, exists := a.current(r)
	if r.URL.Path != "/login" && !exists {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if exists && !s.admin && s.subject != "" {
		if managed := a.managedServers(s); len(managed) > 0 {
			a.dispatchServerAdmin(w, r, s, managed)
			return
		}
		a.dispatchUser(w, r, s)
		return
	}
	if r.URL.Path != "/login" && (!exists || !s.admin) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/login" && !exists {
		var ok bool
		s, ok = a.newSession(w, false)
		if !ok {
			http.Error(w, "Session capacity reached", 503)
			return
		}
		exists = true
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, s))
	if r.Method == http.MethodPost {
		a.dispatchPost(w, r, s, exists)
		return
	}
	switch r.URL.Path {
	case "/login":
		if s.admin {
			http.Redirect(w, r, "/", 303)
			return
		}
		a.render(w, r, pageData{Page: "login", Title: "Sign in"}, 200)
	case "/", "/servers":
		a.overview(w, r)
	case "/servers/new":
		a.newServerPage(w, r)
	case "/activity":
		events, err := a.repo.events()
		if err != nil {
			a.failure(w, r)
			return
		}
		calls, err := a.repo.calls()
		if err != nil {
			a.failure(w, r)
			return
		}
		a.render(w, r, pageData{Page: "activity", Title: "Activity", Subtitle: "A record of configuration, access changes and agent tool calls.", Events: events, Calls: calls}, 200)
	case "/idp":
		a.idpPage(w, r, "", 200)
	case "/users":
		a.usersPage(w, r, "", 200)
	case "/roles":
		a.rolesPage(w, r, "", 200)
	case "/tokens":
		if a.oidc.Load() != nil {
			http.NotFound(w, r)
			return
		}
		a.tokensPage(w, r, pageData{}, 200)
	default:
		if strings.HasSuffix(r.URL.Path, "/install/status") {
			a.installStatus(w, r)
			return
		}
		if r.PathValue("subject") != "" {
			a.userProfilePage(w, r, "", 200)
			return
		}
		if r.PathValue("name") != "" && r.PathValue("id") != "" {
			a.roleServerPage(w, r, r.PathValue("name"), r.PathValue("id"), "", 200)
			return
		}
		if r.PathValue("name") != "" {
			a.roleDetailPage(w, r, r.PathValue("name"), "", 200)
			return
		}
		a.detail(w, r, "", 200)
	}
}

func (a *App) dispatchPost(w http.ResponseWriter, r *http.Request, s session, exists bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if r.ParseForm() != nil {
		http.Error(w, "Form is too large or invalid", 400)
		return
	}
	if !exists || !csrfValid(r, s) {
		http.Error(w, "Refresh the page and try again", 403)
		return
	}
	switch {
	case r.URL.Path == "/login":
		a.login(w, r, s)
	case r.URL.Path == "/logout":
		a.revoke(r)
		// #nosec G124 -- SecureCookies is false only on loopback HTTP development listeners.
		http.SetCookie(w, &http.Cookie{Name: "gateway_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.secureCookies})
		http.Redirect(w, r, "/login", 303)
	case r.URL.Path == "/idp", r.URL.Path == "/idp/activate", r.URL.Path == "/users", r.URL.Path == "/users/roles", r.URL.Path == "/roles", strings.HasPrefix(r.URL.Path, "/users/"), strings.HasPrefix(r.URL.Path, "/roles/"):
		a.dispatchAdminPost(w, r)
	case r.URL.Path == "/servers":
		a.create(w, r)
	case r.URL.Path == "/tokens":
		if a.oidc.Load() != nil {
			http.NotFound(w, r)
			return
		}
		a.issueToken(w, r)
	case strings.HasPrefix(r.URL.Path, "/tokens/") && strings.HasSuffix(r.URL.Path, "/revoke"):
		if a.oidc.Load() != nil {
			http.NotFound(w, r)
			return
		}
		a.revokeToken(w, r)
	default:
		a.dispatchServerPost(w, r)
	}
}

func (a *App) dispatchServerPost(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/catalog/check":
		a.checkCatalogUpdates(w, r)
	case r.URL.Path == "/catalog/update":
		a.updateCatalogFromRelease(w, r)
	case strings.HasSuffix(r.URL.Path, "/enable"):
		a.enable(w, r)
	case strings.HasSuffix(r.URL.Path, "/disable"):
		a.disable(w, r)
	case strings.HasSuffix(r.URL.Path, "/delete"):
		a.deleteServer(w, r)
	case strings.HasSuffix(r.URL.Path, "/configuration/test"):
		a.testConfiguration(w, r)
	case strings.HasSuffix(r.URL.Path, "/configuration"):
		a.saveConfiguration(w, r)
	case strings.HasSuffix(r.URL.Path, "/install"):
		a.install(w, r)
	case strings.HasSuffix(r.URL.Path, "/check-updates"):
		a.checkServerUpdates(w, r)
	case strings.HasSuffix(r.URL.Path, "/discover"):
		a.discover(w, r)
	case strings.HasSuffix(r.URL.Path, "/tools"):
		a.saveTools(w, r)
	case strings.HasSuffix(r.URL.Path, "/roles"):
		a.addServerRole(w, r)
	case strings.HasSuffix(r.URL.Path, "/settings"):
		a.saveSettings(w, r)
	}
}
