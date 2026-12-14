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
	// MCPAddress is shown on the tokens page as the agent endpoint base.
	MCPAddress string
}
type App struct {
	repo          *repository
	auth          authentication
	templates     *template.Template
	handler       http.Handler
	secureCookies bool
	tokens        *gateway.TokenStore
	mcp           *gateway.Gateway
	mcpAddress    string
}
type sessionContextKey struct{}

func New(o Options) (*App, error) {
	if len(o.AdminPassword) < 16 || len(o.AdminPassword) > 72 {
		return nil, errors.New("administrator password must contain 16–72 bytes")
	}
	if o.DatabasePath == "" {
		return nil, errors.New("management database path required")
	}
	password, err := (hash.Hasher{Rounds: 12}).Make(o.AdminPassword)
	if err != nil {
		return nil, err
	}
	repo, err := openRepository(o.DatabasePath, o.EncryptionKey)
	if err != nil {
		return nil, err
	}
	templates, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	tokens := gateway.NewTokenStore()
	runtime, err := gateway.New(gateway.Options{Source: storeSource{repo}, Tokens: tokens, Audit: repo.recordCall, Timeout: 30 * time.Second})
	if err != nil {
		_ = repo.db.Close()
		return nil, err
	}
	if o.MCPAddress == "" {
		o.MCPAddress = "127.0.0.1:8081"
	}
	a := &App{repo: repo, templates: templates, secureCookies: o.SecureCookies, tokens: tokens, mcp: runtime, mcpAddress: o.MCPAddress,
		auth: authentication{password: password, sessions: map[[32]byte]session{}, failures: map[string]failures{}}}
	router := routing.New()
	for _, pattern := range []string{"GET /", "GET /login", "POST /login", "POST /logout", "GET /servers", "GET /servers/new", "POST /servers", "GET /servers/{id}", "POST /servers/{id}/settings", "POST /servers/{id}/configuration", "POST /servers/{id}/tools", "POST /servers/{id}/discover", "POST /servers/{id}/enable", "POST /servers/{id}/disable", "GET /activity", "GET /tokens", "POST /tokens", "POST /tokens/{id}/revoke"} {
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
		_ = repo.db.Close()
		return nil, err
	}
	a.handler = http.NewCrossOriginProtection().Handler(&web.Kernel{Handler: h, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return a, nil
}
func (a *App) Close() error { return a.repo.db.Close() }

// MCP serves /mcp/{server-id} for the separate loopback MCP listener. It
// accepts bearer tokens only; the UI session cookie is never identity there.
// Only /mcp/ paths are served there.
func (a *App) MCP() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/mcp/") {
			http.NotFound(w, r)
			return
		}
		a.mcp.ServeHTTP(w, r)
	})
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	a.handler.ServeHTTP(w, r)
}
func (a *App) dispatch(w http.ResponseWriter, r *http.Request) {
	s, exists := a.current(r)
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
			http.SetCookie(w, &http.Cookie{Name: "gateway_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.secureCookies})
			http.Redirect(w, r, "/login", 303)
		case r.URL.Path == "/servers":
			a.create(w, r)
		case r.URL.Path == "/tokens":
			a.issueToken(w, r)
		case strings.HasPrefix(r.URL.Path, "/tokens/") && strings.HasSuffix(r.URL.Path, "/revoke"):
			a.revokeToken(w, r)
		case strings.HasSuffix(r.URL.Path, "/enable"):
			a.enable(w, r)
		case strings.HasSuffix(r.URL.Path, "/disable"):
			a.disable(w, r)
		case strings.HasSuffix(r.URL.Path, "/configuration"):
			a.saveConfiguration(w, r)
		case strings.HasSuffix(r.URL.Path, "/discover"):
			a.discover(w, r)
		case strings.HasSuffix(r.URL.Path, "/tools"):
			a.saveTools(w, r)
		case strings.HasSuffix(r.URL.Path, "/settings"):
			a.saveSettings(w, r)
		}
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
		v := serverView{Mode: "per-user", SourceKind: "local", Source: source{Kind: "local"}}
		if c, ok := findCatalog(r.URL.Query().Get("catalog")); ok {
			v.SourceKind, v.Source.Kind = "catalog", "catalog"
			v.Name = c.Name
			v.ID = c.Package
			v.Source.CatalogID = c.ID
			v.Source.Version = c.Version
		}
		a.render(w, r, pageData{Page: "new", Title: "Register a server", Subtitle: "Choose a NODE804 integration or bring your own MCP source.", Server: v}, 200)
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
	case "/tokens":
		a.tokensPage(w, r, pageData{}, 200)
	default:
		a.detail(w, r, "", 200)
	}
}
