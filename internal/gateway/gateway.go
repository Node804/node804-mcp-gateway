package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type Mode string

const (
	Global  Mode = "global"
	PerUser Mode = "per-user"
)

// Tool is a trusted, read-only definition. Upstream metadata cannot grant access.
type Tool struct {
	Name  string
	Roles []string
}
type Registration struct {
	Mode         Mode
	Profile      Profile
	GlobalFields []string
	Command      string
	Args         []string
	Environment  []string
	Tools        []Tool
}

// Snapshot is one served server's trusted registration and configuration as
// read for a single request.
type Snapshot struct {
	Registration  Registration
	Configuration func(owner string) (Configuration, error)
	AllowedFor    func(subject string) bool
}

// Source supplies the servers the gateway may serve. Lookup is called on every
// request and tool call; it returns false for any server that must not be served.
type Source interface {
	Lookup(server string) (Snapshot, bool)
}

// CallRecord describes one tool call for audit. It never carries arguments,
// results, tokens or configuration values.
type CallRecord struct{ Subject, Server, Tool, Decision, Outcome string }

type Options struct {
	Store        *Store
	Tokens       *TokenStore
	OIDC         *OIDCConfig
	LocalJWT     *LocalJWTConfig
	Servers      map[string]Registration
	Source       Source
	Audit        func(CallRecord)
	ResolveRoles func(subject string, tokenRoles []string) []string
	Timeout      time.Duration
}
type Gateway struct {
	handler      http.Handler
	source       Source
	tokens       *TokenStore
	oidc         atomic.Pointer[oidcVerifier]
	localJWT     atomic.Pointer[localJWTVerifier]
	audit        func(CallRecord)
	resolveRoles func(subject string, tokenRoles []string) []string
	timeout      time.Duration
	started      atomic.Int64
	active       atomic.Int64
	slots        chan struct{}
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9_\-]{0,63}$`)
var installedToolName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
var errDenied = errors.New("tool access denied")

// fixedSource serves the trusted registrations passed at start-up with
// configuration from the gateway's own encrypted store (the spike setup).
type fixedSource struct {
	store   *Store
	servers map[string]Registration
}

func (f fixedSource) Lookup(server string) (Snapshot, bool) {
	reg, ok := f.servers[server]
	return Snapshot{Registration: reg, Configuration: func(owner string) (Configuration, error) { return f.store.Get(server, owner) }}, ok
}

func New(o Options) (*Gateway, error) {
	if (o.Tokens == nil && o.OIDC == nil && o.LocalJWT == nil) || o.Timeout <= 0 || o.Timeout > time.Minute {
		return nil, errors.New("tokens or oidc verifier and bounded timeout required")
	}
	source, err := resolveSource(o)
	if err != nil {
		return nil, err
	}
	g := &Gateway{source: source, tokens: o.Tokens, audit: o.Audit, resolveRoles: o.ResolveRoles, timeout: o.Timeout, slots: make(chan struct{}, 16)}
	if o.LocalJWT != nil {
		g.EnableLocalJWT(*o.LocalJWT)
	}
	if o.OIDC != nil {
		if err := g.EnableOIDC(*o.OIDC); err != nil {
			return nil, err
		}
	}
	router := routing.New()
	router.Get("/health", func(*web.Request) *web.Response { return web.JSON(map[string]string{"status": "spike"}) })
	router.Handle("GET /.well-known/oauth-protected-resource", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta, ok := g.protectedResourceMetadata(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meta)
	}))
	router.Handle("/mcp/{server}", g.endpoint())
	h, err := router.Handler()
	if err != nil {
		return nil, err
	}
	g.handler = &web.Kernel{Handler: h, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return g, nil
}

func resolveSource(o Options) (Source, error) {
	if o.Source != nil {
		if o.Store != nil || o.Servers != nil {
			return nil, errors.New("use either a source or a store with fixed servers")
		}
		return o.Source, nil
	}
	if o.Store == nil {
		return nil, errors.New("store or source required")
	}
	for name, reg := range o.Servers {
		if _, err := checked(name, reg); err != nil {
			return nil, err
		}
	}
	return fixedSource{store: o.Store, servers: o.Servers}, nil
}

// checked validates a trusted registration and returns an independent copy.
func checked(name string, reg Registration) (Registration, error) {
	if !validName.MatchString(name) || !filepath.IsAbs(reg.Command) || (reg.Mode != Global && reg.Mode != PerUser) {
		return Registration{}, errors.New("invalid trusted registration")
	}
	reg.Args = slices.Clone(reg.Args)
	reg.Environment = slices.Clone(reg.Environment)
	reg.Tools = slices.Clone(reg.Tools)
	reg.GlobalFields = slices.Clone(reg.GlobalFields)
	if err := validateProfile(reg); err != nil {
		return Registration{}, err
	}
	for i, tool := range reg.Tools {
		if !installedToolName.MatchString(tool.Name) || len(tool.Roles) == 0 || slices.ContainsFunc(reg.Tools[:i], func(t Tool) bool { return t.Name == tool.Name }) {
			return Registration{}, errors.New("invalid read tool contract")
		}
		reg.Tools[i].Roles = slices.Clone(tool.Roles)
	}
	for _, env := range reg.Environment {
		// Only the helper-process switch is needed by this bounded spike.
		if env != "MCP_SPIKE_FIXTURE=1" {
			return Registration{}, errors.New("unapproved child environment field")
		}
	}
	return reg, nil
}

// lookup reads the current registration; anything invalid is not served.
func (g *Gateway) lookup(server string) (Snapshot, bool) {
	if !validName.MatchString(server) {
		return Snapshot{}, false
	}
	snap, ok := g.source.Lookup(server)
	if !ok || snap.Configuration == nil {
		return Snapshot{}, false
	}
	reg, err := checked(server, snap.Registration)
	if err != nil {
		return Snapshot{}, false
	}
	snap.Registration = reg
	return snap, true
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.handler.ServeHTTP(w, r) }
func (g *Gateway) Started() int64                                   { return g.started.Load() }
func (g *Gateway) Active() int64                                    { return g.active.Load() }

func allowed(p Principal, t Tool) bool {
	return slices.ContainsFunc(t.Roles, func(role string) bool { return slices.Contains(p.Roles, role) })
}

func (g *Gateway) endpoint() http.Handler {
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Authentication precedes any server lookup or process start.
		authorization := r.Header.Get("Authorization")
		p, authStatus := g.authenticate(r.Context(), r, authorization)
		if authStatus != http.StatusOK || r.URL.RawQuery != "" {
			if authStatus == http.StatusOK {
				authStatus = http.StatusUnauthorized
			}
			g.writeAuthChallenge(w, r, authStatus)
			return
		}
		if g.resolveRoles != nil {
			p.Roles = g.resolveRoles(p.Subject, p.Roles)
		}
		w.Header().Set("Cache-Control", "no-store")
		name := r.PathValue("server")
		snap, ok := g.lookup(name)
		if !ok || (snap.AllowedFor != nil && !snap.AllowedFor(p.Subject)) {
			// Identical for unknown, unserved and non-existent servers.
			http.Error(w, errDenied.Error(), http.StatusForbidden)
			return
		}
		// One immutable principal and tool set per HTTP request, with no shared session state.
		handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
			// The tool list is per caller: never let a client or intermediary reuse it.
			s := mcp.NewServer(&mcp.Implementation{Name: "mcp-gateway", Version: "0.0.1"}, &mcp.ServerOptions{
				SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) { c.TTLMs, c.CacheScope = 0, "private" }})
			for _, tool := range snap.Registration.Tools {
				if !allowed(p, tool) {
					continue
				}
				s.AddTool(&mcp.Tool{Name: tool.Name, Description: "Read-only operation; synthetic targets only.",
					InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
					func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, errDenied })
			}
			// Every tools/call, listed or not, takes one path: recheck, audit, then forward.
			s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method == "tools/list" && snap.Registration.Profile == Installed {
						return g.listInstalled(ctx, snap, p)
					}
					if method != "tools/call" {
						return next(ctx, method, req)
					}
					call, ok := req.(*mcp.CallToolRequest)
					if !ok || call.Params == nil {
						return nil, errDenied
					}
					return g.call(ctx, r, name, authorization, call.Params)
				}
			})
			return s
		}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 64 * 1024, PropagateRequestCancellation: true})
		handler.ServeHTTP(noStore{w}, r)
	}))
}

// noStore keeps Cache-Control: no-store on every response; the SDK would
// otherwise send no-cache, which still allows a cache to store the result.
type noStore struct{ http.ResponseWriter }

func (w noStore) WriteHeader(code int) {
	w.Header().Set("Cache-Control", "no-store")
	w.ResponseWriter.WriteHeader(code)
}
func (w noStore) Write(b []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store")
	return w.ResponseWriter.Write(b)
}
func (w noStore) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (w noStore) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (g *Gateway) call(ctx context.Context, r *http.Request, server, authorization string, params *mcp.CallToolParamsRaw) (*mcp.CallToolResult, error) {
	// Recheck immediately before execution, including token expiry/revocation
	// and the current registration and grants.
	p, authStatus := g.authenticate(ctx, r, authorization)
	if authStatus != http.StatusOK {
		return nil, errDenied
	}
	if g.resolveRoles != nil {
		p.Roles = g.resolveRoles(p.Subject, p.Roles)
	}
	record := CallRecord{Subject: p.Subject, Server: server, Tool: "(unknown)", Decision: "refused", Outcome: "refused"}
	defer func() {
		if g.audit != nil {
			g.audit(record)
		}
	}()
	snap, ok := g.lookup(server)
	if !ok || (snap.AllowedFor != nil && !snap.AllowedFor(p.Subject)) {
		return nil, errDenied
	}
	i := slices.IndexFunc(snap.Registration.Tools, func(t Tool) bool { return t.Name == params.Name })
	if i < 0 {
		return nil, errDenied
	}
	tool := snap.Registration.Tools[i]
	record.Tool = tool.Name
	if !allowed(p, tool) {
		return nil, errDenied
	}
	record.Decision = "allowed"
	if args := strings.TrimSpace(string(params.Arguments)); snap.Registration.Profile != Installed && args != "" && args != "{}" && args != "null" {
		return nil, errors.New("tool arguments are not accepted")
	}
	result, outcome, err := g.forward(ctx, snap, p, params)
	record.Outcome = outcome
	return result, err
}
