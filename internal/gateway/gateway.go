package gateway

import (
	"context"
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
type Options struct {
	Store   *Store
	Tokens  *TokenStore
	Servers map[string]Registration
	Timeout time.Duration
}
type Gateway struct {
	handler http.Handler
	store   *Store
	tokens  *TokenStore
	timeout time.Duration
	started atomic.Int64
	active  atomic.Int64
	slots   chan struct{}
}

func New(o Options) (*Gateway, error) {
	if o.Store == nil || o.Tokens == nil || o.Timeout <= 0 || o.Timeout > time.Minute {
		return nil, errors.New("store, tokens and bounded timeout required")
	}
	g := &Gateway{store: o.Store, tokens: o.Tokens, timeout: o.Timeout, slots: make(chan struct{}, 16)}
	router := routing.New()
	router.Get("/health", func(*web.Request) *web.Response { return web.JSON(map[string]string{"status": "spike"}) })
	valid := regexp.MustCompile(`^[a-z][a-z0-9_\-]{0,63}$`)
	for name, reg := range o.Servers {
		if !valid.MatchString(name) || !filepath.IsAbs(reg.Command) || (reg.Mode != Global && reg.Mode != PerUser) {
			return nil, errors.New("invalid trusted registration")
		}
		reg.Args = slices.Clone(reg.Args)
		reg.Environment = slices.Clone(reg.Environment)
		reg.Tools = slices.Clone(reg.Tools)
		reg.GlobalFields = slices.Clone(reg.GlobalFields)
		if err := validateProfile(reg); err != nil {
			return nil, err
		}
		for i, tool := range reg.Tools {
			if !valid.MatchString(tool.Name) || len(tool.Roles) == 0 || slices.ContainsFunc(reg.Tools[:i], func(t Tool) bool { return t.Name == tool.Name }) {
				return nil, errors.New("invalid read tool contract")
			}
			reg.Tools[i].Roles = slices.Clone(tool.Roles)
		}
		for _, env := range reg.Environment {
			// Only the helper-process switch is needed by this bounded spike.
			if env != "MCP_SPIKE_FIXTURE=1" {
				return nil, errors.New("unapproved child environment field")
			}
		}
		router.Handle("/mcp/"+name, g.endpoint(name, reg))
	}
	h, err := router.Handler()
	if err != nil {
		return nil, err
	}
	g.handler = &web.Kernel{Handler: h, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return g, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.handler.ServeHTTP(w, r) }
func (g *Gateway) Started() int64                                   { return g.started.Load() }
func (g *Gateway) Active() int64                                    { return g.active.Load() }

func allowed(p Principal, t Tool) bool {
	return slices.ContainsFunc(t.Roles, func(role string) bool { return slices.Contains(p.Roles, role) })
}

func (g *Gateway) endpoint(name string, reg Registration) http.Handler {
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := g.tokens.authenticate(r.Header.Get("Authorization"))
		if !ok || r.URL.RawQuery != "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-gateway-spike"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		// One immutable principal and tool set per HTTP request, with no shared session state.
		handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
			s := mcp.NewServer(&mcp.Implementation{Name: "mcp-gateway-spike", Version: "0.0.1"}, nil)
			for _, tool := range reg.Tools {
				if !allowed(p, tool) {
					continue
				}
				s.AddTool(&mcp.Tool{Name: tool.Name, Description: "Read-only fixture operation; not for production IT targets.",
					InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
					func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
						// Recheck immediately before execution, including token expiry/revocation.
						current, ok := g.tokens.authenticate(r.Header.Get("Authorization"))
						if !ok || !allowed(current, tool) {
							return nil, errors.New("tool access denied")
						}
						if args := strings.TrimSpace(string(req.Params.Arguments)); args != "" && args != "{}" {
							return nil, errors.New("this fixture accepts no arguments")
						}
						return g.forward(ctx, name, reg, current, tool.Name)
					})
			}
			return s
		}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 64 * 1024, PropagateRequestCancellation: true})
		handler.ServeHTTP(w, r)
	}))
}
