package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// withUpstream bounds the lifetime, concurrency and environment of discovery and calls.
func withUpstream[T any](ctx context.Context, g *Gateway, snap Snapshot, p Principal, run func(context.Context, *mcp.ClientSession, childConfig) (T, string, error)) (T, string, error) {
	var zero T
	reg := snap.Registration
	config, err := resolveConfiguration(snap, p.Subject)
	if err != nil {
		return zero, "config missing", errors.New("required configuration unavailable")
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return zero, "upstream error", errors.New("gateway capacity reached")
	}
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	child, err := prepareChild(reg, config)
	if err != nil {
		return zero, "config missing", errors.New("required configuration unavailable")
	}
	defer child.close()
	failed := func() (T, string, error) {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return zero, "timeout", errors.New("upstream call failed or timed out")
		}
		return zero, "upstream error", errors.New("upstream call failed or timed out")
	}
	// #nosec G204 -- reg.Command and reg.Args are explicitly administrator-approved, never a shell.
	cmd := exec.CommandContext(ctx, reg.Command, reg.Args...)
	// Explicit environment: never os.Environ(). Keys are not command arguments.
	cmd.Env = child.env
	cmd.Dir = child.dir
	cmd.WaitDelay = 250 * time.Millisecond
	transport := &mcp.CommandTransport{Command: cmd, TerminateDuration: 250 * time.Millisecond, MaxLineLength: 64 * 1024}
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway-upstream", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if cmd.Process != nil {
		g.started.Add(1)
	}
	if err != nil {
		return failed()
	}
	g.active.Add(1)
	defer func() {
		_ = session.Close()
		// Only mark a process closed after os/exec has actually reaped it.
		if cmd.ProcessState != nil {
			g.active.Add(-1)
		}
	}()
	value, outcome, err := run(ctx, session, child)
	if err != nil && outcome == "upstream error" {
		return failed()
	}
	return value, outcome, err
}

func (g *Gateway) listInstalled(ctx context.Context, snap Snapshot, p Principal) (*mcp.ListToolsResult, error) {
	grants := map[string]bool{}
	for _, tool := range snap.Registration.Tools {
		if allowed(p, tool) {
			grants[tool.Name] = true
		}
	}
	result := &mcp.ListToolsResult{Tools: []*mcp.Tool{}}
	if len(grants) == 0 {
		return result, nil
	}
	return g.discoverTools(ctx, snap, p, grants)
}

// DiscoverInstalled lists names for the authenticated management discovery action.
func (g *Gateway) DiscoverInstalled(ctx context.Context, snap Snapshot, owner string) ([]string, error) {
	if snap.Registration.Profile != Installed {
		return nil, errDenied
	}
	list, err := g.discoverTools(ctx, snap, Principal{Subject: owner}, nil)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	return names, nil
}

func (g *Gateway) discoverTools(ctx context.Context, snap Snapshot, p Principal, grants map[string]bool) (*mcp.ListToolsResult, error) {
	result := &mcp.ListToolsResult{Tools: []*mcp.Tool{}}
	result, _, err := withUpstream(ctx, g, snap, p, func(ctx context.Context, session *mcp.ClientSession, child childConfig) (*mcp.ListToolsResult, string, error) {
		cursor := ""
		size := 0
		for page := 0; page < 32; page++ {
			list, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
			if err != nil {
				return nil, "upstream error", err
			}
			for _, tool := range list.Tools {
				if tool == nil || !installedToolName.MatchString(tool.Name) || (grants != nil && !grants[tool.Name]) {
					continue
				}
				visible := &mcp.Tool{Name: tool.Name, InputSchema: tool.InputSchema}
				data, err := json.Marshal(visible)
				size += len(data)
				if err != nil || len(result.Tools) >= 100 || size > 64*1024 || containsSecret(data, child.secrets) {
					return nil, "refused", errors.New("upstream result refused")
				}
				result.Tools = append(result.Tools, visible)
				delete(grants, tool.Name)
			}
			cursor = list.NextCursor
			if cursor == "" || (grants != nil && len(grants) == 0) {
				return result, "ok", nil
			}
		}
		return nil, "refused", errors.New("upstream result refused")
	})
	return result, err
}

func containsSecret(data []byte, secrets []string) bool {
	for _, secret := range secrets {
		escaped, _ := json.Marshal(secret)
		if secret != "" && (bytes.Contains(data, []byte(secret)) || bytes.Contains(data, escaped[1:len(escaped)-1])) {
			return true
		}
	}
	return false
}

func (g *Gateway) forward(ctx context.Context, snap Snapshot, p Principal, params *mcp.CallToolParamsRaw) (*mcp.CallToolResult, string, error) {
	return withUpstream(ctx, g, snap, p, func(ctx context.Context, session *mcp.ClientSession, child childConfig) (*mcp.CallToolResult, string, error) {
		args := params.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: params.Name, Arguments: args})
		if err != nil {
			return nil, "upstream error", err
		}
		if result.IsError {
			// An upstream application error can echo paths, identities or secrets in
			// any content or metadata field. Preserve tool-error semantics, but
			// construct a new result rather than forwarding any upstream fields.
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{
				&mcp.TextContent{Text: "upstream call failed or timed out"},
			}}, "upstream error", nil
		}
		encoded, err := json.Marshal(result)
		if err != nil || len(encoded) > 64*1024 {
			return nil, "refused", errors.New("upstream result refused")
		}
		if containsSecret(encoded, child.secrets) {
			return nil, "refused", errors.New("upstream result refused")
		}
		return result, "ok", nil
	})
}
