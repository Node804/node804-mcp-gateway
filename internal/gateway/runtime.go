package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if rem := c.max - c.buf.Len(); rem > 0 {
		if len(p) > rem {
			_, _ = c.buf.Write(p[:rem])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func redactSecrets(text string, secrets []string) string {
	for _, s := range secrets {
		if s != "" {
			text = strings.ReplaceAll(text, s, "[REDACTED]")
		}
	}
	return text
}

func formatDiagnostic(stderr string, err error, secrets []string) string {
	msg := strings.TrimSpace(stderr)
	if err != nil {
		if msg != "" {
			msg = fmt.Sprintf("%s\n\nError: %s", msg, err.Error())
		} else {
			msg = err.Error()
		}
	}
	return redactSecrets(msg, secrets)
}

func withUpstream[T any](ctx context.Context, g *Gateway, snap Snapshot, p Principal, run func(context.Context, *mcp.ClientSession, childConfig) (T, string, error)) (T, string, error) {
	val, outcome, _, err := withUpstreamDiag(ctx, g, snap, p, run)
	return val, outcome, err
}

// withUpstreamDiag bounds the lifetime, concurrency and environment of discovery and calls.
func withUpstreamDiag[T any](ctx context.Context, g *Gateway, snap Snapshot, p Principal, run func(context.Context, *mcp.ClientSession, childConfig) (T, string, error)) (T, string, string, error) {
	var zero T
	reg := snap.Registration
	config, err := resolveConfiguration(snap, p.Subject)
	if err != nil {
		return zero, "config missing", "required configuration unavailable", errors.New("required configuration unavailable")
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return zero, "upstream error", "gateway capacity reached", errors.New("gateway capacity reached")
	}
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	child, err := prepareChild(reg, config)
	if err != nil {
		return zero, "config missing", "required configuration unavailable", errors.New("required configuration unavailable")
	}
	defer child.close()
	var stderr cappedBuffer
	stderr.max = 4096
	failed := func(cause error) (T, string, string, error) {
		diag := formatDiagnostic(stderr.buf.String(), cause, child.secrets)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return zero, "timeout", diag, errors.New("upstream call failed or timed out")
		}
		return zero, "upstream error", diag, errors.New("upstream call failed or timed out")
	}
	// #nosec G204 -- reg.Command and reg.Args are explicitly administrator-approved, never a shell.
	cmd := exec.CommandContext(ctx, reg.Command, reg.Args...)
	// Explicit environment: never os.Environ(). Keys are not command arguments.
	cmd.Env = child.env
	cmd.Dir = child.dir
	cmd.Stderr = &stderr
	cmd.WaitDelay = 250 * time.Millisecond
	transport := &mcp.CommandTransport{Command: cmd, TerminateDuration: 250 * time.Millisecond, MaxLineLength: 64 * 1024}
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway-upstream", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if cmd.Process != nil {
		g.started.Add(1)
	}
	if err != nil {
		return failed(err)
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
		return failed(err)
	}
	return value, outcome, formatDiagnostic(stderr.buf.String(), nil, child.secrets), err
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

// DiscoveredTool is the sanitized metadata returned by upstream tools/list.
type DiscoveredTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	InputSchema any    `json:"inputSchema,omitempty"`
}

// DiscoverInstalled lists names for the authenticated management discovery action.
func (g *Gateway) DiscoverInstalled(ctx context.Context, snap Snapshot, owner string) ([]string, error) {
	tools, err := g.DiscoverInstalledTools(ctx, snap, owner)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	return names, nil
}

// DiscoverInstalledTools returns the tool names, descriptions, and input
// schemas reported by tools/list for administrator inspection.
func (g *Gateway) DiscoverInstalledTools(ctx context.Context, snap Snapshot, owner string) ([]DiscoveredTool, error) {
	tools, _, err := g.DiagnoseInstalled(ctx, snap, owner)
	return tools, err
}

// DiagnoseInstalled runs tools/list for administrator verification and returns
// a secret-redacted stderr/startup diagnostic log on failure or success.
func (g *Gateway) DiagnoseInstalled(ctx context.Context, snap Snapshot, owner string) ([]DiscoveredTool, string, error) {
	if snap.Registration.Profile != Installed {
		return nil, "", errDenied
	}
	list, diag, err := g.discoverToolsDiag(ctx, snap, Principal{Subject: owner}, nil)
	if err != nil {
		return nil, diag, err
	}
	tools := make([]DiscoveredTool, 0, len(list.Tools))
	for _, tool := range list.Tools {
		tools = append(tools, DiscoveredTool{
			Name:        tool.Name,
			Description: tool.Description,
			InputSchema: tool.InputSchema,
		})
	}
	return tools, diag, nil
}

func (g *Gateway) discoverTools(ctx context.Context, snap Snapshot, p Principal, grants map[string]bool) (*mcp.ListToolsResult, error) {
	res, _, err := g.discoverToolsDiag(ctx, snap, p, grants)
	return res, err
}

func (g *Gateway) discoverToolsDiag(ctx context.Context, snap Snapshot, p Principal, grants map[string]bool) (*mcp.ListToolsResult, string, error) {
	result := &mcp.ListToolsResult{Tools: []*mcp.Tool{}}
	result, _, diag, err := withUpstreamDiag(ctx, g, snap, p, func(ctx context.Context, session *mcp.ClientSession, child childConfig) (*mcp.ListToolsResult, string, error) {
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
				visible := &mcp.Tool{Name: tool.Name, Description: tool.Description, InputSchema: tool.InputSchema}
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
	return result, diag, err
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
