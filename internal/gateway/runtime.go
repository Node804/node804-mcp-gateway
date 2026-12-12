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

func (g *Gateway) forward(ctx context.Context, server string, reg Registration, p Principal, tool string) (*mcp.CallToolResult, error) {
	config, err := g.resolveConfiguration(server, reg, p.Subject)
	if err != nil {
		return nil, errors.New("required configuration unavailable")
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return nil, errors.New("gateway capacity reached")
	}
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	child, err := prepareChild(reg, config)
	if err != nil {
		return nil, errors.New("required configuration unavailable")
	}
	defer child.close()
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
		return nil, errors.New("upstream connection failed")
	}
	g.active.Add(1)
	defer func() {
		_ = session.Close()
		// Only mark a process closed after os/exec has actually reaped it.
		if cmd.ProcessState != nil {
			g.active.Add(-1)
		}
	}()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
	if err != nil {
		return nil, errors.New("upstream call failed or timed out")
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > 64*1024 {
		return nil, errors.New("upstream result refused")
	}
	for _, secret := range child.secrets {
		if secret != "" && bytes.Contains(encoded, []byte(secret)) {
			return nil, errors.New("upstream result refused")
		}
	}
	return result, nil
}
