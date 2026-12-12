// A self-contained demonstration, not a deployable gateway service.
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
	"github.com/Node804/mcp-gateway/internal/msaspike"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.laravel.com/crypt"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--hpe-msa" {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := msaspike.Run(ctx, msaspike.PythonPath(), os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "HPE MSA spike failed:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--stdio-fixture" {
		if err := stdio(); err != nil {
			os.Exit(1)
		}
		return
	}
	if err := demo(); err != nil {
		fmt.Fprintln(os.Stderr, "spike failed:", err)
		os.Exit(1)
	}
}

func stdio() error {
	s := mcp.NewServer(&mcp.Implementation{Name: "local-fixture", Version: "1"}, nil)
	s.AddTool(&mcp.Tool{Name: "read_zone", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: os.Getenv("UPSTREAM_ZONE")}}}, nil
		})
	return s.Run(context.Background(), &mcp.StdioTransport{})
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func demo() error {
	dir, err := os.MkdirTemp("", "mcp-gateway-spike-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	store, err := gateway.OpenStore(filepath.Join(dir, "vault.sqlite"), crypt.GenerateKey(crypt.AES256GCM))
	if err != nil {
		return err
	}
	defer store.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	issuer := gateway.NewTokenStore()
	g, err := gateway.New(gateway.Options{Store: store, Tokens: issuer, Timeout: 3 * time.Second,
		Servers: map[string]gateway.Registration{"demo": {Mode: gateway.PerUser, Command: exe, Args: []string{"--stdio-fixture"}, Tools: []gateway.Tool{{Name: "read_zone", Roles: []string{"reader"}}}}}})
	if err != nil {
		return err
	}
	server := httptest.NewServer(g)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, user := range []string{"alice", "bob"} {
		if err := store.Put("demo", user, gateway.Configuration{APIKey: crypt.GenerateKey(crypt.AES256GCM), Zone: user + "-lab"}); err != nil {
			return err
		}
		token := issuer.Issue(gateway.Principal{Subject: user, Roles: []string{"reader"}}, time.Minute)
		client := mcp.NewClient(&mcp.Implementation{Name: "demo-client", Version: "1"}, nil)
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp/demo", HTTPClient: &http.Client{Transport: bearer(token)}}, nil)
		if err != nil {
			return err
		}
		result, callErr := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_zone", Arguments: map[string]any{}})
		closeErr := session.Close()
		issuer.Revoke(token)
		if callErr != nil {
			return callErr
		}
		if closeErr != nil {
			return closeErr
		}
		if result.IsError || len(result.Content) != 1 {
			return fmt.Errorf("unexpected fixture response")
		}
		text, ok := result.Content[0].(*mcp.TextContent)
		if !ok || text.Text != user+"-lab" {
			return fmt.Errorf("configuration isolation failed")
		}
		fmt.Printf("%s: isolated zone %s through Laravel HTTP -> MCP stdio\n", user, text.Text)
	}
	if g.Active() != 0 {
		return fmt.Errorf("child process cleanup failed")
	}
	fmt.Println("2 child processes reaped; temporary encrypted database removed on exit.")
	return nil
}
