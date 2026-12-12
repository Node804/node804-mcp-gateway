// Package msaspike exercises the real NODE804 Python server against a local fake array.
package msaspike

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.laravel.com/crypt"
)

// PythonPath selects the prepared local environment unless explicitly overridden.
func PythonPath() string {
	if path := os.Getenv("MCP_GATEWAY_MSA_PYTHON"); path != "" {
		return path
	}
	if runtime.GOOS != "windows" {
		return filepath.Join(".spike", "msa-venv", "bin", "python")
	}
	return filepath.Join(".spike", "msa-venv", "Scripts", "python.exe")
}

// Run never accepts an array address: all reads go to its own loopback HTTPS simulator.
func Run(ctx context.Context, python string, out io.Writer) error {
	python, err := filepath.Abs(python)
	if err != nil {
		return err
	}
	if _, err := os.Stat(python); err != nil {
		return errors.New("prepare the HPE MSA Python environment first; see docs/hpe-msa-spike.md")
	}
	dir, err := os.MkdirTemp("", "mcp-gateway-msa-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sim, err := newSimulator(dir)
	if err != nil {
		return err
	}
	defer sim.server.Close()
	store, err := gateway.OpenStore(filepath.Join(dir, "vault.sqlite"), crypt.GenerateKey(crypt.AES256GCM))
	if err != nil {
		return err
	}
	defer store.Close()
	host := strings.TrimPrefix(sim.server.URL, "https://")
	for _, user := range []string{"alice", "bob"} {
		if err := store.Put("msa", user, personal(user)); err != nil {
			return err
		}
	}
	shared := map[string]string{"MSA_HOST": host, "MSA_TLS_CA": sim.ca}
	if err := store.Put("msa", "global", gateway.Configuration{Fields: shared}); err != nil {
		return err
	}
	global := personal("global")
	global.Fields["MSA_HOST"] = host
	global.Fields["MSA_TLS_CA"] = sim.ca
	if err := store.Put("shared", "global", global); err != nil {
		return err
	}
	reg := gateway.HPEMSARegistration(python, gateway.PerUser)
	reg.GlobalFields = []string{"MSA_HOST", "MSA_TLS_CA"}
	tokens := gateway.NewTokenStore()
	g, err := gateway.New(gateway.Options{Store: store, Tokens: tokens, Timeout: 20 * time.Second,
		Servers: map[string]gateway.Registration{"msa": reg, "shared": gateway.HPEMSARegistration(python, gateway.Global)}})
	if err != nil {
		return err
	}
	httpServer := httptest.NewServer(g)
	defer httpServer.Close()
	// Refuse a real upstream tool not in our curated catalog and a role-forbidden tool.
	reader := tokens.Issue(gateway.Principal{Subject: "alice", Roles: []string{"msa-reader"}}, time.Minute)
	session, err := connect(ctx, httpServer.URL+"/mcp/msa", reader)
	if err != nil {
		return err
	}
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		_ = session.Close()
		return err
	}
	if len(list.Tools) != 2 {
		_ = session.Close()
		return errors.New("unexpected reader tool catalog")
	}
	for _, name := range []string{"get_system", "check_connectivity"} {
		if _, err := call(ctx, session, name); err == nil {
			_ = session.Close()
			return errors.New("ungranted MSA tool accepted")
		}
	}
	_ = session.Close()
	if g.Started() != 0 {
		return errors.New("denied call launched Python")
	}
	// Actual Python servers perform independent login/show calls concurrently.
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i, user := range []string{"alice", "bob"} {
		wg.Add(1)
		go func(i int, user string) { defer wg.Done(); results[i] = verifyUser(ctx, httpServer.URL, tokens, user) }(i, user)
	}
	wg.Wait()
	for _, err := range results {
		if err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "alice/bob: real HPE MSA status, isolated credentials and verified HTTPS reads passed")
	token := tokens.Issue(gateway.Principal{Subject: "bob", Roles: []string{"msa-operator"}}, time.Minute)
	session, err = connect(ctx, httpServer.URL+"/mcp/shared", token)
	if err != nil {
		return err
	}
	got, err := call(ctx, session, "check_connectivity")
	_ = session.Close()
	if err != nil {
		return err
	}
	if got["system-name"] != "msa-global-lab" {
		return errors.New("global MSA configuration failed")
	}
	// Neither a missing personal password nor a fixed-host override may launch a process.
	missing := personal("carol")
	delete(missing.Fields, "MSA_PASSWORD")
	if err := store.Put("msa", "carol", missing); err != nil {
		return err
	}
	override := personal("override")
	override.Fields["MSA_HOST"] = "192.0.2.1:443"
	if err := store.Put("msa", "override", override); err != nil {
		return err
	}
	before := g.Started()
	for _, user := range []string{"carol", "override"} {
		token := tokens.Issue(gateway.Principal{Subject: user, Roles: []string{"msa-reader"}}, time.Minute)
		session, err := connect(ctx, httpServer.URL+"/mcp/msa", token)
		if err != nil {
			return err
		}
		_, err = call(ctx, session, "server_status")
		_ = session.Close()
		if err == nil {
			return errors.New("invalid personal configuration accepted")
		}
	}
	if g.Started() != before || g.Active() != 0 {
		return errors.New("configuration refusal or cleanup failed")
	}
	if err := sim.verify(); err != nil {
		return err
	}
	fmt.Fprintln(out, "global configuration, role gates, missing-password refusal and fixed-host enforcement passed")
	fmt.Fprintln(out, "TLS verification stayed enabled; no real array contacted; all Python children reaped")
	return nil
}

func personal(user string) gateway.Configuration {
	return gateway.Configuration{Fields: map[string]string{"MSA_NAME": user + "-lab", "MSA_USERNAME": user + "-monitor", "MSA_PASSWORD": "fixture-" + user + "-password"}}
}

func verifyUser(ctx context.Context, base string, tokens *gateway.TokenStore, user string) error {
	token := tokens.Issue(gateway.Principal{Subject: user, Roles: []string{"msa-reader", "msa-operator"}}, time.Minute)
	s, err := connect(ctx, base+"/mcp/msa", token)
	if err != nil {
		return err
	}
	defer s.Close()
	arrays, err := call(ctx, s, "list_arrays")
	if err != nil {
		return err
	}
	items, ok := arrays["arrays"].([]any)
	if !ok || len(items) != 1 {
		return errors.New("incorrect MSA array registry")
	}
	entry, ok := items[0].(map[string]any)
	if !ok || entry["name"] != user+"-lab" || entry["username"] != user+"-monitor" {
		return errors.New("MSA registry isolation failed")
	}
	status, err := call(ctx, s, "server_status")
	if err != nil {
		return err
	}
	if status["mode"] != "read" {
		return errors.New("MSA is not in read mode")
	}
	got, err := call(ctx, s, "check_connectivity")
	if err != nil {
		return err
	}
	if got["reachable"] != true || got["system-name"] != "msa-"+user+"-lab" {
		return errors.New("MSA authenticated HTTPS read failed")
	}
	return nil
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}
func connect(ctx context.Context, endpoint, token string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "msa-integration", Version: "1"}, nil)
	return c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: bearer(token), Timeout: 30 * time.Second}}, nil)
}
func call(ctx context.Context, s *mcp.ClientSession, name string) (map[string]any, error) {
	result, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
	if err != nil {
		return nil, err
	}
	if result.IsError {
		return nil, errors.New("MSA tool refused or failed")
	}
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			var out map[string]any
			if json.Unmarshal([]byte(text.Text), &out) == nil {
				return out, nil
			}
		}
	}
	return nil, errors.New("unexpected MSA tool response")
}
