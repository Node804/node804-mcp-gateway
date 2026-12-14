package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.laravel.com/crypt"
)

// The test executable doubles as a real stdio MCP server. No shell or live API.
func TestFixtureProcess(t *testing.T) {
	if os.Getenv("MCP_SPIKE_FIXTURE") != "1" {
		return
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "fixture", Version: "1"}, nil)
	for _, name := range []string{"inspect_config", "restricted_read", "slow_read", "leak_read"} {
		s.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}},
			func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if req.Params.Name == "leak_read" {
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: os.Getenv("UPSTREAM_API_KEY")}}}, nil
				}
				if req.Params.Name == "slow_read" {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(30 * time.Second):
					}
				}
				sum := sha256.Sum256([]byte(os.Getenv("UPSTREAM_API_KEY")))
				body, _ := json.Marshal(map[string]any{
					"zone": os.Getenv("UPSTREAM_ZONE"), "fingerprint": hex.EncodeToString(sum[:]),
					"pid": os.Getpid(), "inherited": os.Getenv("GATEWAY_CANARY") != "",
				})
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}, nil
			})
	}
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

type fixture struct {
	g                 *Gateway
	store             *Store
	tokens            *TokenStore
	server            *httptest.Server
	alice, bob, admin string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "secrets.sqlite"), crypt.GenerateKey(crypt.AES256GCM))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, row := range []struct{ server, owner, key, zone string }{
		{"personal", "alice", "fixture-alice-key", "alice-zone"},
		{"personal", "bob", "fixture-bob-key", "bob-zone"},
		{"personal", "global", "fixture-global-key", "global-zone"},
		{"shared", "global", "fixture-global-key", "global-zone"},
	} {
		if err := store.Put(row.server, row.owner, Configuration{APIKey: row.key, Zone: row.zone}); err != nil {
			t.Fatal(err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{Mode: PerUser, Command: exe, Args: []string{"-test.run=^TestFixtureProcess$"},
		Environment: []string{"MCP_SPIKE_FIXTURE=1"}, Tools: []Tool{
			{Name: "inspect_config", Roles: []string{"reader"}},
			{Name: "restricted_read", Roles: []string{"admin"}},
			{Name: "slow_read", Roles: []string{"admin"}},
			{Name: "leak_read", Roles: []string{"admin"}},
		}}
	shared := reg
	shared.Mode = Global
	tokens := NewTokenStore()
	g, err := New(Options{Store: store, Tokens: tokens, Servers: map[string]Registration{"personal": reg, "shared": shared}, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{g: g, store: store, tokens: tokens, server: httptest.NewServer(g)}
	t.Cleanup(f.server.Close)
	f.alice = tokens.Issue(Principal{Subject: "alice", Roles: []string{"reader"}}, time.Hour)
	f.bob = tokens.Issue(Principal{Subject: "bob", Roles: []string{"reader"}}, time.Hour)
	f.admin = tokens.Issue(Principal{Subject: "alice", Roles: []string{"admin"}}, time.Hour)
	return f
}

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, f *fixture, server, token string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c := mcp.NewClient(&mcp.Implementation{Name: "spike-test", Version: "1"}, nil)
	s, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: f.server.URL + "/mcp/" + server,
		HTTPClient: &http.Client{Transport: bearerTransport(token), Timeout: 10 * time.Second}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func call(s *mcp.ClientSession, name string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
	if err != nil {
		return nil, err
	}
	if r.IsError {
		return nil, fmt.Errorf("tool refused")
	}
	if len(r.Content) != 1 {
		return nil, fmt.Errorf("unexpected content")
	}
	text, ok := r.Content[0].(*mcp.TextContent)
	if !ok {
		return nil, fmt.Errorf("unexpected content type")
	}
	var out map[string]any
	err = json.Unmarshal([]byte(text.Text), &out)
	return out, err
}

func TestAuthenticationPrecedesExecution(t *testing.T) {
	f := setup(t)
	expired := f.tokens.Issue(Principal{Subject: "alice", Roles: []string{"reader"}}, -time.Second)
	foreign := NewTokenStore().Issue(Principal{Subject: "alice", Roles: []string{"reader"}}, time.Hour)
	for _, token := range []string{"", "invalid", expired, foreign} {
		req, _ := http.NewRequest(http.MethodPost, f.server.URL+"/mcp/personal", strings.NewReader(`{}`))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Mcp-Session-Id", "forged-session")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("want 401, got %d", res.StatusCode)
		}
	}
	if f.g.Started() != 0 {
		t.Fatal("unauthorized request started a process")
	}
}

func TestDiscoveryAndDirectCallsEnforceRoles(t *testing.T) {
	f := setup(t)
	s := connect(t, f, "personal", f.alice)
	list, err := s.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 1 || list.Tools[0].Name != "inspect_config" {
		t.Fatal("incorrect tool grant")
	}
	for _, name := range []string{"restricted_read", "unknown", "slow_read"} {
		if _, err := call(s, name); err == nil {
			t.Fatalf("%s should be denied", name)
		}
	}
	if f.g.Started() != 0 {
		t.Fatal("denied call started upstream")
	}
	if _, err := call(connect(t, f, "personal", f.admin), "restricted_read"); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentUsersHaveIsolatedProcessesAndConfiguration(t *testing.T) {
	t.Setenv("GATEWAY_CANARY", "must-not-reach-child")
	f := setup(t)
	sessions := []*mcp.ClientSession{connect(t, f, "personal", f.alice), connect(t, f, "personal", f.bob)}
	results := make([]map[string]any, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range sessions {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i], errs[i] = call(sessions[i], "inspect_config") }(i)
	}
	wg.Wait()
	for i, user := range []string{"alice", "bob"} {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		sum := sha256.Sum256([]byte("fixture-" + user + "-key"))
		if results[i]["zone"] != user+"-zone" || results[i]["fingerprint"] != hex.EncodeToString(sum[:]) || results[i]["inherited"] != false {
			t.Fatal("configuration isolation failed")
		}
	}
	if results[0]["pid"] == results[1]["pid"] {
		t.Fatal("users shared a process")
	}
	if f.g.Active() != 0 {
		t.Fatal("child process still active after response")
	}
}

func TestCredentialModesAndMissingUserRefusal(t *testing.T) {
	f := setup(t)
	for _, token := range []string{f.alice, f.bob} {
		got, err := call(connect(t, f, "shared", token), "inspect_config")
		if err != nil {
			t.Fatal(err)
		}
		if got["zone"] != "global-zone" {
			t.Fatal("global configuration not applied")
		}
	}
	carol := f.tokens.Issue(Principal{Subject: "carol", Roles: []string{"reader"}}, time.Hour)
	before := f.g.Started()
	if _, err := call(connect(t, f, "personal", carol), "inspect_config"); err == nil {
		t.Fatal("missing user credentials fell back")
	}
	if f.g.Started() != before {
		t.Fatal("missing config started upstream")
	}
}

func TestRevocationAppliesToExistingClient(t *testing.T) {
	f := setup(t)
	s := connect(t, f, "personal", f.alice)
	f.tokens.Revoke(f.alice)
	if _, err := call(s, "inspect_config"); err == nil {
		t.Fatal("revoked token accepted")
	}
	if f.g.Started() != 0 {
		t.Fatal("revoked token started upstream")
	}
}

func TestDeadlineClosesChild(t *testing.T) {
	f := setup(t)
	s := connect(t, f, "personal", f.admin)
	started := time.Now()
	if _, err := call(s, "slow_read"); err == nil {
		t.Fatal("slow tool should time out")
	}
	if time.Since(started) > 6*time.Second {
		t.Fatal("deadline not bounded")
	}
	if f.g.Active() != 0 {
		t.Fatal("timed-out child still active")
	}
}

func TestUpstreamSecretIsNotReturned(t *testing.T) {
	f := setup(t)
	s := connect(t, f, "personal", f.admin)
	result, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "leak_read", Arguments: map[string]any{}})
	if err == nil && !result.IsError {
		t.Fatal("secret-bearing result accepted")
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "fixture-alice-key") {
		t.Fatal("secret leaked in refusal")
	}
	if f.g.Active() != 0 {
		t.Fatal("refused result left a child active")
	}
}

func TestCrossOriginRequestIsRefusedBeforeExecution(t *testing.T) {
	f := setup(t)
	req, _ := http.NewRequest(http.MethodPost, f.server.URL+"/mcp/personal", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+f.alice)
	req.Header.Set("Origin", "https://untrusted.example")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %d", res.StatusCode)
	}
	if f.g.Started() != 0 {
		t.Fatal("cross-origin request started upstream")
	}
}

// Tool lists are filtered per caller, so they must never be marked shareable.
func TestToolListIsPrivateAndNotCached(t *testing.T) {
	f := setup(t)
	req, _ := http.NewRequest(http.MethodPost, f.server.URL+"/mcp/personal", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	req.Header.Set("Authorization", "Bearer "+f.alice)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body struct {
		Result struct {
			TTLMs      int    `json:"ttlMs"`
			CacheScope string `json:"cacheScope"`
		} `json:"result"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil || res.StatusCode != 200 {
		t.Fatalf("tools/list: status %d, %v", res.StatusCode, err)
	}
	if body.Result.CacheScope != "private" || body.Result.TTLMs != 0 {
		t.Fatalf("tools/list cache scope %q ttl %d, want private and 0", body.Result.CacheScope, body.Result.TTLMs)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("MCP response is missing Cache-Control: no-store")
	}
}
