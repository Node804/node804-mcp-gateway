package management_test

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// codexPeer drives the actual Codex app-server client over its local JSON RPC.
// Each peer has a private home and one ephemeral thread. No model turn is sent.
type codexPeer struct {
	t      *testing.T
	input  io.WriteCloser
	output *bufio.Scanner
	thread string
	seq    int
}

func startCodexPeer(t *testing.T, bin, endpoint, token string) *codexPeer {
	home := t.TempDir()
	config := fmt.Sprintf("model_provider='simulator'\nmodel='unused'\n[model_providers.simulator]\nname='local'\nbase_url='http://127.0.0.1:1/v1'\nwire_api='responses'\n[mcp_servers.gateway]\nurl=%s\nbearer_token_env_var='GATEWAY_TEST_TOKEN'\n", strconv.Quote(endpoint))
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	cmd := exec.CommandContext(ctx, bin, "app-server", "--stdio", "--disable", "plugins", "--disable", "apps")
	cmd.Dir = home
	cmd.Env = []string{"CODEX_HOME=" + home, "HOME=" + home, "USERPROFILE=" + home, "APPDATA=" + home, "LOCALAPPDATA=" + home, "TEMP=" + home, "TMP=" + home, "GATEWAY_TEST_TOKEN=" + token, "SystemRoot=" + os.Getenv("SystemRoot"), "PATH=" + filepath.Dir(bin), "GIT_ALLOW_PROTOCOL=file", "HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1,localhost"}
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cancel(); cmd.Wait() })
	p := &codexPeer{t: t, input: in, output: bufio.NewScanner(out)}
	p.output.Buffer(make([]byte, 65536), 4<<20)
	p.must("initialize", map[string]any{"clientInfo": map[string]string{"name": "gateway_test", "version": "1"}, "capabilities": map[string]bool{"experimentalApi": true}})
	fmt.Fprintln(in, `{"method":"initialized"}`)
	raw := p.must("thread/start", map[string]any{"ephemeral": true, "cwd": home, "sandbox": "read-only", "approvalPolicy": "never"})
	var opened struct{ Thread struct{ ID string } }
	if json.Unmarshal(raw, &opened) != nil || opened.Thread.ID == "" {
		t.Fatal("Codex did not open a thread")
	}
	p.thread = opened.Thread.ID
	return p
}
func (p *codexPeer) rpc(method string, params any) (json.RawMessage, bool) {
	p.t.Helper()
	p.seq++
	err := json.NewEncoder(p.input).Encode(map[string]any{"id": p.seq, "method": method, "params": params})
	if err != nil {
		p.t.Fatal(err)
	}
	for p.output.Scan() {
		var msg struct {
			ID     int
			Result json.RawMessage
			Error  *struct{ Code int }
		}
		if json.Unmarshal(p.output.Bytes(), &msg) == nil && msg.ID == p.seq {
			return msg.Result, msg.Error != nil
		}
	}
	p.t.Fatalf("Codex stopped before replying to %s", method)
	return nil, true
}
func (p *codexPeer) must(method string, params any) json.RawMessage {
	p.t.Helper()
	r, failed := p.rpc(method, params)
	if failed {
		p.t.Fatalf("Codex rejected %s", method)
	}
	return r
}
func (p *codexPeer) ticket(id int) (json.RawMessage, bool) {
	return p.rpc("mcpServer/tool/call", map[string]any{"threadId": p.thread, "server": "gateway", "tool": "get_ticket_by_id", "arguments": map[string]any{"ticket_id": id, "include_requested_items": false}})
}

func TestFreshserviceCodexClient(t *testing.T) {
	bin, server := os.Getenv("MCP_GATEWAY_CODEX_EXE"), os.Getenv("MCP_GATEWAY_FRESHSERVICE_EXE")
	if bin == "" && server == "" {
		t.Skip("set MCP_GATEWAY_CODEX_EXE and MCP_GATEWAY_FRESHSERVICE_EXE for the installed-client integration")
	}
	if !filepath.IsAbs(bin) || !filepath.IsAbs(server) {
		t.Fatal("both executable paths must be absolute")
	}
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{"id": {"freshservice"}, "name": {"Freshservice simulator"}, "mode": {"per-user"}, "source_kind": {"local"}, "python": {server}})
	runFreshserviceCalls(t, h, bin)
}

func runFreshserviceCalls(t *testing.T, h *gcHarness, bin string) {
	keys := map[string]string{"alice": gcRandom("test-"), "bob": gcRandom("test-")}
	var mu sync.Mutex
	var observed []string
	sim := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, password, ok := r.BasicAuth()
		owner := "unknown"
		for who, k := range keys {
			if key == k && password == "X" && ok {
				owner = who
			}
		}
		mu.Lock()
		observed = append(observed, owner+" "+r.Method+" "+r.URL.Path)
		mu.Unlock()
		if owner == "unknown" || r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/api/v2/tickets/") {
			http.Error(w, "refused", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ticket": map[string]string{"subject": "visible-to-" + owner}})
	}))
	defer sim.Close()
	ca := filepath.Join(h.dir, "freshservice-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	config := func(owner, field string, values map[string]string) {
		data, _ := json.Marshal(values)
		h.b.save("/servers/freshservice/configuration", "/servers/freshservice?tab=configuration", url.Values{"owner": {owner}, field: {string(data)}})
	}
	config("global", "values", map[string]string{"FRESHSERVICE_DOMAIN": strings.TrimPrefix(sim.URL, "https://"), "FRESHSERVICE_MODE": "read", "SSL_CERT_FILE": ca})
	for owner, key := range keys {
		h.secret(key)
		config(owner, "secrets", map[string]string{"FRESHSERVICE_APIKEY": key})
	}
	grant := func(roles ...string) {
		g, _ := json.Marshal(map[string][]string{"get_ticket_by_id": roles})
		h.grants("freshservice", url.Values{"tool_roles": {string(g)}})
	}
	grant("alice-read", "bob-read")
	h.enable("freshservice")
	peer := func(owner string) *codexPeer {
		token, _ := h.issue(owner, []string{owner + "-read"}, "60")
		return startCodexPeer(t, bin, h.mcpURL("freshservice"), token)
	}
	alice, bob := peer("alice"), peer("bob")
	call := func(p *codexPeer, owner string, id int) {
		r, failed := p.ticket(id)
		if failed || !strings.Contains(string(r), "visible-to-"+owner) {
			t.Fatalf("Codex did not return the simulator ticket for %s (RPC failure=%v)", owner, failed)
		}
	}
	call(alice, "alice", 101)
	call(bob, "bob", 102)
	grant("alice-read")
	r, failed := bob.ticket(103)
	if !failed && !strings.Contains(string(r), "tool access denied") {
		t.Fatal("Bob's existing client did not receive a refusal")
	}
	if !gcHasCall(gcActivityCalls(t, h.b.get("/activity")), "bob", "freshservice", "", "refused", "refused") {
		t.Fatal("missing gateway refusal for Bob")
	}
	call(alice, "alice", 104)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(observed, []string{"alice GET /api/v2/tickets/101", "bob GET /api/v2/tickets/102", "alice GET /api/v2/tickets/104"}) {
		t.Fatalf("unexpected simulator requests: %v", observed)
	}
}

func TestFreshserviceZeroConfigInstallAction(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{"id": {"freshservice"}, "name": {"Freshservice"}, "mode": {"per-user"}, "source_kind": {"catalog"}, "catalog_id": {"freshservice"}})
	page := "/servers/freshservice"
	if !strings.Contains(h.b.get(page), page+"/install") {
		t.Fatal("no install form on saved Freshservice registration")
	}
	h.wantState("freshservice", "saved")
	h.enableRefused("freshservice")
}
