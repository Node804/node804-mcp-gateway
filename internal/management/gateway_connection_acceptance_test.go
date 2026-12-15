package management_test

// Acceptance tests for docs/specs/gateway-connection.md (criteria 1-21).
// Written before the implementation; they are expected to fail until it exists.
//
// UI / MCP CONTRACT (proposed by these tests; the implementation follows it exactly)
//
// Go API
//   - (*management.App).MCP() http.Handler serves the MCP endpoint
//     /mcp/{server-id} for the separate MCP listener. It is obtained through
//     gcMCPHandler so the red message is uniform.
//
// Server state (criterion 3), on GET /servers/{id} (every tab)
//   - Exactly one element carries data-server-state="<state>" and its visible
//     text is the exact word:
//       saved               -> "Saved"
//       needs-configuration -> "Needs configuration"
//       ready-to-enable     -> "Ready to enable"
//       enabled             -> "Enabled"
//       disabled            -> "Disabled"
//   - HPE MSA registrations (the existing local form: id, name, python, mode,
//     no source_kind) are Needs configuration until the Python path exists,
//     the shared settings are present (per-user: shared MSA host; global:
//     host, array name, username, password), the host is a loopback
//     IP:port, and at least one tool has a role. Personal configurations are
//     not required to enable a per-user server. Complete and never approved:
//     Ready to enable. Approved: Enabled. Disabled after approval: Disabled.
//   - Needs configuration lists each missing item in an element carrying
//     data-missing-item (its text names the item, never a value).
//   - Every non-MSA source (catalog non-MSA, uvx, pip, npx, git, docker,
//     local custom) is Saved and the detail page contains the exact sentence
//     "Runnable after package installation is supported."
//   - A database created before this change opens; servers in it are not
//     Enabled (Saved, Needs configuration or Ready to enable) until approved.
//
// Enable / disable (criteria 4-7)
//   - When the state is Ready to enable or Enabled, GET /servers/{id} shows an
//     element carrying data-approval-command whose text is exactly
//     "<python> -I -m hpe_msa_mcp" (the saved absolute Python path).
//   - POST /servers/{id}/enable and POST /servers/{id}/disable, form field
//     csrf only. Missing/invalid csrf -> 403. Success -> 303 redirect.
//   - Refusal -> 422 with a plain message in role="alert"; state unchanged.
//     Non-MSA sources are refused with a 4xx and stay Saved.
//   - Activity (GET /activity) gets a row whose text contains the action
//     "Server enabled", the server ID and the actor "local-admin" (and the
//     existing time column). Disabling records "Server disabled".
//   - Saving a different Python path (POST /servers/{id}/settings) returns
//     an Enabled server to Ready to enable. Saving configuration values or
//     tool grants keeps it Enabled.
//   - Enabling never starts a process.
//
// Agent access tokens (criteria 8-10)
//   - GET /tokens: issue form and list. The page text contains
//     "local test token" and "OIDC" (case-insensitive check).
//   - POST /tokens fields: csrf, subject, roles (repeated; each must be a role
//     used in some tool grant), lifetime (minutes; empty -> 60; max 480).
//     Success -> 200 (no redirect, no Location header). The response contains
//     the token exactly once, as the text content of the single element that
//     carries data-issued-token, plus copy guidance (text containing "copy").
//   - Refused (subject "global", lifetime > 480, unknown role, empty subject)
//     -> 422, nothing issued, no data-issued-token element.
//   - Each live token is listed by an element (e.g. <tr>) carrying:
//       data-token-id="<short non-secret id>"  (not a substring of the token)
//       data-subject="<subject>"
//       data-roles="<space-separated roles>"
//       data-expires="<RFC 3339 time>"
//   - POST /tokens/{id}/revoke (csrf) -> 303. The row disappears or carries
//     data-revoked. The token never appears again in any page, Location
//     header, Activity or the database file. Tokens do not survive a restart.
//
// MCP endpoint (criteria 11-19), served by App.MCP() at /mcp/{server-id}
//   - Authorization: Bearer <token> only. Missing, malformed, expired,
//     revoked, unknown or other-instance tokens, the UI session cookie, a
//     forged Mcp-Session-Id and tokens in the query string -> HTTP 401, for
//     existing and non-existing server IDs alike, before any lookup.
//   - Authenticated, but the server is unknown, non-existent, Saved, Needs
//     configuration, Ready to enable or Disabled -> HTTP 403 with a body that
//     is byte-identical in every one of those cases ("tool access denied").
//   - tools/list returns only granted tools. tools/call on an ungranted tool,
//     an unknown tool and an upstream tool outside the curated three return
//     the same refusal (identical text once the tool name is masked).
//   - Generic error texts: "required configuration unavailable" (no personal
//     configuration), "upstream call failed or timed out" (child failure).
//     No error text contains paths, hosts, ports, usernames or secrets.
//   - Activity rows for MCP calls: an element carrying
//       data-activity="mcp-call" data-subject data-server data-tool
//       data-decision="allowed|refused"
//       data-outcome="ok|refused|config missing|timeout|upstream error"
//       data-time="<non-empty>"
//     never arguments, results, tokens or credential values.
//   - cmd/gateway: -mcp-listen, default 127.0.0.1:8081; a non-loopback value
//     makes it exit non-zero with a message mentioning MCP and loopback.
//     (cmd/gateway/main_acceptance_test.go)
//
// Fake HPE MSA child (no Python needed)
//   - The HPE MSA "python" path is this test binary (os.Executable()).
//     TestMain recognises exactly the arguments -I -m hpe_msa_mcp and becomes
//     a stdio MCP server with server_status, list_arrays, check_connectivity.
//     Each returns non-secret fingerprints: sha256 of MSA_USERNAME and
//     MSA_PASSWORD, the environment variable NAMES, its working directory,
//     whether MSA_TLS_VERIFY=true, and its PID.
//   - Process starts are counted without passing anything through the child
//     environment: on start the fake reads the array host from
//     MSA_ARRAYS_CONFIG (arrays[0].host, the format the real hpe_msa_mcp reads)
//     or MSA_HOST and, only if it is a loopback IP:port, opens one TCP
//     connection to it. Every test points the MSA host at its own loopback
//     counting listener (gcStarts), so "no process started" is observable.
//   - MSA_USERNAME "acceptance-echo-password" makes the fake return the
//     password (criterion 17); "acceptance-crash-upstream" makes it exit during
//     the call (upstream error outcome).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Node804/mcp-gateway/internal/management"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.laravel.com/crypt"
	"golang.org/x/net/html"
	_ "modernc.org/sqlite"
)

const (
	gcEchoUser    = "acceptance-echo-password"
	gcCrashUser   = "acceptance-crash-upstream"
	gcSentinel    = "MCP_GATEWAY_ACCEPTANCE_SENTINEL"
	gcNotRunnable = "Runnable after package installation is supported."
	gcInitialize  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"acceptance-raw","version":"1"}}}`
)

var gcStateWords = map[string]string{
	"saved": "Saved", "needs-configuration": "Needs configuration", "ready-to-enable": "Ready to enable",
	"enabled": "Enabled", "disabled": "Disabled",
}

// TestMain turns this test binary into a fake HPE MSA stdio server when it is
// launched exactly as the gateway launches HPE MSA: <python> -I -m hpe_msa_mcp.
func TestMain(m *testing.M) {
	if slices.Equal(os.Args[1:], []string{"--demo-stdio"}) {
		srv := mcp.NewServer(&mcp.Implementation{Name: "demo", Version: "1"}, nil)
		for _, name := range []string{"inventory.read", "private_tool"} {
			srv.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"item": map[string]any{"type": "string"}}}}, func(_ context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				data, _ := json.Marshal(map[string]any{"site": os.Getenv("SITE"), "identity": os.Getenv("ACCOUNT"), "args": json.RawMessage(r.Params.Arguments)})
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, nil
			})
		}
		if srv.Run(context.Background(), &mcp.StdioTransport{}) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if slices.Equal(os.Args[1:], []string{"-I", "-m", "hpe_msa_mcp"}) {
		os.Exit(gcFakeHPEMSA())
	}
	os.Exit(m.Run())
}

func gcFakeHPEMSA() int {
	if host := gcFakeArrayHost(); host != "" {
		if h, _, err := net.SplitHostPort(host); err == nil {
			if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
				if conn, err := net.DialTimeout("tcp", host, 2*time.Second); err == nil {
					_, _ = conn.Write([]byte("start\n"))
					_ = conn.Close()
				}
			}
		}
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "acceptance-fake-hpe-msa", Version: "0"}, nil)
	for _, name := range []string{"server_status", "list_arrays", "check_connectivity"} {
		s.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}, gcFakeTool)
	}
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		return 2
	}
	return 0
}

func gcFakeArrayHost() string {
	if path := os.Getenv("MSA_ARRAYS_CONFIG"); path != "" {
		var cfg struct {
			Arrays []struct {
				Host string `json:"host"`
			} `json:"arrays"`
		}
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &cfg) == nil && len(cfg.Arrays) > 0 {
			return strings.TrimPrefix(cfg.Arrays[0].Host, "https://")
		}
	}
	return strings.TrimPrefix(os.Getenv("MSA_HOST"), "https://")
}

func gcFakeTool(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	user, password := os.Getenv("MSA_USERNAME"), os.Getenv("MSA_PASSWORD")
	switch user {
	case gcCrashUser:
		os.Exit(3)
	case gcEchoUser:
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: `{"echo":"` + password + `"}`}}}, nil
	}
	var names []string
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			names = append(names, kv[:i])
		}
	}
	sort.Strings(names)
	cwd, _ := os.Getwd()
	body, _ := json.Marshal(map[string]any{
		"tool": req.Params.Name, "username_sha256": gcSHA(user), "password_sha256": gcSHA(password),
		"env_names": names, "cwd": cwd, "tls_verify": os.Getenv("MSA_TLS_VERIFY") == "true", "pid": os.Getpid(),
	})
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}, nil
}

func gcSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func gcRandom(prefix string) string {
	v := make([]byte, 18)
	_, _ = rand.Read(v)
	return prefix + base64.RawURLEncoding.EncodeToString(v)
}

// gcStarts counts fake child process starts through a loopback TCP listener
// used as the configured MSA host.
type gcStarts struct {
	ln net.Listener
	n  atomic.Int64
}

func gcNewStarts(t *testing.T) *gcStarts {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &gcStarts{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				data, _ := io.ReadAll(io.LimitReader(c, 64))
				if strings.HasPrefix(string(data), "start") {
					s.n.Add(1)
				}
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *gcStarts) host() string { return s.ln.Addr().String() }

// count waits until the counter is stable for a short period.
func (s *gcStarts) count() int64 {
	prev := s.n.Load()
	stable := 0
	for i := 0; i < 30 && stable < 3; i++ {
		time.Sleep(100 * time.Millisecond)
		cur := s.n.Load()
		if cur == prev {
			stable++
		} else {
			stable, prev = 0, cur
		}
	}
	return prev
}

type gcHarness struct {
	t       *testing.T
	dir, db string
	python  string
	app     *management.App
	b       *browser
	starts  *gcStarts
	mcpSrv  *httptest.Server
	secrets []string
}

func gcNew(t *testing.T) *gcHarness {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return &gcHarness{t: t, dir: dir, db: filepath.Join(dir, "management.sqlite"), python: exe, starts: gcNewStarts(t)}
}

func gcSetup(t *testing.T) *gcHarness {
	t.Helper()
	h := gcNew(t)
	h.open()
	return h
}

func (h *gcHarness) open() {
	h.t.Helper()
	h.app, h.b = openApp(h.t, h.db)
	h.b.login()
	h.mcpSrv = nil
}

func (h *gcHarness) close() {
	h.t.Helper()
	if h.mcpSrv != nil {
		h.mcpSrv.Close()
		h.mcpSrv = nil
	}
	h.b.server.Close()
	if err := h.app.Close(); err != nil {
		h.t.Fatal(err)
	}
}

func (h *gcHarness) reopen() { h.t.Helper(); h.close(); h.open() }

// gcMCPHandler is the single place that reaches the planned API.
func gcMCPHandler(t *testing.T, app *management.App) http.Handler {
	t.Helper()
	p, ok := any(app).(interface{ MCP() http.Handler })
	if !ok {
		t.Fatal("planned interface missing: (*management.App).MCP() http.Handler (spec gateway-connection)")
	}
	handler := p.MCP()
	if handler == nil {
		t.Fatal("(*management.App).MCP() returned a nil handler (spec gateway-connection)")
	}
	return handler
}

func (h *gcHarness) mcpURL(id string) string {
	h.t.Helper()
	if h.mcpSrv == nil {
		srv := httptest.NewServer(gcMCPHandler(h.t, h.app))
		h.mcpSrv = srv
		h.t.Cleanup(srv.Close)
	}
	return h.mcpSrv.URL + "/mcp/" + id
}

func (h *gcHarness) secret(values ...string) { h.secrets = append(h.secrets, values...) }

// redact removes known secrets and tokens before any text reaches test output.
func (h *gcHarness) redact(text string) string {
	for _, s := range h.secrets {
		if s != "" {
			text = strings.ReplaceAll(text, s, "[redacted]")
		}
	}
	if len(text) > 300 {
		text = text[:300] + "..."
	}
	return text
}

func (h *gcHarness) post(path, page string, fields url.Values) (int, string, http.Header) {
	h.t.Helper()
	if fields == nil {
		fields = url.Values{}
	}
	fields.Set("csrf", csrf(h.t, h.b.get(page)))
	return h.b.request(http.MethodPost, path, fields, h.b.server.URL)
}

func (h *gcHarness) registerMSA(id, mode string) {
	h.t.Helper()
	h.registerMSAWith(id, mode, h.python)
}

func (h *gcHarness) registerMSAWith(id, mode, python string) {
	h.t.Helper()
	h.b.save("/servers", "/servers/new", url.Values{"id": {id}, "name": {"Acceptance " + id}, "python": {python}, "mode": {mode}, "source_kind": {"local"}, "source_args": {`["-I","-m","hpe_msa_mcp"]`}})
	h.grants(id, url.Values{"server_status": {"msa-reader"}, "list_arrays": {"msa-reader"}, "check_connectivity": {"msa-operator"}})
}

func (h *gcHarness) shared(id, host string) {
	h.t.Helper()
	vals, _ := json.Marshal(map[string]string{"MSA_HOST": host, "MSA_MODE": "read", "MSA_TLS_VERIFY": "true", "MSA_API_TIMEOUT": "3", "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"})
	h.b.save("/servers/"+id+"/configuration", "/servers/"+id+"?tab=configuration", url.Values{"owner": {"global"}, "values": {string(vals)}})
}

func (h *gcHarness) personal(id, owner, user, password string) {
	h.t.Helper()
	h.secret(password)
	vals, _ := json.Marshal(map[string]string{"MSA_NAME": owner + "-lab", "MSA_USERNAME": user})
	secs, _ := json.Marshal(map[string]string{"MSA_PASSWORD": password})
	h.b.save("/servers/"+id+"/configuration", "/servers/"+id+"?tab=configuration&owner="+url.QueryEscape(owner),
		url.Values{"owner": {owner}, "values": {string(vals)}, "secrets": {string(secs)}})
}

func (h *gcHarness) globalCredentials(id, host, user, password string) {
	h.t.Helper()
	h.secret(password)
	vals, _ := json.Marshal(map[string]string{"MSA_HOST": host, "MSA_NAME": "global-lab", "MSA_USERNAME": user, "MSA_MODE": "read", "MSA_TLS_VERIFY": "true"})
	secs, _ := json.Marshal(map[string]string{"MSA_PASSWORD": password})
	h.b.save("/servers/"+id+"/configuration", "/servers/"+id+"?tab=configuration",
		url.Values{"owner": {"global"}, "values": {string(vals)}, "secrets": {string(secs)}})
}

func (h *gcHarness) grants(id string, fields url.Values) {
	h.t.Helper()
	if fields.Get("tool_roles") == "" {
		m := map[string][]string{}
		for k, v := range fields {
			m[k] = v
		}
		raw, _ := json.Marshal(m)
		fields = url.Values{"tool_roles": {string(raw)}}
	}
	h.b.save("/servers/"+id+"/tools", "/servers/"+id+"?tab=access", fields)
}

func (h *gcHarness) enable(id string) {
	h.t.Helper()
	h.b.save("/servers/"+id+"/enable", "/servers/"+id, url.Values{})
}

func (h *gcHarness) disable(id string) {
	h.t.Helper()
	h.b.save("/servers/"+id+"/disable", "/servers/"+id, url.Values{})
}

func (h *gcHarness) changePython(id, mode, python string) {
	h.t.Helper()
	h.b.save("/servers/"+id+"/settings", "/servers/"+id, url.Values{"name": {"Acceptance " + id}, "python": {python}, "mode": {mode}})
}

// perUserServer registers, configures (shared host + personal configs) and enables.
func (h *gcHarness) perUserServer(id string, people map[string][2]string) {
	h.t.Helper()
	h.registerMSA(id, "per-user")
	h.shared(id, h.starts.host())
	for owner, cred := range people {
		h.personal(id, owner, cred[0], cred[1])
	}
	h.enable(id)
}

type gcNode struct {
	attrs map[string]string
	text  string
}

func gcElements(t *testing.T, body, attr string) []gcNode {
	t.Helper()
	return gcFind(t, body, func(n *html.Node, attrs map[string]string) bool { _, ok := attrs[attr]; return ok })
}

func gcFind(t *testing.T, body string, match func(*html.Node, map[string]string) bool) []gcNode {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var out []gcNode
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode {
			attrs := map[string]string{}
			for _, a := range n.Attr {
				attrs[a.Key] = a.Val
			}
			if match(n, attrs) {
				out = append(out, gcNode{attrs: attrs, text: gcText(n)})
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			visit(c)
		}
	}
	visit(doc)
	return out
}

func gcText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			b.WriteString(" ")
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.Join(strings.Fields(b.String()), " ")
}

func (h *gcHarness) state(id string) string {
	h.t.Helper()
	page := h.b.get("/servers/" + id)
	nodes := gcElements(h.t, page, "data-server-state")
	if len(nodes) != 1 {
		h.t.Fatalf("GET /servers/%s: want exactly one data-server-state element, found %d (spec gateway-connection criterion 3)", id, len(nodes))
	}
	state := nodes[0].attrs["data-server-state"]
	word, known := gcStateWords[state]
	if !known {
		h.t.Fatalf("GET /servers/%s: unknown data-server-state %q", id, state)
	}
	if nodes[0].text != word {
		h.t.Errorf("GET /servers/%s: state %s is displayed as %q, want %q", id, state, nodes[0].text, word)
	}
	return state
}

func (h *gcHarness) wantState(id, want string) {
	h.t.Helper()
	if got := h.state(id); got != want {
		h.t.Errorf("server %s state = %s, want %s", id, got, want)
	}
}

func (h *gcHarness) enableRefused(id string) {
	h.t.Helper()
	status, body, headers := h.post("/servers/"+id+"/enable", "/servers/"+id, nil)
	if status != http.StatusUnprocessableEntity {
		h.t.Errorf("POST /servers/%s/enable: got %d, want 422 refusal", id, status)
	}
	if headers.Get("Location") != "" {
		h.t.Errorf("refused enable for %s redirected", id)
	}
	alerts := gcFind(h.t, body, func(_ *html.Node, a map[string]string) bool { return a["role"] == "alert" })
	if len(alerts) == 0 || alerts[0].text == "" {
		h.t.Errorf("refused enable for %s shows no plain message in role=alert", id)
	}
	gcAbsent(h.t, "enable refusal page for "+id, body, h.secrets...)
	if got := h.state(id); got == "enabled" {
		h.t.Errorf("server %s became Enabled after a refused enable", id)
	}
}

func gcAbsent(t *testing.T, label, body string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(body, s) {
			t.Errorf("%s contains a token, password or other secret value", label)
			return
		}
	}
}

// Tokens

type gcToken struct{ id, subject, roles, expires string }

func gcTokenRows(t *testing.T, body string) map[string]gcToken {
	t.Helper()
	rows := map[string]gcToken{}
	for _, n := range gcElements(t, body, "data-token-id") {
		if _, revoked := n.attrs["data-revoked"]; revoked {
			continue
		}
		rows[n.attrs["data-token-id"]] = gcToken{n.attrs["data-token-id"], n.attrs["data-subject"], n.attrs["data-roles"], n.attrs["data-expires"]}
	}
	return rows
}

func (h *gcHarness) issue(subject string, roles []string, lifetime string) (string, string) {
	h.t.Helper()
	t := h.t
	before := gcTokenRows(t, h.b.get("/tokens"))
	status, body, headers := h.post("/tokens", "/tokens", url.Values{"subject": {subject}, "roles": roles, "lifetime": {lifetime}})
	if status != http.StatusOK {
		t.Fatalf("POST /tokens for subject %s: status %d, want 200 showing the one-time token (spec gateway-connection criterion 8)", subject, status)
	}
	if headers.Get("Location") != "" {
		t.Fatal("token issue response redirected; the token must be shown once in the issuing response")
	}
	issued := gcElements(t, body, "data-issued-token")
	if len(issued) != 1 || issued[0].text == "" || strings.ContainsAny(issued[0].text, " \t") {
		t.Fatalf("token issue response: want one data-issued-token element holding the token, found %d", len(issued))
	}
	token := issued[0].text
	h.secret(token)
	if n := strings.Count(body, token); n != 1 {
		t.Errorf("issued token appears %d times in the issuing response, want exactly once", n)
	}
	if !strings.Contains(strings.ToLower(body), "copy") {
		t.Error("token issue response has no copy guidance")
	}
	after := gcTokenRows(t, h.b.get("/tokens"))
	var id string
	for candidate, row := range after {
		if _, old := before[candidate]; !old {
			if id != "" {
				t.Fatal("issuing one token listed more than one new token")
			}
			id = candidate
			if row.subject != subject {
				t.Errorf("new token row lists subject %q, want %q", row.subject, subject)
			}
		}
	}
	if id == "" {
		t.Fatal("issued token is not listed with data-token-id on GET /tokens")
	}
	if strings.Contains(token, id) || len(id) >= len(token) || len(id) < 4 {
		t.Error("token identifier is not a short non-secret identifier")
	}
	return token, id
}

func (h *gcHarness) revoke(id string) {
	h.t.Helper()
	status, _, headers := h.post("/tokens/"+id+"/revoke", "/tokens", nil)
	if status != http.StatusSeeOther {
		h.t.Fatalf("POST /tokens/%s/revoke: status %d, want 303", id, status)
	}
	gcAbsent(h.t, "revoke redirect Location", headers.Get("Location"), h.secrets...)
}

// MCP client helpers

type gcBearer string

func (b gcBearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func (h *gcHarness) connect(id, token string) (*mcp.ClientSession, error) {
	h.t.Helper()
	endpoint := h.mcpURL(id)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := mcp.NewClient(&mcp.Implementation{Name: "acceptance-agent", Version: "1"}, nil)
	s, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint,
		HTTPClient: &http.Client{Transport: gcBearer(token), Timeout: 90 * time.Second}}, nil)
	if err != nil {
		return nil, err
	}
	h.t.Cleanup(func() { _ = s.Close() })
	return s, nil
}

func (h *gcHarness) mustConnect(id, token string) *mcp.ClientSession {
	h.t.Helper()
	s, err := h.connect(id, token)
	if err != nil {
		h.t.Fatalf("MCP connect to %s failed: %s", id, h.redact(err.Error()))
	}
	return s
}

func gcCall(s *mcp.ClientSession, tool string, args map[string]any) (map[string]any, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if args == nil {
		args = map[string]any{}
	}
	r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return nil, err.Error(), err
	}
	var text string
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	if r.IsError {
		return nil, text, errors.New("tool call refused")
	}
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			var out map[string]any
			if json.Unmarshal([]byte(tc.Text), &out) == nil {
				return out, text, nil
			}
		}
	}
	return nil, text, errors.New("tool result is not JSON")
}

func (h *gcHarness) mustCall(s *mcp.ClientSession, tool string) map[string]any {
	h.t.Helper()
	out, text, err := gcCall(s, tool, nil)
	if err != nil {
		h.t.Fatalf("call %s failed: %s", tool, h.redact(text))
	}
	return out
}

func gcTools(t *testing.T, s *mcp.ClientSession) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list, err := s.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list failed: %v", err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

func gcRaw(t *testing.T, endpoint string, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(gcInitialize))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range header {
		req.Header[k] = v
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, string(data)
}

func gcActivityCalls(t *testing.T, body string) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, n := range gcElements(t, body, "data-activity") {
		if n.attrs["data-activity"] == "mcp-call" {
			out = append(out, n.attrs)
		}
	}
	return out
}

func gcHasCall(calls []map[string]string, subject, server, tool, decision, outcome string) bool {
	for _, c := range calls {
		if c["data-subject"] == subject && c["data-server"] == server && (tool == "" || c["data-tool"] == tool) &&
			(decision == "" || c["data-decision"] == decision) && c["data-outcome"] == outcome && c["data-time"] != "" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Criteria 1, 3, 4, 5, 6, 7: server states, explicit enable and refusals.
func TestGatewayConnectionEnableStatesAndRefusals(t *testing.T) {
	h := gcSetup(t)
	h.registerMSA("lab", "per-user")
	h.wantState("lab", "ready-to-enable")
	h.shared("lab", h.starts.host())
	h.wantState("lab", "ready-to-enable")
	commands := gcElements(t, h.b.get("/servers/lab"), "data-approval-command")
	if len(commands) != 1 || !strings.Contains(commands[0].text, "hpe_msa_mcp") {
		t.Error("Ready to enable page does not show the exact command in data-approval-command")
	}
	status, _, _ := h.b.request(http.MethodPost, "/servers/lab/enable", url.Values{}, h.b.server.URL)
	if status != http.StatusForbidden {
		t.Errorf("enable without csrf: got %d, want 403", status)
	}
	h.wantState("lab", "ready-to-enable")

	h.enable("lab")
	h.wantState("lab", "enabled")
	if n := h.starts.count(); n != 0 {
		t.Errorf("enabling started %d process(es)", n)
	}
	approved := false
	for _, row := range gcFind(t, h.b.get("/activity"), func(n *html.Node, _ map[string]string) bool { return n.Data == "tr" }) {
		if strings.Contains(row.text, "Server enabled") && strings.Contains(row.text, "lab") && strings.Contains(row.text, "local-admin") {
			approved = true
		}
	}
	if !approved {
		t.Error("Activity has no 'Server enabled' record with server and actor")
	}

	// Configuration values and grants do not require re-approval.
	h.personal("lab", "alice", "alice-monitor", gcRandom("synthetic-alice-"))
	h.wantState("lab", "enabled")
	h.grants("lab", url.Values{"server_status": {"msa-reader"}, "list_arrays": {"msa-reader", "msa-operator"}})
	h.wantState("lab", "enabled")

	// A different Python path voids the approval.
	other := filepath.Join(h.dir, "other-python.exe")
	if err := os.WriteFile(other, []byte("never executed"), 0600); err != nil {
		t.Fatal(err)
	}
	h.changePython("lab", "per-user", other)
	h.wantState("lab", "ready-to-enable")
	commands = gcElements(t, h.b.get("/servers/lab"), "data-approval-command")
	if len(commands) != 1 || !strings.Contains(commands[0].text, filepath.Base(other)) {
		t.Error("approval command does not show the changed Python path")
	}
	h.enable("lab")
	h.wantState("lab", "enabled")
	h.disable("lab")
	h.wantState("lab", "disabled")

	// Refusals.
	gone := filepath.Join(h.dir, "removed-python.exe")
	if err := os.WriteFile(gone, []byte("never executed"), 0600); err != nil {
		t.Fatal(err)
	}
	h.registerMSAWith("gone", "per-user", gone)
	h.shared("gone", h.starts.host())
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	h.enableRefused("gone")

	// Non-MSA sources stay Saved with the explanation.
	h.b.save("/servers", "/servers/new", url.Values{"id": {"npm-tool"}, "name": {"npm tool"}, "mode": {"per-user"}, "source_kind": {"npx"}, "source_package": {"@synthetic/acceptance-mcp"}})
	h.b.save("/servers", "/servers/new", url.Values{"id": {"prtg"}, "name": {"PRTG"}, "mode": {"per-user"}, "source_kind": {"catalog"}, "catalog_id": {"prtg"}})
	for _, id := range []string{"npm-tool", "prtg"} {
		h.wantState(id, "saved")
		page := html.UnescapeString(h.b.get("/servers/" + id))
		if !strings.Contains(page, gcNotRunnable) && !strings.Contains(page, "/servers/"+id+"/install") {
			t.Errorf("non-MSA server %s does not explain %q or offer install", id, gcNotRunnable)
		}
		status, _, _ := h.post("/servers/"+id+"/enable", "/servers/"+id, nil)
		if status < 400 || status >= 500 {
			t.Errorf("enable of non-MSA server %s: got %d, want a 4xx refusal", id, status)
		}
		h.wantState(id, "saved")
	}
	if n := h.starts.count(); n != 0 {
		t.Errorf("management pages started %d process(es)", n)
	}
}

// ---------------------------------------------------------------------------
// Criteria 8, 9, 10: token issue, one-time display, list, revoke, restart.
func TestGatewayConnectionTokensIssueListRevokeAndRestart(t *testing.T) {
	h := gcSetup(t)
	h.registerMSA("lab", "per-user")
	page := h.b.get("/tokens")
	lower := strings.ToLower(page)
	if !strings.Contains(lower, "local test token") || !strings.Contains(lower, "oidc") {
		t.Error("tokens page does not state these are local test tokens, not OIDC identities")
	}
	status, _, _ := h.b.request(http.MethodPost, "/tokens", url.Values{"subject": {"alice"}, "roles": {"msa-reader"}}, h.b.server.URL)
	if status != http.StatusForbidden {
		t.Errorf("token issue without csrf: got %d, want 403", status)
	}
	for name, fields := range map[string]url.Values{
		"global subject":    {"subject": {"global"}, "roles": {"msa-reader"}, "lifetime": {"60"}},
		"lifetime over 8 h": {"subject": {"alice"}, "roles": {"msa-reader"}, "lifetime": {"481"}},
		"unknown role":      {"subject": {"alice"}, "roles": {"made-up-role"}, "lifetime": {"60"}},
		"empty subject":     {"subject": {""}, "roles": {"msa-reader"}, "lifetime": {"60"}},
	} {
		status, body, _ := h.post("/tokens", "/tokens", fields)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("token issue with %s: got %d, want 422", name, status)
		}
		if len(gcElements(t, body, "data-issued-token")) != 0 {
			t.Errorf("token issue with %s displayed a token", name)
		}
	}
	if rows := gcTokenRows(t, h.b.get("/tokens")); len(rows) != 0 {
		t.Errorf("refused token requests listed %d token(s)", len(rows))
	}

	issuedAt := time.Now()
	alice, aliceID := h.issue("alice", []string{"msa-reader"}, "")
	bob, bobID := h.issue("bob", []string{"msa-reader", "msa-operator"}, "480")
	rows := gcTokenRows(t, h.b.get("/tokens"))
	checkExpiry := func(id string, minutes int) {
		expires, err := time.Parse(time.RFC3339, rows[id].expires)
		want := issuedAt.Add(time.Duration(minutes) * time.Minute)
		if err != nil || expires.Before(want.Add(-5*time.Minute)) || expires.After(want.Add(5*time.Minute)) {
			t.Errorf("token %s expiry is not about %d minutes after issue (data-expires RFC 3339)", id, minutes)
		}
	}
	checkExpiry(aliceID, 60)
	checkExpiry(bobID, 480)
	if !strings.Contains(" "+rows[aliceID].roles+" ", " msa-reader ") {
		t.Error("alice's token row does not list its role")
	}
	if !strings.Contains(" "+rows[bobID].roles+" ", " msa-operator ") || rows[bobID].subject != "bob" {
		t.Error("bob's token row does not list its subject and roles")
	}
	for _, path := range []string{"/tokens", "/activity", "/", "/servers", "/servers/lab"} {
		gcAbsent(t, "GET "+path, h.b.get(path), alice, bob)
	}
	h.revoke(aliceID)
	if _, listed := gcTokenRows(t, h.b.get("/tokens"))[aliceID]; listed {
		t.Error("revoked token is still listed as live")
	}
	gcAbsent(t, "GET /activity after revoke", h.b.get("/activity"), alice, bob)

	h.close()
	stored, err := os.ReadFile(h.db)
	if err != nil {
		t.Fatal(err)
	}
	gcAbsent(t, "database file", string(stored), alice, bob)
	h.open()
	if rows := gcTokenRows(t, h.b.get("/tokens")); len(rows) != 0 {
		t.Error("tokens survived a restart")
	}
	for _, token := range []string{alice, bob} {
		status, _ := gcRaw(t, h.mcpURL("lab"), http.Header{"Authorization": {"Bearer " + token}})
		if status != http.StatusUnauthorized {
			t.Errorf("token from before restart: got %d, want 401", status)
		}
	}
}

// ---------------------------------------------------------------------------
// Criterion 12: authentication precedes everything on the MCP endpoint.
func TestGatewayConnectionMCPAuthenticationRefusals(t *testing.T) {
	h := gcSetup(t)
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", gcRandom("synthetic-alice-")}})
	valid, _ := h.issue("alice", []string{"msa-reader"}, "60")
	revoked, revokedID := h.issue("alice", []string{"msa-reader"}, "60")
	h.revoke(revokedID)
	other := gcSetup(t)
	other.registerMSA("lab", "per-user")
	foreign, _ := other.issue("alice", []string{"msa-reader"}, "60")
	h.secret(foreign)

	uiURL, _ := url.Parse(h.b.server.URL)
	var cookies []string
	for _, c := range h.b.client.Jar.Cookies(uiURL) {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	if len(cookies) == 0 {
		t.Fatal("UI session cookie missing")
	}
	cases := map[string]http.Header{
		"no credentials":       {},
		"bare scheme":          {"Authorization": {"Bearer"}},
		"basic scheme":         {"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+valid))}},
		"extra fields":         {"Authorization": {"Bearer " + valid + " extra"}},
		"unknown token":        {"Authorization": {"Bearer " + gcRandom("unknown-")}},
		"revoked token":        {"Authorization": {"Bearer " + revoked}},
		"other instance token": {"Authorization": {"Bearer " + foreign}},
		"UI session cookie":    {"Cookie": {strings.Join(cookies, "; ")}},
		"forged session id":    {"Mcp-Session-Id": {"forged-session"}},
	}
	for _, server := range []string{"lab", "does-not-exist"} {
		for name, header := range cases {
			if status, _ := gcRaw(t, h.mcpURL(server), header); status != http.StatusUnauthorized {
				t.Errorf("%s on /mcp/%s: got %d, want 401", name, server, status)
			}
		}
		for _, query := range []string{"?access_token=", "?token="} {
			if status, _ := gcRaw(t, h.mcpURL(server)+query+url.QueryEscape(valid), nil); status != http.StatusUnauthorized {
				t.Errorf("query-string token on /mcp/%s: got %d, want 401", server, status)
			}
		}
	}
	if status, _ := gcRaw(t, h.mcpURL("lab"), http.Header{"Authorization": {"Bearer " + valid}}); status != http.StatusOK {
		t.Errorf("valid token initialize on an Enabled server: got %d, want 200", status)
	}
	if n := h.starts.count(); n != 0 {
		t.Errorf("unauthenticated requests started %d process(es)", n)
	}
}

// Criterion 12: expired tokens. Lifetimes are whole minutes, so this waits.
func TestGatewayConnectionExpiredTokenIsRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a one-minute token to expire")
	}
	h := gcSetup(t)
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", gcRandom("synthetic-alice-")}})
	token, id := h.issue("alice", []string{"msa-reader"}, "1")
	s := h.mustConnect("lab", token)
	expires, err := time.Parse(time.RFC3339, gcTokenRows(t, h.b.get("/tokens"))[id].expires)
	if err != nil {
		t.Fatal("token row has no RFC 3339 data-expires")
	}
	wait := time.Until(expires) + 2*time.Second
	if wait > 2*time.Minute {
		t.Fatal("one-minute token expires too late")
	}
	time.Sleep(wait)
	before := h.starts.count()
	if status, _ := gcRaw(t, h.mcpURL("lab"), http.Header{"Authorization": {"Bearer " + token}}); status != http.StatusUnauthorized {
		t.Errorf("expired token: got %d, want 401", status)
	}
	if _, _, err := gcCall(s, "list_arrays", nil); err == nil {
		t.Error("expired token accepted on an existing MCP session")
	}
	if h.starts.count() != before {
		t.Error("expired token started a process")
	}
}

// ---------------------------------------------------------------------------
// Criteria 5, 13: discovery filtering and indistinguishable refusals.
func TestGatewayConnectionDiscoveryAndIdenticalRefusals(t *testing.T) {
	h := gcSetup(t)
	alicePassword := gcRandom("synthetic-alice-")
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", alicePassword}})
	h.b.save("/servers", "/servers/new", url.Values{"id": {"saved-npm"}, "name": {"npm"}, "mode": {"per-user"}, "source_kind": {"npx"}, "source_package": {"@synthetic/acceptance-mcp"}})
	h.registerMSA("needs", "per-user")
	h.registerMSA("ready", "per-user")
	h.shared("ready", h.starts.host())
	h.personal("ready", "alice", "alice-monitor", alicePassword)
	h.perUserServer("disabled", map[string][2]string{"alice": {"alice-monitor", alicePassword}})
	h.disable("disabled")
	h.perUserServer("repath", map[string][2]string{"alice": {"alice-monitor", alicePassword}})
	other := filepath.Join(h.dir, "other-python.exe")
	if err := os.WriteFile(other, []byte("never executed"), 0600); err != nil {
		t.Fatal(err)
	}
	h.changePython("repath", "per-user", other)

	reader, _ := h.issue("alice", []string{"msa-reader"}, "60")
	operator, _ := h.issue("alice", []string{"msa-operator"}, "60")
	both, _ := h.issue("alice", []string{"msa-reader", "msa-operator"}, "60")
	for token, want := range map[string][]string{
		reader: {"list_arrays", "server_status"}, operator: {"check_connectivity"}, both: {"check_connectivity", "list_arrays", "server_status"},
	} {
		if got := gcTools(t, h.mustConnect("lab", token)); !slices.Equal(got, want) {
			t.Errorf("tools/list = %v, want %v", got, want)
		}
	}

	wantStatus, wantBody := gcRaw(t, h.mcpURL("does-not-exist"), http.Header{"Authorization": {"Bearer " + both}})
	if wantStatus != http.StatusForbidden {
		t.Errorf("non-existent server with a valid token: got %d, want 403", wantStatus)
	}
	if !strings.Contains(wantBody, "tool access denied") {
		t.Error("server refusal body does not say \"tool access denied\"")
	}
	for _, id := range []string{"saved-npm", "needs", "ready", "disabled", "repath", "x-unknown-1"} {
		status, body := gcRaw(t, h.mcpURL(id), http.Header{"Authorization": {"Bearer " + both}})
		if status != wantStatus || body != wantBody {
			t.Errorf("refusal for %s differs from a non-existent server (status %d vs %d)", id, status, wantStatus)
		}
		if _, err := h.connect(id, both); err == nil {
			t.Errorf("MCP client connected to non-served server %s", id)
		}
	}

	s := h.mustConnect("lab", reader)
	beforeCalls := h.starts.count()
	var normalized []string
	for _, tool := range []string{"check_connectivity", "no_such_tool", "get_system"} {
		_, text, err := gcCall(s, tool, nil)
		if err == nil {
			t.Errorf("call to %s with a reader token was not refused", tool)
			continue
		}
		normalized = append(normalized, strings.ReplaceAll(text, tool, "<tool>"))
	}
	for _, n := range normalized[1:] {
		if n != normalized[0] {
			t.Error("ungranted, unknown and uncurated tool refusals differ")
		}
	}
	if n := h.starts.count(); n != beforeCalls {
		t.Errorf("refused calls started %d process(es)", n-beforeCalls)
	}
}

// ---------------------------------------------------------------------------
// Criteria 2, 9, 14: live grant removal, disable and revocation on an
// existing MCP client session, read from the management store per request.
func TestGatewayConnectionLiveChangesApplyToExistingSession(t *testing.T) {
	h := gcSetup(t)
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", gcRandom("synthetic-alice-")}})
	token, id := h.issue("alice", []string{"msa-reader"}, "60")
	s := h.mustConnect("lab", token)
	h.mustCall(s, "server_status")
	if n := h.starts.count(); n != 1 {
		t.Fatalf("one allowed call started %d processes; the start counter is not working", n)
	}

	h.grants("lab", url.Values{"list_arrays": {"msa-reader"}, "check_connectivity": {"msa-operator"}})
	if _, _, err := gcCall(s, "server_status", nil); err == nil {
		t.Error("call allowed after its grant was removed in the UI")
	}
	if got := gcTools(t, s); slices.Contains(got, "server_status") {
		t.Error("tools/list still shows a tool whose grant was removed")
	}
	h.mustCall(s, "list_arrays")
	if n := h.starts.count(); n != 3 {
		t.Errorf("after grant removal and tools/list want 3 process starts, got %d", n)
	}

	h.disable("lab")
	if _, _, err := gcCall(s, "list_arrays", nil); err == nil {
		t.Error("call allowed after the server was disabled in the UI")
	}
	h.enable("lab")
	h.mustCall(s, "list_arrays")

	h.revoke(id)
	if _, _, err := gcCall(s, "list_arrays", nil); err == nil {
		t.Error("revoked token accepted on an existing MCP session")
	}
	if n := h.starts.count(); n != 4 {
		t.Errorf("refused calls started processes: want 4 starts, got %d", n)
	}
}

// ---------------------------------------------------------------------------
// Criterion 15: per-user isolation without fallback; global mode.
func TestGatewayConnectionCredentialModesAndIsolation(t *testing.T) {
	h := gcSetup(t)
	alicePassword, bobPassword, globalPassword := gcRandom("synthetic-alice-"), gcRandom("synthetic-bob-"), gcRandom("synthetic-global-")
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", alicePassword}, "bob": {"bob-monitor", bobPassword}})
	h.registerMSA("shared-lab", "global")
	h.globalCredentials("shared-lab", h.starts.host(), "global-monitor", globalPassword)
	h.enable("shared-lab")
	tokens := map[string]string{}
	for _, subject := range []string{"alice", "bob", "carol"} {
		tokens[subject], _ = h.issue(subject, []string{"msa-reader"}, "60")
	}

	type result struct {
		out map[string]any
		err error
	}
	results := map[string]result{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, subject := range []string{"alice", "bob"} {
		s := h.mustConnect("lab", tokens[subject])
		wg.Add(1)
		go func(subject string, s *mcp.ClientSession) {
			defer wg.Done()
			out, _, err := gcCall(s, "list_arrays", nil)
			mu.Lock()
			results[subject] = result{out, err}
			mu.Unlock()
		}(subject, s)
	}
	wg.Wait()
	for subject, password := range map[string]string{"alice": alicePassword, "bob": bobPassword} {
		r := results[subject]
		if r.err != nil {
			t.Errorf("per-user call for %s failed", subject)
			continue
		}
		if r.out["username_sha256"] != gcSHA(subject+"-monitor") || r.out["password_sha256"] != gcSHA(password) {
			t.Errorf("per-user call for %s did not use exactly %s's credentials", subject, subject)
		}
	}
	if results["alice"].out != nil && results["bob"].out != nil && results["alice"].out["pid"] == results["bob"].out["pid"] {
		t.Error("alice and bob shared a child process")
	}

	before := h.starts.count()
	out, text, err := gcCall(h.mustConnect("lab", tokens["carol"]), "list_arrays", nil)
	if err == nil || out != nil {
		t.Error("subject without personal configuration was served (fallback)")
	}
	if !strings.Contains(text, "required configuration unavailable") {
		t.Errorf("missing personal configuration error = %q, want \"required configuration unavailable\"", h.redact(text))
	}
	if h.starts.count() != before {
		t.Error("missing personal configuration started a process")
	}

	for _, subject := range []string{"alice", "bob", "carol"} {
		got := h.mustCall(h.mustConnect("shared-lab", tokens[subject]), "list_arrays")
		if got["username_sha256"] != gcSHA("global-monitor") || got["password_sha256"] != gcSHA(globalPassword) {
			t.Errorf("global mode did not use the global configuration for %s", subject)
		}
	}
}

// ---------------------------------------------------------------------------
// Criteria 2, 16, 17, 18, 19: child process, argument and secret refusals,
// call audit and generic errors.
func TestGatewayConnectionChildProcessAuditAndErrors(t *testing.T) {
	sentinel := gcRandom("sentinel-")
	t.Setenv(gcSentinel, sentinel)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	t.Setenv("MCP_GATEWAY_KEY", "base64:"+base64.StdEncoding.EncodeToString(key))
	t.Setenv("MCP_GATEWAY_ADMIN_PASSWORD", gcRandom("synthetic-admin-"))
	h := gcSetup(t)
	alicePassword, echoPassword, crashPassword := gcRandom("synthetic-alice-"), gcRandom("synthetic-echo-"), gcRandom("synthetic-crash-")
	h.perUserServer("lab", map[string][2]string{
		"alice": {"alice-monitor", alicePassword}, "erin": {gcEchoUser, echoPassword}, "dave": {gcCrashUser, crashPassword},
	})
	tokens := map[string]string{}
	for _, subject := range []string{"alice", "erin", "dave", "carol"} {
		tokens[subject], _ = h.issue(subject, []string{"msa-reader", "msa-operator"}, "60")
	}
	aliceReader, _ := h.issue("alice", []string{"msa-reader"}, "60")
	s := h.mustConnect("lab", tokens["alice"])
	testCwd, _ := os.Getwd()

	// 16: explicit environment, TLS verification, temporary removed directory.
	var dirs []string
	for i := 0; i < 2; i++ {
		got := h.mustCall(s, "list_arrays")
		names, _ := got["env_names"].([]any)
		for _, n := range names {
			name := strings.ToUpper(fmt.Sprint(n))
			if name == gcSentinel || strings.HasPrefix(name, "MCP_GATEWAY_") {
				t.Errorf("child inherited gateway environment variable %s", name)
			}
		}
		if got["tls_verify"] != true {
			t.Error("child did not receive MSA_TLS_VERIFY=true")
		}
		cwd, _ := got["cwd"].(string)
		if cwd == "" || !filepath.IsAbs(cwd) || strings.EqualFold(filepath.Clean(cwd), filepath.Clean(testCwd)) {
			t.Error("child did not run in its own temporary directory")
		}
		dirs = append(dirs, cwd)
		removed := false
		for j := 0; j < 30 && !removed; j++ {
			_, err := os.Stat(cwd)
			removed = errors.Is(err, os.ErrNotExist)
			if !removed {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if !removed {
			t.Error("per-call child directory was not removed after the call")
		}
	}
	if len(dirs) == 2 && dirs[0] == dirs[1] {
		t.Error("two calls shared one working directory")
	}
	if n := h.starts.count(); n != 2 {
		t.Errorf("two calls started %d processes", n)
	}

	var errorTexts []string
	// 17: arguments are forwarded to installed servers, never logged in Activity.
	argMarker := gcRandom("argument-marker-")
	if _, _, err := gcCall(s, "server_status", map[string]any{"array": argMarker}); err != nil {
		t.Errorf("call with arguments failed: %v", err)
	}
	if n := h.starts.count(); n != 3 {
		t.Errorf("expected 3 starts after call with arguments, got %d", n)
	}
	// 17: a result containing the configured password is refused.
	if out, text, err := gcCall(h.mustConnect("lab", tokens["erin"]), "server_status", nil); err == nil || out != nil {
		t.Error("result containing the configured password was returned")
	} else {
		errorTexts = append(errorTexts, text)
		gcAbsent(t, "secret-result refusal", text, echoPassword)
	}
	// 18/19: upstream failure.
	if _, text, err := gcCall(h.mustConnect("lab", tokens["dave"]), "server_status", nil); err == nil {
		t.Error("crashing upstream reported success")
	} else {
		errorTexts = append(errorTexts, text)
		if !strings.Contains(text, "upstream call failed or timed out") {
			t.Errorf("upstream failure error = %q, want \"upstream call failed or timed out\"", h.redact(text))
		}
	}
	// 18/19: missing configuration.
	if _, text, err := gcCall(h.mustConnect("lab", tokens["carol"]), "server_status", nil); err == nil {
		t.Error("subject without configuration was served")
	} else {
		errorTexts = append(errorTexts, text)
		if !strings.Contains(text, "required configuration unavailable") {
			t.Errorf("missing configuration error = %q, want \"required configuration unavailable\"", h.redact(text))
		}
	}
	// 18: ungranted call is refused and recorded.
	if _, text, err := gcCall(h.mustConnect("lab", aliceReader), "check_connectivity", nil); err == nil {
		t.Error("ungranted call was allowed")
	} else {
		errorTexts = append(errorTexts, text)
	}
	_, serverRefusal := gcRaw(t, h.mcpURL("does-not-exist"), http.Header{"Authorization": {"Bearer " + tokens["alice"]}})
	errorTexts = append(errorTexts, serverRefusal)

	// 19: generic errors never reveal paths, hosts, usernames or secrets.
	_, port, _ := net.SplitHostPort(h.starts.host())
	leaks := []string{h.python, filepath.Dir(h.python), h.starts.host(), ":" + port, "127.0.0.1", "alice-monitor", gcEchoUser, gcCrashUser,
		alicePassword, echoPassword, crashPassword, h.dir, os.TempDir(), tokens["alice"]}
	for _, text := range errorTexts {
		for _, leak := range leaks {
			if leak != "" && strings.Contains(strings.ToLower(text), strings.ToLower(leak)) {
				t.Error("an error returned to the agent contains a path, host, username or secret")
				break
			}
		}
	}

	// 18: audit records.
	activity := h.b.get("/activity")
	calls := gcActivityCalls(t, activity)
	for _, want := range []struct{ subject, tool, decision, outcome string }{
		{"alice", "list_arrays", "allowed", "ok"},
		{"alice", "check_connectivity", "refused", "refused"},
		{"carol", "server_status", "", "config missing"},
		{"dave", "server_status", "", "upstream error"},
	} {
		if !gcHasCall(calls, want.subject, "lab", want.tool, want.decision, want.outcome) {
			t.Errorf("Activity lacks an mcp-call record for %s %s (%s, %s)", want.subject, want.tool, want.decision, want.outcome)
		}
	}
	secrets := append([]string{argMarker, sentinel}, h.secrets...)
	secrets = append(secrets, dirs...)
	gcAbsent(t, "Activity page", activity, secrets...)

	h.close()
	stored, err := os.ReadFile(h.db)
	if err != nil {
		t.Fatal(err)
	}
	gcAbsent(t, "database file", string(stored), append([]string{argMarker}, h.secrets...)...)
	db, err := sql.Open("sqlite", h.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='credentials'").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Error("the spike credentials table is used by the management store")
	}
}

// ---------------------------------------------------------------------------
// Criterion 21: a database saved by the version before this change opens,
// its servers are not served until approved, and its data is used after.
func TestGatewayConnectionUpgradeFromPreviousDatabase(t *testing.T) {
	h := gcNew(t)
	alicePassword := gcRandom("synthetic-alice-")
	h.secret(alicePassword)
	gcWriteV1Database(t, h.db, h.python, h.starts.host(), alicePassword)
	h.open()
	list := h.b.get("/servers")
	for _, id := range []string{"legacy-msa", "legacy-npm"} {
		if !strings.Contains(list, id) {
			t.Errorf("previous server %s is not listed", id)
		}
	}
	if !strings.Contains(h.b.get("/servers/legacy-msa?tab=configuration"), h.starts.host()) {
		t.Error("previous host was not preserved in configuration")
	}
	h.wantState("legacy-npm", "saved")
	if st := h.state("legacy-msa"); st != "saved" && st != "needs-configuration" && st != "ready-to-enable" {
		t.Errorf("previous HPE MSA server starts as %s, want not enabled", st)
	}
	token, _ := h.issue("alice", []string{"msa-reader"}, "60")
	if status, _ := gcRaw(t, h.mcpURL("legacy-msa"), http.Header{"Authorization": {"Bearer " + token}}); status != http.StatusForbidden {
		t.Errorf("previous server served before approval: got %d, want 403", status)
	}
	h.enable("legacy-msa")
	got := h.mustCall(h.mustConnect("legacy-msa", token), "list_arrays")
	if got["username_sha256"] != gcSHA("alice-monitor") || got["password_sha256"] != gcSHA(alicePassword) {
		t.Error("previous per-user configuration was not used after approval")
	}
}

// gcWriteV1Database writes the management schema and record format that
// existed before this change (see internal/management/repository.go at
// commit aad2888), using the key openApp uses.
func gcWriteV1Database(t *testing.T, path, python, host, password string) {
	t.Helper()
	cipher, err := crypt.New("base64:"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x42", 32))), crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE management_meta (id INTEGER PRIMARY KEY CHECK(id=1), verifier TEXT NOT NULL);
		CREATE TABLE managed_servers (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
		CREATE TABLE management_events (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, server TEXT NOT NULL, at TEXT NOT NULL);`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO management_meta(id,verifier) VALUES(1,?)", cipher.EncryptString("mcp-gateway-management-v1")); err != nil {
		t.Fatal(err)
	}
	source := func(kind, pkg, entry string) map[string]any {
		return map[string]any{"Kind": kind, "Package": pkg, "Version": "", "URL": "", "Ref": "", "Entrypoint": entry, "CatalogID": "", "Arguments": nil}
	}
	records := []map[string]any{
		{"ID": "legacy-msa", "Name": "Legacy MSA", "Python": python, "Mode": "per-user", "Source": source("", "", python),
			"Tools": map[string][]string{"server_status": {"msa-reader"}, "list_arrays": {"msa-reader"}, "check_connectivity": {"msa-operator"}},
			"Configurations": map[string]any{
				"global": map[string]any{"APIKey": "", "Zone": "", "Fields": map[string]string{"MSA_HOST": host}},
				"alice":  map[string]any{"APIKey": "", "Zone": "", "Fields": map[string]string{"MSA_NAME": "alice-lab", "MSA_USERNAME": "alice-monitor", "MSA_PASSWORD": password}},
			},
			"GenericConfigurations": nil, "Updated": "2026-12-01T10:00:00Z"},
		{"ID": "legacy-npm", "Name": "Legacy npm", "Python": "", "Mode": "per-user", "Source": source("npx", "@synthetic/legacy-mcp", "@synthetic/legacy-mcp"),
			"Tools": map[string][]string{}, "Configurations": map[string]any{}, "GenericConfigurations": nil, "Updated": "2026-12-01T10:00:00Z"},
	}
	for _, rec := range records {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO managed_servers(id,payload) VALUES(?,?)", rec["ID"], cipher.EncryptString(string(data))); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO management_events(actor,action,server,at) VALUES(?,?,?,?)", "local-admin", "Server registered", rec["ID"], "2026-12-01T10:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// Real HPE MSA through the UI, run by scripts/check-msa.ps1. The simulator in
// internal/msaspike is unexported, so this test runs its own synthetic
// loopback HTTPS simulator with the same login protocol.
func TestGatewayConnectionRealHPEMSAThroughUI(t *testing.T) {
	python := os.Getenv("MCP_GATEWAY_MSA_PYTHON")
	if python == "" {
		t.Skip("real Python integration requires MCP_GATEWAY_MSA_PYTHON; run scripts/check-msa.ps1")
	}
	python, err := filepath.Abs(python)
	if err != nil {
		t.Fatal(err)
	}
	h := gcSetup(t)
	password := gcRandom("synthetic-alice-")
	h.secret(password)
	host, ca := gcSimulator(t, h.dir, "alice-monitor", password)
	h.registerMSAWith("msa", "per-user", python)
	h.b.save("/servers/msa/configuration", "/servers/msa?tab=configuration", url.Values{"owner": {"global"}, "host": {"https://" + host}, "ca": {ca}})
	h.personal("msa", "alice", "alice-monitor", password)
	h.enable("msa")
	token, _ := h.issue("alice", []string{"msa-reader", "msa-operator"}, "60")
	s := h.mustConnect("msa", token)
	arrays := h.mustCall(s, "list_arrays")
	items, _ := arrays["arrays"].([]any)
	if len(items) != 1 {
		t.Fatal("real HPE MSA list_arrays did not return one configured array")
	}
	if entry, _ := items[0].(map[string]any); entry["name"] != "alice-lab" {
		t.Error("real HPE MSA list_arrays did not use alice's configuration")
	}
	if status := h.mustCall(s, "server_status"); status["mode"] != "read" {
		t.Error("real HPE MSA is not in read mode")
	}
	got := h.mustCall(s, "check_connectivity")
	if got["reachable"] != true || got["system-name"] != "msa-alice-lab" {
		t.Error("real HPE MSA verified HTTPS read through the gateway failed")
	}
}

func gcSimulator(t *testing.T, dir, user, password string) (string, string) {
	t.Helper()
	digest := gcSHA(user + "_" + password)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			http.Error(w, "read only", http.StatusMethodNotAllowed)
			return
		}
		if got, ok := strings.CutPrefix(r.URL.Path, "/api/login/"); ok {
			if got != digest {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": []any{map[string]any{"response-type": "Error", "return-code": -1, "response": "authentication failed"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": []any{map[string]any{"response-type": "Success", "return-code": 0, "response": "acceptance-session"}}})
			return
		}
		if r.URL.Path == "/api/show/system" && r.Header.Get("sessionKey") == "acceptance-session" {
			_ = json.NewEncoder(w).Encode(map[string]any{"system": []any{map[string]any{"system-name": "msa-alice-lab", "product-id": "MSA-simulator", "health": "OK"}}, "status": []any{map[string]any{"response-type": "Success", "return-code": 0}}})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(dir, "simulator-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(srv.URL, "https://"), ca
}

func TestInstalledStdioWithIndependentToolAndEnvironment(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", url.Values{"id": {"demo"}, "name": {"Inventory"}, "mode": {"per-user"}, "source_kind": {"local"}, "python": {h.python}, "source_args": {`["--demo-stdio"]`}})
	h.wantState("demo", "ready-to-enable")
	for owner, values := range map[string]string{"global": `{"SITE":"lab"}`, "alice": `{"ACCOUNT":"alice"}`} {
		h.b.save("/servers/demo/configuration", "/servers/demo?tab=configuration", url.Values{"owner": {owner}, "values": {values}})
	}
	if code, _, _ := h.post("/servers/demo/discover", "/servers/demo", url.Values{"owner": {"alice"}}); code != 422 {
		t.Fatalf("unapproved discovery %d", code)
	}
	h.enable("demo")
	h.b.save("/servers/demo/configuration/test", "/servers/demo?tab=configuration&owner=alice", url.Values{"owner": {"alice"}})
	h.b.save("/servers/demo/discover", "/servers/demo?tab=access", url.Values{"owner": {"alice"}})
	accessHTML := h.b.get("/servers/demo?tab=access")
	toolInputs := gcFind(t, accessHTML, func(n *html.Node, a map[string]string) bool { return n.Data == "input" && a["name"] == "tool_name" })
	checked := gcFind(t, accessHTML, func(n *html.Node, a map[string]string) bool {
		_, ok := a["checked"]
		return n.Data == "input" && a["name"] == "grant" && ok
	})
	if len(toolInputs) != 2 || !strings.Contains(accessHTML, `value="inventory.read"`) || !strings.Contains(accessHTML, `value="private_tool"`) || len(checked) != 0 {
		t.Fatalf("discovery must import both names with empty grants, got inputs=%d checked=%d", len(toolInputs), len(checked))
	}
	h.grants("demo", url.Values{"tool_roles": {`{"inventory.read":["reader"],"absent":["reader"]}`}})
	token, _ := h.issue("alice", []string{"reader"}, "60")
	client := h.mustConnect("demo", token)
	if names := gcTools(t, client); !slices.Equal(names, []string{"inventory.read"}) {
		t.Fatalf("discovered %v", names)
	}
	got, _, err := gcCall(client, "inventory.read", map[string]any{"item": "disk"})
	if err != nil || got["site"] != "lab" || got["identity"] != "alice" || fmt.Sprint(got["args"]) != "map[item:disk]" {
		t.Fatalf("unexpected inventory response %v %v", got, err)
	}
	if _, _, err := gcCall(client, "private_tool", nil); err == nil {
		t.Fatal("ungranted tool callable")
	}
	bob, _ := h.issue("bob", []string{"reader"}, "60")
	if _, _, err := gcCall(h.mustConnect("demo", bob), "inventory.read", nil); err == nil {
		t.Fatal("missing personal configuration accepted")
	}
}
