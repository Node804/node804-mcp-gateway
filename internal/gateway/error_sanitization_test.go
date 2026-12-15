package gateway

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const reviewDiagnostic = "synthetic-host.invalid:9443 user=synthetic-admin path=C:/synthetic/private/config.json"

// Separate helper process: do not broaden the existing fixture's contract.
func TestReviewApplicationErrorFixture(t *testing.T) {
	if os.Getenv("MCP_SPIKE_FIXTURE") != "1" {
		return
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "review-error-fixture", Version: "1"}, nil)
	s.AddTool(&mcp.Tool{Name: "error_read", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{IsError: true,
				Content:           []mcp.Content{&mcp.TextContent{Text: reviewDiagnostic}},
				StructuredContent: map[string]any{"diagnostic": reviewDiagnostic}}, nil
		})
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestReviewFixApplicationErrorSanitizedAtMCPBoundary(t *testing.T) {
	base := setup(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	records := make(chan CallRecord, 2)
	g, err := New(Options{Store: base.store, Tokens: base.tokens, Timeout: 5 * time.Second,
		Servers: map[string]Registration{"personal": {Mode: PerUser, Command: exe,
			Args: []string{"-test.run=^TestReviewApplicationErrorFixture$"}, Environment: []string{"MCP_SPIKE_FIXTURE=1"},
			Tools: []Tool{{Name: "error_read", Roles: []string{"reader"}}}}},
		Audit: func(r CallRecord) { records <- r }})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{g: g, server: httptest.NewServer(g)}
	t.Cleanup(f.server.Close)
	s := connect(t, f, "personal", base.alice)
	result, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "error_read", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("expected generic MCP tool error, got protocol failure: %v", err)
	}
	if !result.IsError || len(result.Content) != 1 {
		t.Error("upstream application error must become one generic MCP error")
	} else if text, ok := result.Content[0].(*mcp.TextContent); !ok || text.Text != "upstream call failed or timed out" {
		t.Error("upstream diagnostic content was not replaced with the generic failure")
	}
	if result.StructuredContent != nil {
		t.Error("upstream application-error structured diagnostic was returned")
	}
	encoded, _ := json.Marshal(result)
	for _, fragment := range []string{"synthetic-host", "synthetic-admin", "synthetic/private"} {
		if strings.Contains(string(encoded), fragment) {
			t.Error("synthetic upstream diagnostic leaked through the MCP boundary")
		}
	}
	select {
	case record := <-records:
		if record.Subject != "alice" || record.Server != "personal" || record.Tool != "error_read" || record.Outcome != "upstream error" {
			t.Errorf("incorrect application-error audit classification: %+v", record)
		}
		encoded, _ := json.Marshal(record)
		if strings.Contains(string(encoded), "synthetic-") {
			t.Error("audit contains upstream diagnostic")
		}
	case <-time.After(time.Second):
		t.Error("application error produced no audit record")
	}
	if g.Started() != 1 || g.Active() != 0 {
		t.Error("application-error child was not started and reaped exactly once")
	}
}
