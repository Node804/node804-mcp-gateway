package management_test

import (
	"net/url"
	"strings"
	"testing"
)

func TestRoleServerAssignmentAndDedicatedToolPage(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"alpha"}, "name": {"Alpha MCP"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
	})
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"beta"}, "name": {"Beta MCP"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python},
	})
	h.b.save("/servers/alpha/tools", "/servers/alpha?tab=access", url.Values{
		"tool_roles": {`{"inventory.read":[]}`},
	})

	h.b.save("/roles", "/roles", url.Values{"name": {"ops"}})
	h.b.save("/roles", "/roles", url.Values{"name": {"unused-role"}})

	// Main role page lists servers only (not every tool).
	rolePage := h.b.get("/roles/ops")
	if !strings.Contains(rolePage, "Alpha MCP") || !strings.Contains(rolePage, "Beta MCP") {
		t.Fatalf("expected servers on /roles/ops, got:\n%s", rolePage)
	}
	if strings.Contains(rolePage, "inventory.read") {
		t.Fatalf("main role page should list servers only, not tools, got:\n%s", rolePage)
	}

	// Grant ops access to alpha on /roles/ops.
	h.b.save("/roles/ops", "/roles/ops", url.Values{"servers": {"alpha"}})

	// Dedicated role-server tool page configures tools for ops on alpha.
	roleSrvPage := h.b.get("/roles/ops/servers/alpha")
	if !strings.Contains(roleSrvPage, "inventory.read") {
		t.Fatalf("expected inventory.read on /roles/ops/servers/alpha, got:\n%s", roleSrvPage)
	}
	h.b.save("/roles/ops/servers/alpha", "/roles/ops/servers/alpha", url.Values{
		"grant": {"inventory.read"},
	})

	// Server access tab only lists roles assigned to alpha (ops), not unused-role in matrix columns.
	accessTab := h.b.get("/servers/alpha?tab=access")
	if !strings.Contains(accessTab, `value="inventory.read&#9;ops" checked`) {
		t.Fatalf("expected ops checked on alpha access tab, got:\n%s", accessTab)
	}
	if strings.Contains(accessTab, `value="inventory.read&#9;unused-role"`) {
		t.Fatalf("expected unassigned unused-role excluded from alpha access matrix, got:\n%s", accessTab)
	}
	if !strings.Contains(accessTab, `<option value="unused-role">`) {
		t.Fatalf("expected unused-role in unassigned role dropdown on alpha access tab, got:\n%s", accessTab)
	}
	if !strings.Contains(accessTab, `<dialog`) {
		t.Fatalf("expected schema modal dialog on alpha access tab, got:\n%s", accessTab)
	}
}

func TestConfigTestRequiredBeforeDiscovery(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new?custom=1", url.Values{
		"id": {"demo"}, "name": {"Demo"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {h.python}, "source_args": {`["--demo-stdio"]`},
	})
	h.b.save("/servers/demo/configuration", "/servers/demo?tab=configuration", url.Values{
		"owner": {"alice"}, "values": {`{"ACCOUNT":"alice"}`},
	})
	h.enable("demo")

	// Discovery is refused before running configuration test.
	if code, _, _ := h.post("/servers/demo/discover", "/servers/demo?tab=access", url.Values{"owner": {"alice"}}); code != 422 {
		t.Fatalf("expected 422 for discovery before config test, got %d", code)
	}

	// Run configuration connectivity test.
	h.b.save("/servers/demo/configuration/test", "/servers/demo?tab=configuration&owner=alice", url.Values{"owner": {"alice"}})
	cfgPage := h.b.get("/servers/demo?tab=configuration&owner=alice")
	if !strings.Contains(cfgPage, "Verified") || !strings.Contains(cfgPage, "Last test log") || !strings.Contains(cfgPage, "Connected cleanly;") {
		t.Fatalf("expected Verified badge and test log after config test, got:\n%s", cfgPage)
	}

	// Now discovery succeeds.
	h.b.save("/servers/demo/discover", "/servers/demo?tab=access", url.Values{"owner": {"alice"}})
	accessPage := h.b.get("/servers/demo?tab=access")
	if !strings.Contains(accessPage, "inventory.read") {
		t.Fatalf("expected inventory.read after verified config + discovery, got:\n%s", accessPage)
	}
}
