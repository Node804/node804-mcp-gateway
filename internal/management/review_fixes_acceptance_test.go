package management_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// Submit every source field, as the browser registration form does. Empty
// arguments and the form's default [] both mean no administrator override.
func rfInstalledForm(h *gcHarness, id, python, args string) url.Values {
	return url.Values{"id": {id}, "name": {"Installed MSA"}, "mode": {"per-user"},
		"source_kind": {"local"}, "local_profile": {"hpe-msa-local"}, "catalog_id": {"hpe-msa"}, "python": {python},
		"source_package": {""}, "source_version": {""}, "source_url": {""},
		"source_ref": {""}, "source_entrypoint": {""}, "source_args": {args}}
}

func TestReviewFixInstalledHPERegistrationJourney(t *testing.T) {
	for _, args := range []string{"", "[]"} {
		t.Run("arguments="+args, func(t *testing.T) {
			h := gcSetup(t)
			page := h.b.get("/servers/new")
			options := gcFind(t, page, func(n *html.Node, a map[string]string) bool {
				return n.Data == "option" && a["value"] == "hpe-msa-local"
			})
			if len(options) != 1 || !strings.Contains(strings.ToLower(options[0].text), "hpe") {
				t.Error("registration form must offer an installed HPE MSA source")
			}
			status, _, _ := h.post("/servers", "/servers/new", rfInstalledForm(h, "installed", h.python, args))
			if status != http.StatusSeeOther {
				t.Fatalf("installed HPE registration returned %d, want 303", status)
			}
			h.wantState("installed", "needs-configuration")
			h.shared("installed", h.starts.host())
			h.personal("installed", "alice", "alice-monitor", gcRandom("synthetic-review-"))
			h.grants("installed", url.Values{"list_arrays": {"msa-reader"}})
			h.wantState("installed", "ready-to-enable")
			commands := gcElements(t, h.b.get("/servers/installed"), "data-approval-command")
			if len(commands) != 1 || commands[0].text != h.python+" -I -m hpe_msa_mcp" {
				t.Error("installed HPE approval must show the fixed isolated module command")
			}
			token, _ := h.issue("alice", []string{"msa-reader"}, "60")
			if status, _ := gcRaw(t, h.mcpURL("installed"), http.Header{"Authorization": {"Bearer " + token}}); status != 403 {
				t.Error("installed HPE served before explicit Enable")
			}
			h.enable("installed")
			h.wantState("installed", "enabled")
			if h.starts.count() != 0 {
				t.Fatal("registration, configuration or Enable started a child")
			}
			h.mustCall(h.mustConnect("installed", token), "list_arrays")
			if h.starts.count() != 1 {
				t.Error("explicit agent call did not start exactly one isolated HPE child")
			}
		})
	}
}

func TestReviewFixInstalledSourceRefusalsAndOtherProfiles(t *testing.T) {
	h := gcSetup(t)
	// Establish support first: otherwise all refusal cases could pass merely
	// because the implementation rejects the new source kind entirely.
	h.b.save("/servers", "/servers/new", rfInstalledForm(h, "valid", h.python, "[]"))
	for _, tc := range []struct{ id, python, args string }{
		{"relative", "python", "[]"},
		{"missing", filepath.Join(h.dir, "missing.exe"), "[]"},
		{"directory", h.dir, "[]"},
		{"override", h.python, `["-m","other_module"]`},
		{"extra", h.python, `["--stdio"]`},
	} {
		t.Run(tc.id, func(t *testing.T) {
			status, _, _ := h.post("/servers", "/servers/new", rfInstalledForm(h, tc.id, tc.python, tc.args))
			if status != http.StatusUnprocessableEntity {
				t.Errorf("unsafe installed HPE registration returned %d, want 422", status)
			}
		})
	}
	h.b.save("/servers", "/servers/new", url.Values{"id": {"catalog"}, "name": {"Catalog MSA"}, "mode": {"per-user"}, "source_kind": {"catalog"}, "catalog_id": {"hpe-msa"}})
	h.wantState("catalog", "saved")
	h.enableRefused("catalog")
	h.b.save("/servers", "/servers/new", url.Values{"id": {"generic"}, "name": {"Generic local"}, "mode": {"per-user"}, "source_kind": {"local"}, "catalog_id": {"hpe-msa"}, "python": {h.python}, "source_args": {"[]"}})
	h.wantState("generic", "ready-to-enable")
	h.registerMSA("legacy", "per-user")
	h.shared("legacy", h.starts.host())
	h.wantState("legacy", "ready-to-enable")
	if h.starts.count() != 0 {
		t.Error("source validation or management saves started a child")
	}
}

func TestReviewFixCommandApprovalDoesNotResurrect(t *testing.T) {
	h := gcSetup(t)
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", gcRandom("synthetic-review-")}})
	// An unchanged command, including a display-name edit, retains approval.
	h.b.save("/servers/lab/settings", "/servers/lab", url.Values{"name": {"Renamed lab"}, "mode": {"per-user"}, "python": {h.python}})
	h.wantState("lab", "enabled")
	other := filepath.Join(h.dir, "other-python.exe")
	if err := os.WriteFile(other, []byte("never executed"), 0600); err != nil {
		t.Fatal(err)
	}
	h.changePython("lab", "per-user", other)
	h.wantState("lab", "ready-to-enable")
	h.changePython("lab", "per-user", h.python)
	h.wantState("lab", "ready-to-enable")
	assertRefused := func() {
		t.Helper()
		token, _ := h.issue("alice", []string{"msa-reader"}, "60")
		if status, _ := gcRaw(t, h.mcpURL("lab"), http.Header{"Authorization": {"Bearer " + token}}); status != http.StatusForbidden {
			t.Errorf("restored command served without renewed Enable: got %d, want 403", status)
		}
	}
	assertRefused()
	h.reopen()
	h.wantState("lab", "ready-to-enable")
	assertRefused()
	if h.starts.count() != 0 {
		t.Error("withdrawn approval started a child")
	}
	h.enable("lab")
	h.wantState("lab", "enabled")
	token, _ := h.issue("alice", []string{"msa-reader"}, "60")
	h.mustCall(h.mustConnect("lab", token), "list_arrays")
}
