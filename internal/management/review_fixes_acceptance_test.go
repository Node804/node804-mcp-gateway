package management_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func rfInstalledForm(id, python, args string) url.Values {
	return url.Values{"id": {id}, "name": {"Installed Server"}, "mode": {"per-user"},
		"source_kind": {"local"}, "python": {python},
		"source_package": {""}, "source_version": {""}, "source_url": {""},
		"source_ref": {""}, "source_entrypoint": {""}, "source_args": {args}}
}

func TestReviewFixInstalledRegistrationJourney(t *testing.T) {
	h := gcSetup(t)
	status, _, _ := h.post("/servers", "/servers/new", rfInstalledForm("installed", h.python, `["-I","-m","hpe_msa_mcp"]`))
	if status != http.StatusSeeOther {
		t.Fatalf("installed registration returned %d, want 303", status)
	}
	h.wantState("installed", "ready-to-enable")
	h.shared("installed", h.starts.host())
	h.personal("installed", "alice", "alice-monitor", gcRandom("synthetic-review-"))
	h.grants("installed", url.Values{"list_arrays": {"msa-reader"}})
	token, _ := h.issue("alice", []string{"msa-reader"}, "60")
	if status, _ := gcRaw(t, h.mcpURL("installed"), http.Header{"Authorization": {"Bearer " + token}}); status != 403 {
		t.Error("installed server served before explicit Enable")
	}
	h.enable("installed")
	h.wantState("installed", "enabled")
	if h.starts.count() != 0 {
		t.Fatal("registration, configuration or Enable started a child")
	}
	h.mustCall(h.mustConnect("installed", token), "list_arrays")
	if h.starts.count() != 1 {
		t.Error("explicit agent call did not start exactly one isolated child")
	}
}

func TestReviewFixInstalledSourceRefusalsAndOtherProfiles(t *testing.T) {
	h := gcSetup(t)
	h.b.save("/servers", "/servers/new", rfInstalledForm("valid", h.python, "[]"))
	for _, tc := range []struct{ id, python string }{
		{"relative", "python"},
		{"missing", filepath.Join(h.dir, "missing.exe")},
		{"directory", h.dir},
	} {
		t.Run(tc.id, func(t *testing.T) {
			status, _, _ := h.post("/servers", "/servers/new", rfInstalledForm(tc.id, tc.python, "[]"))
			if status != http.StatusUnprocessableEntity {
				t.Errorf("unsafe installed registration returned %d, want 422", status)
			}
		})
	}
	h.b.save("/servers", "/servers/new", url.Values{"id": {"catalog"}, "name": {"Catalog MSA"}, "mode": {"per-user"}, "source_kind": {"catalog"}, "catalog_id": {"hpe-msa"}})
	h.wantState("catalog", "saved")
	h.enableRefused("catalog")
	if h.starts.count() != 0 {
		t.Error("source validation or management saves started a child")
	}
}

func TestReviewFixCommandApprovalDoesNotResurrect(t *testing.T) {
	h := gcSetup(t)
	h.perUserServer("lab", map[string][2]string{"alice": {"alice-monitor", gcRandom("synthetic-review-")}})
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
