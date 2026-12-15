package management_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Node804/mcp-gateway/internal/management"
)

func TestGlobalConfigurationModeIsNotSilentlyConverted(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "management.sqlite")
	python := filepath.Join(dir, "python-fixture")
	if err := os.WriteFile(python, []byte("not executable"), 0600); err != nil {
		t.Fatal(err)
	}
	_, b := openApp(t, database)
	b.login()
	b.save("/servers", "/servers/new", url.Values{"id": {"global-lab"}, "name": {"Global lab"}, "python": {python}, "mode": {"global"}})
	page := "/servers/global-lab?tab=configuration"
	b.save("/servers/global-lab/configuration", page, url.Values{"owner": {"global"}, "values": {`{"MSA_HOST":"array.invalid","MSA_NAME":"lab","MSA_USERNAME":"monitor"}`}, "secrets": {`{"MSA_PASSWORD":"synthetic-global-password"}`}})
	fields := url.Values{"name": {"Global lab"}, "python": {python}, "mode": {"per-user"}, "csrf": {csrf(t, b.get("/servers/global-lab"))}}
	status, _, _ := b.request(http.MethodPost, "/servers/global-lab/settings", fields, b.server.URL)
	if status != 422 {
		t.Fatalf("configured credential mode change: got %d", status)
	}
	if !strings.Contains(b.get(page), "monitor") {
		t.Fatal("saved username field was not displayed")
	}
	wrong, err := management.New(management.Options{DatabasePath: database, EncryptionKey: "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 32)), AdminPassword: adminPassword})
	if err == nil {
		_ = wrong.Close()
		t.Fatal("database opened with wrong encryption key")
	}
}

func TestRepeatedLoginFailuresAreLimited(t *testing.T) {
	_, b := openApp(t, filepath.Join(t.TempDir(), "management.sqlite"))
	token := csrf(t, b.get("/login"))
	for attempt := 0; attempt < 5; attempt++ {
		status, _, _ := b.request(http.MethodPost, "/login", url.Values{"csrf": {token}, "password": {"synthetic-wrong-password"}}, b.server.URL)
		if status != 401 {
			t.Fatalf("failed sign-in %d: got %d", attempt, status)
		}
	}
	status, _, _ := b.request(http.MethodPost, "/login", url.Values{"csrf": {token}, "password": {adminPassword}}, b.server.URL)
	if status != 429 {
		t.Fatalf("login limit not enforced: got %d", status)
	}
}
