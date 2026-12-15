package management

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestCatalogTarGz(t *testing.T, manifestYAML string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	content := []byte(manifestYAML)
	if err := tw.WriteHeader(&tar.Header{
		Name: "manifests/io.github.Node804/demo/node.yaml",
		Mode: 0600,
		Size: int64(len(content)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestNormalizeCatalogTarPathRefusesTraversal(t *testing.T) {
	for _, bad := range []string{"../../evil", "/etc/passwd", "manifests/../../secret", "README.md"} {
		if _, ok := normalizeCatalogTarPath(bad); ok {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if got, ok := normalizeCatalogTarPath("Node804-reg-abc/manifests/io.github.Node804/a/node.yaml"); !ok || got != "manifests/io.github.Node804/a/node.yaml" {
		t.Fatalf("unexpected normalized path: %q, %v", got, ok)
	}
}

func TestCatalogCheckAndUpdateFromGitHubReleases(t *testing.T) {
	manifest := `schema: node804/mcp-manifest/v1
id: io.github.Node804/demo-synced
title: Demo Synced Server
description: Synced from GitHub Releases
runtime:
  type: pypi
  identifier: demo-synced
  version: "1.0.0"
  runner: uvx
`
	archive := buildTestCatalogTarGz(t, manifest)
	var ghSrv *httptest.Server
	ghSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Node804/node804-mcp-registry/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v1.2.3",
				"html_url": ghSrv.URL + "/releases/tag/v1.2.3",
				"assets": []map[string]any{{
					"name":                 "node804-mcp-catalog.tar.gz",
					"browser_download_url": ghSrv.URL + "/download/node804-mcp-catalog.tar.gz",
				}},
			})
		case "/download/node804-mcp-catalog.tar.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ghSrv.Close)

	t.Setenv("MCP_GATEWAY_REGISTRY_API_BASE", ghSrv.URL)
	t.Setenv("MCP_GATEWAY_CATALOG_DIR", "")

	adminPass := "this-is-a-local-test-password-123"
	app, err := New(Options{
		DatabasePath:  filepath.Join(t.TempDir(), "mgmt.sqlite"),
		EncryptionKey: "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		AdminPassword: adminPass,
		DevLocalAuth:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app)
	t.Cleanup(func() { srv.Close(); app.Close() })

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginRes, err := client.Get(srv.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginRes.Body)
	loginRes.Body.Close()
	if _, err := client.PostForm(srv.URL+"/login", url.Values{"password": {adminPass}, "csrf": {extractFormCSRF(t, string(loginBody))}}); err != nil {
		t.Fatal(err)
	}

	pageRes, _ := client.Get(srv.URL + "/servers/new")
	pageBody, _ := io.ReadAll(pageRes.Body)
	pageRes.Body.Close()
	csrfTok := extractFormCSRF(t, string(pageBody))

	if _, err := client.PostForm(srv.URL+"/catalog/check", url.Values{"csrf": {csrfTok}}); err != nil {
		t.Fatal(err)
	}
	afterCheck, _ := client.Get(srv.URL + "/servers/new")
	checkHTML, _ := io.ReadAll(afterCheck.Body)
	afterCheck.Body.Close()
	if !strings.Contains(string(checkHTML), "Release v1.2.3 available") || !strings.Contains(string(checkHTML), "Update to v1.2.3") {
		t.Fatalf("expected release v1.2.3 available on /servers/new, got:\n%s", checkHTML)
	}

	if _, err := client.PostForm(srv.URL+"/catalog/update", url.Values{"csrf": {csrfTok}}); err != nil {
		t.Fatal(err)
	}
	afterUpdate, _ := client.Get(srv.URL + "/servers/new")
	updateHTML, _ := io.ReadAll(afterUpdate.Body)
	afterUpdate.Body.Close()
	if !strings.Contains(string(updateHTML), "Installed v1.2.3") || !strings.Contains(string(updateHTML), "Demo Synced Server") {
		t.Fatalf("expected Installed v1.2.3 and Demo Synced Server on /servers/new, got:\n%s", updateHTML)
	}
}

func extractFormCSRF(t *testing.T, html string) string {
	t.Helper()
	marker := `name="csrf" value="`
	idx := strings.Index(html, marker)
	if idx < 0 {
		t.Fatal("missing csrf input")
	}
	rest := html[idx+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatal("unterminated csrf input")
	}
	return rest[:end]
}
