package management

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var validRegistryRepo = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

type catalogSyncView struct {
	Repo            string `json:"repo"`
	InstalledTag    string `json:"installed_tag,omitempty"`
	LatestTag       string `json:"latest_tag,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	CheckedAt       string `json:"checked_at,omitempty"`
	Status          string `json:"status,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
}

func (a *App) catalogStorageDir() string {
	return filepath.Join(filepath.Dir(a.dbPath), "catalog")
}

func (a *App) catalogDir() string {
	downloaded := a.catalogStorageDir()
	if info, err := os.Stat(filepath.Join(downloaded, "manifests")); err == nil && info.IsDir() {
		return downloaded
	}
	return strings.TrimSpace(os.Getenv("MCP_GATEWAY_CATALOG_DIR"))
}

func registryRepo() string {
	repo := strings.TrimSpace(os.Getenv("MCP_GATEWAY_REGISTRY_REPO"))
	if validRegistryRepo.MatchString(repo) {
		return repo
	}
	return "Node804/node804-mcp-registry"
}

func registryAPIBase() string {
	if base := strings.TrimRight(strings.TrimSpace(os.Getenv("MCP_GATEWAY_REGISTRY_API_BASE")), "/"); base != "" {
		return base
	}
	return "https://api.github.com"
}

func (a *App) loadCatalogSync() catalogSyncView {
	v := catalogSyncView{Repo: registryRepo()}
	raw, err := os.ReadFile(filepath.Join(a.catalogStorageDir(), "release.json"))
	if err == nil {
		_ = json.Unmarshal(raw, &v)
	}
	if v.Repo == "" {
		v.Repo = registryRepo()
	}
	v.UpdateAvailable = v.LatestTag != "" && v.DownloadURL != "" && v.LatestTag != v.InstalledTag
	return v
}

func (a *App) saveCatalogSync(v catalogSyncView) error {
	dir := a.catalogStorageDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "release.json"), data, 0600)
}

func validateReleaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("invalid release URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("release URL must use HTTPS")
}

func fetchLatestGitHubRelease(ctx context.Context, apiBase, repo string) (tag, htmlURL, dlURL string, err error) {
	endpoint := apiBase + "/repos/" + repo + "/releases/latest"
	if err := validateReleaseURL(endpoint); err != nil {
		return "", "", "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "node804-mcp-gateway")
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- endpoint uses fixed apiBase and validated owner/repo.
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", errors.New("GitHub Releases returned status " + resp.Status)
	}
	var rel struct {
		TagName    string `json:"tag_name"`
		HTMLURL    string `json:"html_url"`
		TarballURL string `json:"tarball_url"`
		Assets     []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return "", "", "", err
	}
	dl := rel.TarballURL
	for _, asset := range rel.Assets {
		if asset.Name == "node804-mcp-catalog.tar.gz" && asset.URL != "" {
			dl = asset.URL
			break
		}
	}
	if rel.TagName == "" || dl == "" {
		return "", "", "", errors.New("release metadata missing tag or archive")
	}
	return rel.TagName, rel.HTMLURL, dl, nil
}

func (a *App) newServerPage(w http.ResponseWriter, r *http.Request) {
	v := serverView{Mode: "per-user", SourceKind: "local", Source: source{Kind: "local"}}
	showForm := r.URL.Query().Get("custom") == "1"
	if c, ok := findCatalogInDir(a.catalogDir(), r.URL.Query().Get("catalog")); ok {
		showForm = true
		v.SourceKind, v.Source.Kind = "catalog", "catalog"
		v.Name = c.Name
		v.ID = c.Package
		v.Source.CatalogID = c.ID
		v.Source.Version = c.Version
	}
	a.render(w, r, pageData{Page: "new", Title: "Register a server", Subtitle: "Choose a server from the Node804 Server Registry or configure a custom MCP source.", Server: v, ShowForm: showForm, CatalogSync: a.loadCatalogSync()}, 200)
}

func (a *App) checkCatalogUpdates(w http.ResponseWriter, r *http.Request) {
	v := a.loadCatalogSync()
	v.CheckedAt = time.Now().UTC().Format("Jan 2, 15:04 UTC")
	tag, htmlURL, dlURL, err := fetchLatestGitHubRelease(r.Context(), registryAPIBase(), v.Repo)
	if err != nil {
		v.Status = "Could not check GitHub Releases: " + err.Error()
		_ = a.saveCatalogSync(v)
		redirectSaved(w, r, "/servers/new")
		return
	}
	v.LatestTag, v.ReleaseURL, v.DownloadURL = tag, htmlURL, dlURL
	v.UpdateAvailable = tag != v.InstalledTag
	if v.UpdateAvailable {
		v.Status = "Release " + tag + " available"
	} else {
		v.Status = "Catalog is up to date (" + tag + ")"
	}
	_ = a.saveCatalogSync(v)
	redirectSaved(w, r, "/servers/new")
}

func (a *App) updateCatalogFromRelease(w http.ResponseWriter, r *http.Request) {
	v := a.loadCatalogSync()
	if v.DownloadURL == "" {
		tag, htmlURL, dlURL, err := fetchLatestGitHubRelease(r.Context(), registryAPIBase(), v.Repo)
		if err != nil {
			v.Status = "Update failed: " + err.Error()
			_ = a.saveCatalogSync(v)
			redirectSaved(w, r, "/servers/new")
			return
		}
		v.LatestTag, v.ReleaseURL, v.DownloadURL = tag, htmlURL, dlURL
	}
	if err := validateReleaseURL(v.DownloadURL); err != nil {
		v.Status = "Update refused: " + err.Error()
		_ = a.saveCatalogSync(v)
		redirectSaved(w, r, "/servers/new")
		return
	}
	if err := a.downloadAndExtractCatalog(r.Context(), v.DownloadURL); err != nil {
		v.Status = "Update failed: " + err.Error()
		_ = a.saveCatalogSync(v)
		redirectSaved(w, r, "/servers/new")
		return
	}
	v.InstalledTag = v.LatestTag
	v.UpdateAvailable = false
	v.CheckedAt = time.Now().UTC().Format("Jan 2, 15:04 UTC")
	v.Status = "Updated to " + v.InstalledTag
	_ = a.saveCatalogSync(v)
	redirectSaved(w, r, "/servers/new")
}

func (a *App) downloadAndExtractCatalog(ctx context.Context, dlURL string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "node804-mcp-gateway")
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- dlURL validated HTTPS or loopback HTTP from GitHub Releases.
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("download returned " + resp.Status)
	}
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	defer gz.Close()

	baseDir := a.catalogStorageDir()
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(baseDir, "stage-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()

	if err := extractCatalogTar(tar.NewReader(gz), stage); err != nil {
		return err
	}
	manifestsSrc := filepath.Join(stage, "manifests")
	if info, err := os.Stat(manifestsSrc); err != nil || !info.IsDir() {
		return errors.New("release archive did not contain manifests/")
	}
	manifestsDst := filepath.Join(baseDir, "manifests")
	_ = os.RemoveAll(manifestsDst)
	return os.Rename(manifestsSrc, manifestsDst)
}

func extractCatalogTar(tr *tar.Reader, stage string) error {
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		rel, ok := normalizeCatalogTarPath(hdr.Name)
		if !ok || hdr.Size < 0 || hdr.Size > 2<<20 || total+hdr.Size > 16<<20 {
			continue
		}
		total += hdr.Size
		target := filepath.Join(stage, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		// #nosec G304 -- rel is sanitized by normalizeCatalogTarPath under stage.
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(f, io.LimitReader(tr, hdr.Size))
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
}

func normalizeCatalogTarPath(name string) (string, bool) {
	cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(name)), "./")
	if cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "..") {
		return "", false
	}
	if strings.HasPrefix(cleaned, "manifests/") {
		return cleaned, true
	}
	// Support GitHub auto-generated tarballs with a single top-level repo-sha/ folder.
	if idx := strings.Index(cleaned, "/manifests/"); idx > 0 {
		return cleaned[idx+1:], true
	}
	return "", false
}
