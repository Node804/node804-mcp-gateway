package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func compareVersions(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := max(len(pa), len(pb))
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(digitsPrefix(pa[i]))
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(digitsPrefix(pb[i]))
		}
		if va != vb {
			if va > vb {
				return 1
			}
			return -1
		}
	}
	return strings.Compare(a, b)
}

func digitsPrefix(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s[:i]
		}
	}
	return s
}

func fetchUpstreamLatest(ctx context.Context, s source) (string, bool) {
	if os.Getenv("MCP_GATEWAY_UPSTREAM_UPDATE_CHECK") == "0" {
		return "", false
	}
	var endpoint string
	switch s.Kind {
	case "catalog", "pip", "uvx":
		if s.Package != "" {
			endpoint = "https://pypi.org/pypi/" + url.PathEscape(s.Package) + "/json"
		}
	case "npx":
		if s.Package != "" {
			endpoint = "https://registry.npmjs.org/" + url.PathEscape(s.Package) + "/latest"
		}
	}
	if endpoint == "" {
		return "", false
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return "", false
	}
	defer resp.Body.Close()
	var body struct {
		Info    struct{ Version string } `json:"info"`
		Version string                   `json:"version"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return "", false
	}
	if body.Info.Version != "" {
		return body.Info.Version, true
	}
	return body.Version, body.Version != ""
}

func (a *App) checkServerUpdates(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	status, avail := "Update check unavailable", ""
	if latest, ok := fetchUpstreamLatest(r.Context(), rec.Source); ok {
		if compareVersions(latest, rec.Source.Version) > 0 {
			status = "Update available: " + latest
			avail = latest
		} else {
			status = "Up to date (" + rec.Source.Version + ")"
		}
	}
	checkedAt := time.Now().UTC().Format("Jan 2, 15:04 UTC")
	if err := a.repo.save(record{ID: id}, "Source update checked", func(cur *record) error {
		cur.UpdateStatus = status
		cur.AvailableVersion = avail
		cur.UpdateCheckedAt = checkedAt
		return nil
	}); err != nil {
		a.detail(w, r, "Could not save update check result.", http.StatusInternalServerError)
		return
	}
	redirectSaved(w, r, "/servers/"+id)
}
