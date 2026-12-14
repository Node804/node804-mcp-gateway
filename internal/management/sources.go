package management

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

// Catalog is a reviewed offline snapshot, not a runtime registry lookup.
type catalogEntry struct{ ID, Name, Package, Version, Python, Repository, Description string }

var catalog = []catalogEntry{
	{"hpe-msa", "HPE MSA", "node804-hpe-msa", "0.1.0", "3.13+", "https://github.com/Node804/node804-hpe-msa", "Read-only visibility for HPE storage arrays."},
	{"freshservice", "Freshservice", "node804-freshservice-mcp", "1.4.1", "3.11+", "https://github.com/Node804/node804-freshservice-mcp", "Permission-gated tools for Freshservice ITSM."},
	{"panos", "PAN-OS & Panorama", "node804-panos-mcp", "0.2.0", "3.13+", "https://github.com/Node804/node804-panos-mcp", "Focused tools for Palo Alto Networks operations."},
	{"claude-code", "Claude Code history", "node804-claude-code-mcp", "1.0.0", "3.11+", "https://github.com/Node804/node804-claude-code-mcp", "Read local Claude Code projects and session history."},
	{"switch", "Network switches", "node804-switch", "1.5.0", "3.13+", "https://github.com/Node804/node804-switch-mcp", "Read-only fleet and interface visibility."},
	{"prtg", "PRTG Network Monitor", "node804-prtg", "2.0.0", "3.13+", "https://github.com/Node804/node804-prtg-mcp", "Monitoring status, inventory and operational context."},
}

type source struct {
	Kind, Package, Version, URL, Ref, Entrypoint, CatalogID string
	Arguments                                               []string
}

const installedMSASource = "hpe-msa-local"

func (s source) localExecutable() bool {
	return s.Kind == "" || s.Kind == "local" || s.Kind == installedMSASource
}

func (rec record) isMSA() bool { return rec.Source.Kind == "" || rec.Source.CatalogID == "hpe-msa" }
func findCatalog(id string) (catalogEntry, bool) {
	for _, c := range catalog {
		if c.ID == id {
			return c, true
		}
	}
	return catalogEntry{}, false
}

var pythonPackage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var npmPackage = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]{0,127}$`)
var exactVersion = regexp.MustCompile(`^[0-9][A-Za-z0-9.!+_-]{0,63}$`)
var gitRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
var imageRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,254}$`)

func parseSource(form url.Values) (source, error) {
	s := source{Kind: form.Get("source_kind"), Package: strings.TrimSpace(form.Get("source_package")), Version: strings.TrimSpace(form.Get("source_version")), URL: strings.TrimSpace(form.Get("source_url")), Ref: strings.TrimSpace(form.Get("source_ref")), Entrypoint: strings.TrimSpace(form.Get("source_entrypoint")), CatalogID: form.Get("catalog_id")}
	bad := func(message string) (source, error) { return source{}, errors.New(message) }
	if preset := form.Get("local_profile"); s.Kind == "local" && preset != "" {
		if preset != installedMSASource {
			return bad("Unknown configuration preset.")
		}
		s.Kind = installedMSASource
	}
	if raw := strings.TrimSpace(form.Get("source_args")); raw != "" {
		if json.Unmarshal([]byte(raw), &s.Arguments) != nil || s.Arguments == nil || len(s.Arguments) > 64 {
			return bad("Arguments must be a JSON array of strings, with at most 64 entries.")
		}
		for _, arg := range s.Arguments {
			if len(arg) > 4096 || strings.ContainsAny(arg, "\x00\r\n") || secretArgument(arg) {
				return bad("Keep credentials in encrypted configuration fields, not launch arguments.")
			}
		}
	}
	switch s.Kind {
	case "catalog":
		c, ok := findCatalog(s.CatalogID)
		if !ok {
			return bad("Choose a server from the NODE804 catalog.")
		}
		s.Package = c.Package
		s.URL = c.Repository
		s.Entrypoint = c.Package
		if s.Version == "" {
			s.Version = c.Version
		}
	case "uvx", "pip", "npx":
		s.CatalogID = ""
		s.URL = ""
		s.Ref = ""
		parts := strings.Fields(s.Package)
		if len(parts) > 1 {
			switch {
			case s.Kind == "uvx" && len(parts) == 2 && parts[0] == "uvx":
				s.Package = parts[1]
			case s.Kind == "npx" && len(parts) == 3 && parts[0] == "npx" && parts[1] == "-y":
				s.Package = parts[2]
			case s.Kind == "npx" && len(parts) == 2 && parts[0] == "npx":
				s.Package = parts[1]
			case s.Kind == "pip" && len(parts) == 3 && parts[0] == "pip" && parts[1] == "install":
				s.Package = parts[2]
			default:
				return bad("Enter a package reference or a simple uvx, pip install or npx command without shell operators.")
			}
		}
		if s.Kind == "npx" {
			if at := strings.LastIndex(s.Package, "@"); at > 0 {
				if s.Version != "" {
					return bad("Specify the version once.")
				}
				s.Version = s.Package[at+1:]
				s.Package = s.Package[:at]
			}
			if !npmPackage.MatchString(s.Package) {
				return bad("Enter a valid npm package name, such as @scope/mcp-server.")
			}
		} else {
			if name, version, ok := strings.Cut(s.Package, "=="); ok {
				if s.Version != "" {
					return bad("Specify the version once.")
				}
				s.Package = name
				s.Version = version
			}
			if !pythonPackage.MatchString(s.Package) {
				return bad("Enter a PyPI package name, optionally pinned with ==version.")
			}
		}
		if s.Entrypoint == "" {
			s.Entrypoint = s.Package
		}
		for _, c := range catalog {
			if s.Kind != "npx" && s.Package == c.Package {
				s.CatalogID = c.ID
				s.URL = c.Repository
			}
		}
	case "git":
		s.CatalogID = ""
		s.Package = ""
		s.Version = ""
		if !validGitURL(s.URL) {
			return bad("Use an HTTPS or SSH Git repository URL without passwords, tokens or shell commands.")
		}
		if s.Ref != "" && (!gitRef.MatchString(s.Ref) || strings.Contains(s.Ref, "..")) {
			return bad("Use a commit, tag or branch name without command options.")
		}
		if s.Entrypoint == "" {
			return bad("Specify the command that will launch the server after repository setup.")
		}
	case "docker":
		s.CatalogID = ""
		s.URL = ""
		s.Ref = ""
		s.Version = ""
		if !imageRef.MatchString(s.Package) {
			return bad("Enter a Docker image reference, preferably pinned to a digest.")
		}
	case installedMSASource, "local", "":
		s.Entrypoint = strings.TrimSpace(form.Get("python"))
		s.CatalogID = ""
		s.Package = ""
		s.URL = ""
		s.Ref = ""
		s.Version = ""
		if !filepath.IsAbs(s.Entrypoint) {
			return bad("Use the absolute path to a local executable.")
		}
		// #nosec G703 -- local executable path is validated absolute above.
		info, err := os.Stat(s.Entrypoint)
		if err != nil || !info.Mode().IsRegular() {
			return bad("The local executable must be an existing file.")
		}
		if s.Kind == installedMSASource {
			// This source identifies an already installed first-party profile;
			// it cannot replace the isolated module launch with caller arguments.
			args := gateway.HPEMSARegistration(s.Entrypoint, gateway.PerUser).Args
			if len(s.Arguments) > 0 && !slices.Equal(s.Arguments, args) {
				return bad("Installed HPE MSA uses the fixed -I -m hpe_msa_mcp arguments. Custom arguments are not supported.")
			}
			s.CatalogID, s.Arguments = "hpe-msa", args
		}
	default:
		return bad("Choose a supported registration source.")
	}
	if s.Version != "" && !exactVersion.MatchString(s.Version) {
		return bad("Use an exact version, such as 1.2.3, rather than a range or tag.")
	}
	if s.Entrypoint != "" && (len(s.Entrypoint) > 4096 || strings.ContainsAny(s.Entrypoint, ";&|`$><\r\n\x00") || (!filepath.IsAbs(s.Entrypoint) && strings.ContainsAny(s.Entrypoint, " \t"))) {
		return bad("Enter one executable name or path, not a shell command.")
	}
	return s, nil
}
func secretArgument(s string) bool {
	lower := strings.ToLower(s)
	for _, part := range []string{"--password", "--token", "--api-key", "--api_key", "--secret"} {
		if strings.Contains(lower, part) {
			return true
		}
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		return err != nil || u.User != nil || u.RawQuery != ""
	}
	return false
}
func validGitURL(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n;&|`$><") {
		return false
	}
	check := raw
	if strings.HasPrefix(raw, "git@") && !strings.Contains(raw, "://") {
		check = "ssh://" + strings.Replace(raw, ":", "/", 1)
	}
	u, err := url.Parse(check)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || len(strings.Trim(u.Path, "/")) == 0 {
		return false
	}
	if u.Scheme == "https" {
		return u.User == nil
	}
	if u.Scheme != "ssh" {
		return false
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			return false
		}
	}
	return true
}
func (s source) plan() string {
	var setup [][]string
	var launch []string
	switch s.Kind {
	case "catalog", "uvx":
		ref := s.Package
		if s.Version != "" {
			ref += "==" + s.Version
		}
		launch = []string{"uvx", "--from", ref, s.Entrypoint}
	case "pip":
		ref := s.Package
		if s.Version != "" {
			ref += "==" + s.Version
		}
		setup = [][]string{{"python", "-m", "venv", "<environment>"}, {"<environment-python>", "-m", "pip", "install", ref}}
		launch = []string{"<environment-bin>/" + s.Entrypoint}
	case "npx":
		ref := s.Package
		if s.Version != "" {
			ref += "@" + s.Version
		}
		launch = []string{"npx", "-y", ref}
	case "git":
		setup = [][]string{{"git", "clone", "--", s.URL, "<workspace>"}}
		if s.Ref != "" {
			setup = append(setup, []string{"git", "-C", "<workspace>", "checkout", "--detach", s.Ref})
		}
		launch = []string{s.Entrypoint}
	case "docker":
		launch = []string{"docker", "run", "--rm", "-i", s.Package}
	default:
		launch = []string{s.Entrypoint}
	}
	launch = append(launch, s.Arguments...)
	data, _ := json.MarshalIndent(struct {
		Setup  [][]string `json:"setup,omitempty"`
		Launch []string   `json:"launch"`
	}{setup, launch}, "", "  ")
	return string(data)
}
