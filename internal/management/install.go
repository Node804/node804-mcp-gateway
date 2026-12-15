package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
)

type installProgress struct {
	Active  bool   `json:"active"`
	Done    bool   `json:"done"`
	Percent int    `json:"percent"`
	Step    string `json:"step"`
	Error   string `json:"error,omitempty"`
}

// packageInstaller provisions isolated per-server Python and npm environments
// using the host toolchains, with zero startup configuration required.
type packageInstaller struct {
	python, npm, root, nodeRoot string
	busy                        chan struct{}
	mu                          sync.Mutex
	progress                    map[string]installProgress
}

func newPackageInstaller(db string) (*packageInstaller, error) {
	python := findHostPython()
	npm := findExecutable("npm")
	if python == "" && npm == "" {
		return nil, nil
	}
	root, err := filepath.Abs(filepath.Join(filepath.Dir(db), "python-environments"))
	if err != nil {
		return nil, err
	}
	nodeRoot, err := filepath.Abs(filepath.Join(filepath.Dir(db), "node-environments"))
	if err != nil {
		return nil, err
	}
	return &packageInstaller{
		python:   python,
		npm:      npm,
		root:     root,
		nodeRoot: nodeRoot,
		busy:     make(chan struct{}, 1),
		progress: map[string]installProgress{},
	}, nil
}

func findExecutable(names ...string) string {
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			if abs, absErr := filepath.Abs(path); absErr == nil && validateExecutable(abs) == nil {
				return abs
			}
		}
	}
	return ""
}

func (s source) pythonPackage() bool {
	return (s.Kind == "catalog" || s.Kind == "pip" || s.Kind == "uvx") && pythonPackage.MatchString(s.Package) && exactVersion.MatchString(s.Version) && pythonPackage.MatchString(s.Entrypoint)
}

func (s source) npmServerPackage() bool {
	return s.Kind == "npx" && npmPackage.MatchString(s.Package) && exactVersion.MatchString(s.Version)
}

func (i *packageInstaller) supports(s source) bool {
	if i == nil {
		return false
	}
	return (s.pythonPackage() && i.python != "") || (s.npmServerPackage() && i.npm != "")
}

func (i *packageInstaller) setProgress(id string, p installProgress) {
	i.mu.Lock()
	i.progress[id] = p
	i.mu.Unlock()
}

func (i *packageInstaller) getProgress(id string) installProgress {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.progress[id]
}

// Read distribution metadata with an isolated interpreter. This avoids
// importing installed modules or running .pth files before approval.
const checkConsoleScript = `import importlib.metadata as m, pathlib, re, sys
env, package, name = sys.argv[1:]
norm = lambda s: re.sub(r"[-_.]+", "-", s).lower()
sites = [pathlib.Path(env, "Lib", "site-packages"), *pathlib.Path(env, "lib").glob("python*/site-packages")]
sys.exit(0 if any(norm(d.metadata["Name"]) == norm(package) and any(e.group == "console_scripts" and e.name == name for e in d.entry_points) for d in m.distributions(path=sites)) else 1)`

type installDiagnostic struct{ text string }

func (d *installDiagnostic) Write(p []byte) (int, error) {
	if left := 8192 - len(d.text); left > 0 {
		d.text += string(p[:min(len(p), left)])
	}
	return len(p), nil
}

func (a *App) installStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var p installProgress
	if a.installer != nil {
		p = a.installer.getProgress(id)
	}
	if rec.Installed != "" && !p.Active {
		p.Done, p.Percent, p.Step = true, 100, "Complete"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}

func (a *App) install(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := a.repo.get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	inst := a.installer
	if !inst.supports(rec.Source) || rec.Installed != "" {
		msg := "Choose an uninstalled Python or npm package with an exact version and entry point."
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
			return
		}
		a.afterServing(w, r, id, errors.New(msg))
		return
	}
	select {
	case inst.busy <- struct{}{}:
	default:
		http.Error(w, "An installation is already running. Retry shortly.", http.StatusConflict)
		return
	}
	runInstall := func(ctx context.Context) error {
		defer func() { <-inst.busy }()
		return inst.build(ctx, rec, func(path string) error {
			return a.repo.save(record{ID: id}, "Package installed", func(current *record) error {
				if current.Installed != "" || !reflect.DeepEqual(current.Source, rec.Source) {
					return errors.New("Registration changed during installation.")
				}
				current.Installed = path
				current.Approved, current.ApprovedMode, current.Enabled = nil, "", false
				return nil
			})
		})
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		inst.setProgress(id, installProgress{Active: true, Percent: 5, Step: "Preparing installation..."})
		baseCtx := context.WithoutCancel(r.Context())
		go func() {
			ctx, cancel := context.WithTimeout(baseCtx, 3*time.Minute)
			defer cancel()
			_ = runInstall(ctx)
		}()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"started":true}`))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	err = runInstall(ctx)
	a.afterServing(w, r, id, err)
}

func (i *packageInstaller) build(ctx context.Context, rec record, publish func(string) error) error {
	if rec.Source.npmServerPackage() {
		return i.buildNPM(ctx, rec, publish)
	}
	return i.buildPython(ctx, rec, publish)
}

func (i *packageInstaller) buildPython(ctx context.Context, rec record, publish func(string) error) error {
	i.setProgress(rec.ID, installProgress{Active: true, Percent: 15, Step: "Creating isolated Python environment..."})
	if err := os.MkdirAll(i.root, 0700); err != nil {
		return i.failProgress(rec.ID, "Cannot create environment directory.")
	}
	dir, err := os.MkdirTemp(i.root, rec.ID+"-")
	if err != nil {
		return i.failProgress(rec.ID, "Cannot create environment directory.")
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(dir)
		}
	}()
	if _, err := runInstallerCmd(ctx, dir, i.python, "-m", "venv", dir); err != nil {
		return i.failProgress(rec.ID, "Could not create the isolated Python virtual environment.")
	}
	scripts, python, entry := "bin", "python", rec.Source.Entrypoint
	if runtime.GOOS == "windows" {
		scripts, python, entry = "Scripts", "python.exe", entry+".exe"
	}
	interpreter := filepath.Join(dir, scripts, python)
	requirement := rec.Source.Package + "==" + rec.Source.Version
	i.setProgress(rec.ID, installProgress{Active: true, Percent: 45, Step: "Installing " + requirement + "..."})
	if diag, err := runInstallerCmd(ctx, dir, interpreter, "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check", "--", requirement); err != nil {
		return i.failProgress(rec.ID, summarizeInstallError(requirement, diag))
	}
	i.setProgress(rec.ID, installProgress{Active: true, Percent: 85, Step: "Verifying entry point..."})
	path := filepath.Join(dir, scripts, entry)
	if _, err := runInstallerCmd(ctx, dir, i.python, "-I", "-S", "-c", checkConsoleScript, dir, rec.Source.Package, rec.Source.Entrypoint); err != nil {
		return i.failProgress(rec.ID, "The package does not provide the registered console entry point.")
	}
	if validateExecutable(path) != nil {
		return i.failProgress(rec.ID, "Installed executable is missing.")
	}
	if err := publish(path); err != nil {
		return i.failProgress(rec.ID, err.Error())
	}
	published = true
	i.setProgress(rec.ID, installProgress{Active: false, Done: true, Percent: 100, Step: "Complete"})
	return nil
}

func (i *packageInstaller) buildNPM(ctx context.Context, rec record, publish func(string) error) error {
	i.setProgress(rec.ID, installProgress{Active: true, Percent: 20, Step: "Creating isolated Node environment..."})
	if err := os.MkdirAll(i.nodeRoot, 0700); err != nil {
		return i.failProgress(rec.ID, "Cannot create Node environment directory.")
	}
	dir, err := os.MkdirTemp(i.nodeRoot, rec.ID+"-")
	if err != nil {
		return i.failProgress(rec.ID, "Cannot create Node environment directory.")
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(dir)
		}
	}()
	spec := rec.Source.Package + "@" + rec.Source.Version
	i.setProgress(rec.ID, installProgress{Active: true, Percent: 50, Step: "Installing " + spec + "..."})
	if _, err := runInstallerCmd(ctx, dir, i.npm, "install", "--prefix", dir, "--no-save", "--ignore-scripts", spec); err != nil {
		return i.failProgress(rec.ID, fmt.Sprintf("Could not install %s. Check network connectivity and package availability.", spec))
	}
	i.setProgress(rec.ID, installProgress{Active: true, Percent: 85, Step: "Verifying entry point..."})
	binName := rec.Source.Entrypoint
	if binName == "" {
		parts := strings.Split(rec.Source.Package, "/")
		binName = parts[len(parts)-1]
	}
	if runtime.GOOS == "windows" {
		binName += ".cmd"
	}
	path := filepath.Join(dir, "node_modules", ".bin", binName)
	if validateExecutable(path) != nil {
		return i.failProgress(rec.ID, "Installed npm binary is missing.")
	}
	if err := publish(path); err != nil {
		return i.failProgress(rec.ID, err.Error())
	}
	published = true
	i.setProgress(rec.ID, installProgress{Active: false, Done: true, Percent: 100, Step: "Complete"})
	return nil
}

func (i *packageInstaller) failProgress(id, msg string) error {
	i.setProgress(id, installProgress{Active: false, Done: false, Percent: 0, Step: "Failed", Error: msg})
	return errors.New(msg)
}

func summarizeInstallError(requirement, diag string) string {
	lines := strings.Split(strings.TrimSpace(diag), "\n")
	for idx := len(lines) - 1; idx >= 0; idx-- {
		line := strings.TrimSpace(lines[idx])
		if strings.HasPrefix(line, "ERROR:") {
			if len(line) > 220 {
				line = line[:220]
			}
			return fmt.Sprintf("Could not install %s: %s", requirement, line)
		}
	}
	return fmt.Sprintf("Could not install %s. Check network connectivity and package availability.", requirement)
}

func runInstallerCmd(ctx context.Context, dir, bin string, args ...string) (string, error) {
	// #nosec G204 -- bin is host python/npm or isolated venv python; args are fixed.
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = installerEnv()
	var diag installDiagnostic
	cmd.Stderr = &diag
	err := cmd.Run()
	return diag.text, err
}

func installerEnv() []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"TEMP=" + os.TempDir(),
		"TMP=" + os.TempDir(),
		"TMPDIR=" + os.TempDir(),
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
	}
	if runtime.GOOS == "windows" {
		env = append(env, "SystemRoot="+os.Getenv("SystemRoot"), "USERPROFILE="+os.Getenv("USERPROFILE"))
	} else {
		env = append(env, "HOME="+os.Getenv("HOME"))
	}
	return env
}
