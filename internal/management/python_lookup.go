package management

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func findHostPython() string {
	if runtime.GOOS == "windows" {
		if p := findWindowsPython(); p != "" {
			return p
		}
	}
	if p := findUVPython(); p != "" {
		return p
	}
	return findExecutable("python3.14", "python3.13", "python3", "python")
}

func findWindowsPython() string {
	pyLauncher := findExecutable("py")
	if pyLauncher == "" {
		return ""
	}
	if out, err := exec.Command(pyLauncher, "-0p").Output(); err == nil { // #nosec G204 -- pyLauncher resolved from PATH; fixed flag.
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "3.13") && !strings.Contains(line, "3.14") {
				continue
			}
			if fields := strings.Fields(line); len(fields) > 0 {
				if abs, err := filepath.Abs(fields[len(fields)-1]); err == nil && validateExecutable(abs) == nil {
					return abs
				}
			}
		}
	}
	// #nosec G204 -- pyLauncher is resolved from PATH; args are fixed version flags.
	if out, err := exec.Command(pyLauncher, "-3", "-c", "import sys; print(sys.executable)").Output(); err == nil {
		if abs := strings.TrimSpace(string(out)); abs != "" && validateExecutable(abs) == nil {
			return abs
		}
	}
	return ""
}

func findUVPython() string {
	uv := findExecutable("uv")
	if uv == "" {
		return ""
	}
	if out, err := exec.Command(uv, "python", "find", ">=3.13").Output(); err == nil { // #nosec G204 -- uv resolved from PATH; fixed args.
		if abs := strings.TrimSpace(string(out)); abs != "" && validateExecutable(abs) == nil {
			return abs
		}
	}
	return ""
}
