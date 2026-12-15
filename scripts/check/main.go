package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	staticcheckPkg = "honnef.co/go/tools/cmd/staticcheck@v0.8.2"
	gosecPkg       = "github.com/securego/gosec/v2/cmd/gosec@v2.30.0"
	govulncheckPkg = "golang.org/x/vuln/cmd/govulncheck@v1.11.0"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "check failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	steps := []func() error{
		checkFormat,
		func() error { return checkInstructions(".") },
		func() error { return runCmd("go", "mod", "verify") },
		func() error { return runCmd("go", "vet", "./...") },
		func() error { return runCmd("go", "run", staticcheckPkg, "./...") },
		func() error { return checkMaintainability(".") },
		func() error { return checkSecrets(".") },
		func() error { return runCmd("go", "run", gosecPkg, "./...") },
		func() error { return runCmd("go", "run", govulncheckPkg, "./...") },
		runTests,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func runCmd(name string, args ...string) error {
	fmt.Printf("==> %s %s\n", name, strings.Join(args, " "))
	// #nosec G204 -- fixed check commands and pinned Go tool packages only.
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func checkFormat() error {
	fmt.Println("==> gofmt -l cmd internal scripts")
	out, err := exec.Command("gofmt", "-l", "cmd", "internal", "scripts").CombinedOutput()
	if err != nil {
		return fmt.Errorf("gofmt failed: %w\n%s", err, out)
	}
	if unformatted := strings.TrimSpace(string(out)); unformatted != "" {
		return fmt.Errorf("unformatted Go files (run gofmt -w on them):\n%s", unformatted)
	}
	return nil
}
