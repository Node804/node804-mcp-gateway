package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstructionBudgetAndLinks(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("line\n", rootInstructionLimit+1)
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(long), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkInstructions(dir); err == nil {
		t.Fatal("expected instruction budget failure")
	}
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("See [missing](docs/nope.md).\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkInstructions(dir); err == nil {
		t.Fatal("expected broken link failure")
	}
}

func TestSecretScanRejectsPlantedKey(t *testing.T) {
	dir := t.TempDir()
	planted := "const key = \"AKIA" + "IOSFODNN7EXAMPLE\"\n"
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(planted), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkSecrets(dir); err == nil {
		t.Fatal("expected secret scan failure")
	}
}

func TestMaintainabilityRejectsHighComplexity(t *testing.T) {
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "internal", "sample")
	if err := os.MkdirAll(pkgDir, 0750); err != nil {
		t.Fatal(err)
	}
	src := "package sample\nfunc f(x int) int {\n" + strings.Repeat("\tif x > 0 { x++ }\n", maxFuncComplexity) + "\treturn x\n}\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "sample.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkMaintainability(dir); err == nil {
		t.Fatal("expected complexity failure")
	}
}

func TestReportTestCountsRejectsEmptyPackage(t *testing.T) {
	counts := map[string]*pkgSummary{
		"github.com/Node804/mcp-gateway/internal/empty": {discovered: 0},
	}
	if err := reportTestCounts(counts, nil, nil); err == nil {
		t.Fatal("expected empty test package failure")
	}
}
