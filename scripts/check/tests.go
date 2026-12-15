package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

var allowedEmptyTestPackages = map[string]bool{
	"github.com/Node804/mcp-gateway/cmd/spike": true,
}

type testEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

type pkgSummary struct {
	discovered, passed, failed, skipped int
}

func runTests() error {
	fmt.Println("==> go test -count=1 -json ./...")
	cmd := exec.Command("go", "test", "-count=1", "-json", "./...")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	counts, failLines := parseTestStream(stdout)
	waitErr := cmd.Wait()
	return reportTestCounts(counts, failLines, waitErr)
}

func parseTestStream(r io.Reader) (map[string]*pkgSummary, []string) {
	counts := map[string]*pkgSummary{}
	var failLines []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var ev testEvent
		if json.Unmarshal(scanner.Bytes(), &ev) != nil || ev.Package == "" {
			continue
		}
		s := counts[ev.Package]
		if s == nil {
			s = &pkgSummary{}
			counts[ev.Package] = s
		}
		recordTestEvent(s, ev)
		if ev.Action == "output" && (strings.Contains(ev.Output, "--- FAIL:") || strings.Contains(ev.Output, "FAIL\t")) {
			failLines = append(failLines, strings.TrimSpace(ev.Output))
		}
	}
	return counts, failLines
}

func recordTestEvent(s *pkgSummary, ev testEvent) {
	if ev.Test == "" || strings.Contains(ev.Test, "/") {
		return
	}
	switch ev.Action {
	case "run":
		s.discovered++
	case "pass":
		s.passed++
	case "fail":
		s.failed++
	case "skip":
		s.skipped++
	}
}

func reportTestCounts(counts map[string]*pkgSummary, failLines []string, waitErr error) error {
	pkgs := make([]string, 0, len(counts))
	for p := range counts {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	var empty []string
	for _, p := range pkgs {
		s := counts[p]
		fmt.Printf("  %-52s discovered=%d passed=%d skipped=%d failed=%d\n", p, s.discovered, s.passed, s.skipped, s.failed)
		if s.discovered == 0 && !allowedEmptyTestPackages[p] {
			empty = append(empty, p)
		}
	}
	if waitErr != nil {
		if len(failLines) > 0 {
			return fmt.Errorf("tests failed:\n  %s", strings.Join(failLines, "\n  "))
		}
		return fmt.Errorf("go test failed: %w", waitErr)
	}
	if len(empty) > 0 {
		return fmt.Errorf("packages with 0 discovered tests: %s", strings.Join(empty, ", "))
	}
	return nil
}
