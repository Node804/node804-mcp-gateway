package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	maxSourceLines       = 350
	maxTestLines         = 400
	maxFuncLines         = 120
	maxFuncComplexity    = 15
	dupWindowStatements  = 12
	rootInstructionLimit = 200
	nestInstructionLimit = 150
)

// Reviewed legacy exceptions (see docs/maintainability.md).
var fileLineBaseline = map[string]int{
	"internal/management/gateway_connection_acceptance_test.go": 1556,
}

var funcComplexityBaseline = map[string]int{
	"cmd/gateway/main.go:run": 16,
	"internal/gateway/error_sanitization_test.go:TestReviewFixApplicationErrorSanitizedAtMCPBoundary":                20,
	"internal/gateway/profiles.go:prepareChild":                                                                      26,
	"internal/gateway/store_test.go:TestEncryptedPersistenceAndIntegrity":                                            17,
	"internal/management/app.go:(*App).dispatch":                                                                     33,
	"internal/management/app_test.go:TestManagementAuthenticationAndWriteBoundaries":                                 19,
	"internal/management/app_test.go:TestManagementConfigurationAndGrantsSurviveRestart":                             21,
	"internal/management/forms.go:(*App).saveSettings":                                                               16,
	"internal/management/forms.go:(*App).saveConfiguration":                                                          26,
	"internal/management/freshservice_codex_test.go:runFreshserviceCalls":                                            16,
	"internal/management/gateway_connection_acceptance_test.go:(*gcHarness).issue":                                   16,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionEnableStatesAndRefusals":         21,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionTokensIssueListRevokeAndRestart": 20,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionDiscoveryAndIdenticalRefusals":   16,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionCredentialModesAndIsolation":     17,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionChildProcessAuditAndErrors":      36,
	"internal/management/gateway_connection_acceptance_test.go:TestInstalledStdioWithIndependentToolAndEnvironment":  18,
	"internal/management/generic.go:(*App).saveGenericConfiguration":                                                 24,
	"internal/management/generic.go:(*App).discover":                                                                 18,
	"internal/management/pages.go:(*App).detail":                                                                     21,
	"internal/management/serving.go:(storeSource).Lookup":                                                            16,
	"internal/management/sources.go:parseSource":                                                                     64,
	"internal/management/sources.go:launchPlan":                                                                      16,
	"internal/management/sources_acceptance_test.go:TestSourceRegistrationBrandingAndPersistence":                    21,
	"internal/management/sources_acceptance_test.go:assertThemeControls":                                             17,
	"internal/msaspike/run.go:Run":                                                                                   31,
}

var funcLineBaseline = map[string]int{
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionEnableStatesAndRefusals":       130,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionDiscoveryAndIdenticalRefusals": 146,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionCredentialModesAndIsolation":   130,
	"internal/management/gateway_connection_acceptance_test.go:TestGatewayConnectionChildProcessAuditAndErrors":    152,
	"internal/management/sources.go:parseSource":                                                                   138,
	"internal/msaspike/run.go:Run": 151,
}

type codeWindow struct {
	file string
	line int
}

var mdLinkRe = regexp.MustCompile(`\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]+)?\)`)

func checkInstructions(root string) error {
	fmt.Println("==> instruction line-budget and link check")
	var issues []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return err
		}
		if base := d.Name(); base == "AGENTS.md" || base == "CLAUDE.md" || base == "GEMINI.md" {
			issues = append(issues, checkInstructionFile(root, path)...)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(issues) > 0 {
		return fmt.Errorf("instruction check failed:\n  %s", strings.Join(issues, "\n  "))
	}
	return nil
}

func checkInstructionFile(root, path string) []string {
	rel, _ := filepath.Rel(root, path)
	rel = filepath.ToSlash(rel)
	// #nosec G304 -- path comes from WalkDir under repo root.
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", rel, err)}
	}
	limit := nestInstructionLimit
	if rel == "AGENTS.md" {
		limit = rootInstructionLimit
	}
	var issues []string
	if lines := countLines(data); lines > limit {
		issues = append(issues, fmt.Sprintf("%s: %d lines exceeds %d-line budget; move detail to docs/ and link it", rel, lines, limit))
	}
	dir := filepath.Dir(path)
	for _, m := range mdLinkRe.FindAllSubmatch(data, -1) {
		target := string(m[1])
		if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		// #nosec G703 -- link target is resolved from repository instruction files for existence check only.
		if _, statErr := os.Stat(filepath.Join(dir, filepath.FromSlash(target))); statErr != nil {
			issues = append(issues, fmt.Sprintf("%s: broken link %q; fix path or create target", rel, target))
		}
	}
	return issues
}

func checkMaintainability(root string) error {
	fmt.Println("==> maintainability limits (file size, complexity, function size, duplication)")
	var issues []string
	seenWindows := map[string]codeWindow{}
	fset := token.NewFileSet()
	for _, top := range []string{"cmd", "internal", "scripts"} {
		topPath := filepath.Join(root, top)
		if _, err := os.Stat(topPath); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(topPath, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return err
			}
			fileIssues, parseErr := checkGoFile(fset, root, path, seenWindows)
			if parseErr != nil {
				return parseErr
			}
			issues = append(issues, fileIssues...)
			return nil
		})
		if err != nil {
			return err
		}
	}
	if len(issues) > 0 {
		return fmt.Errorf("maintainability check failed:\n  %s", strings.Join(issues, "\n  "))
	}
	return nil
}

func checkGoFile(fset *token.FileSet, root, path string, seen map[string]codeWindow) ([]string, error) {
	rel, _ := filepath.Rel(root, path)
	rel = filepath.ToSlash(rel)
	// #nosec G304 -- path comes from WalkDir under repo root.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var issues []string
	limit := fileLineLimit(rel)
	if lines := countLines(data); lines > limit {
		issues = append(issues, fmt.Sprintf("%s: %d lines exceeds %d-line limit; split into focused files", rel, lines, limit))
	}
	file, err := parser.ParseFile(fset, path, data, 0)
	if err != nil {
		return nil, err
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		issues = append(issues, checkFuncMetrics(fset, rel, fn, seen)...)
	}
	return issues, nil
}

func fileLineLimit(rel string) int {
	if base, ok := fileLineBaseline[rel]; ok {
		return base
	}
	if strings.HasSuffix(rel, "_test.go") {
		return maxTestLines
	}
	return maxSourceLines
}

func checkFuncMetrics(fset *token.FileSet, rel string, fn *ast.FuncDecl, seen map[string]codeWindow) []string {
	var issues []string
	name := funcKey(rel, fn)
	compLimit := maxFuncComplexity
	if base, ok := funcComplexityBaseline[name]; ok {
		compLimit = base
	}
	if comp := cyclomatic(fn.Body); comp > compLimit {
		issues = append(issues, fmt.Sprintf("%s: cyclomatic complexity %d exceeds %d; extract helper functions", name, comp, compLimit))
	}
	fnLimit := maxFuncLines
	if base, ok := funcLineBaseline[name]; ok {
		fnLimit = base
	}
	if fnLines := fset.Position(fn.End()).Line - fset.Position(fn.Pos()).Line + 1; fnLines > fnLimit {
		issues = append(issues, fmt.Sprintf("%s: %d lines exceeds %d-line limit; split function", name, fnLines, fnLimit))
	}
	if !strings.HasSuffix(rel, "_test.go") {
		issues = append(issues, checkFuncDup(fset, rel, fn.Body, seen)...)
	}
	return issues
}

func checkFuncDup(fset *token.FileSet, rel string, body *ast.BlockStmt, seen map[string]codeWindow) []string {
	if len(body.List) < dupWindowStatements {
		return nil
	}
	stmts := make([]string, 0, len(body.List))
	lines := make([]int, 0, len(body.List))
	for _, stmt := range body.List {
		var buf bytes.Buffer
		_ = printer.Fprint(&buf, fset, stmt)
		stmts = append(stmts, strings.Join(strings.Fields(buf.String()), " "))
		lines = append(lines, fset.Position(stmt.Pos()).Line)
	}
	for i := 0; i <= len(stmts)-dupWindowStatements; i++ {
		key := strings.Join(stmts[i:i+dupWindowStatements], "\n")
		if prev, ok := seen[key]; ok {
			if prev.file != rel || prev.line != lines[i] {
				return []string{fmt.Sprintf("%s:%d duplicates %s:%d (%d statements); extract a shared helper", rel, lines[i], prev.file, prev.line, dupWindowStatements)}
			}
			continue
		}
		seen[key] = codeWindow{file: rel, line: lines[i]}
	}
	return nil
}

func funcKey(rel string, fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return rel + ":" + fn.Name.Name
	}
	var recv string
	switch t := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			recv = "(*" + id.Name + ")."
		}
	case *ast.Ident:
		recv = "(" + t.Name + ")."
	}
	return rel + ":" + recv + fn.Name.Name
}

func cyclomatic(node ast.Node) int {
	c := 1
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			c++
		case *ast.CaseClause:
			if x.List != nil {
				c++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				c++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				c++
			}
		}
		return true
	})
	return c
}

func skipDir(name string) bool {
	return slices.Contains([]string{".git", ".spike", "storage", "bin", "node_modules"}, name)
}

func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte("\n"))
	if !bytes.HasSuffix(data, []byte("\n")) {
		n++
	}
	return n
}
