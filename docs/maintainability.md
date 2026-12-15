# Maintainability limits and baseline

The repository check (`scripts/check`) enforces these structural limits on all Go
code under `cmd/`, `internal/`, and `scripts/` without modifying files:

- **File size:** `<= 350` lines for non-test files, `<= 400` lines for `*_test.go`.
- **Function size:** `<= 120` lines.
- **Cyclomatic complexity:** `<= 15` per function.
- **Duplication:** flags identical normalized 12-statement windows across non-test functions.

## Reviewed legacy baseline

Pre-adoption files and functions listed in `scripts/check/maintainability.go`
keep their current ceiling so new or worsening code fails without requiring bulk
rewrites up front:

- **File size:** `internal/management/gateway_connection_acceptance_test.go` (1556 lines).
- **Function size / complexity:** existing handlers, parsers, and acceptance test
  functions in `cmd/gateway/main.go`, `internal/gateway/`, `internal/management/`,
  and `internal/msaspike/run.go` recorded in `funcComplexityBaseline` and `funcLineBaseline`.

**Reviewer:** Michael  
**Review condition:** Any new file or function exceeding the standard limits fails
immediately; any baselined item that grows above its recorded ceiling fails.
When a baselined file or function is refactored, lower or remove its baseline entry.
