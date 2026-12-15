# Evidence: ADR 0003 Generic installed stdio servers use explicit command approval, per-user credential isolation, and sanitized upstream errors

- **ADR:** [0003-installed-stdio-isolation](../decisions/0003-installed-stdio-isolation.md)

## 2026-12-13: Acceptance, review-fix, and Codex client verification

- **Spec and criteria:** [installed-stdio](../specs/installed-stdio.md), [gateway-review-fixes](../specs/gateway-review-fixes.md)
- **Revision:** `89f0af4` and `427f9dd` on `feature/gateway-connection` (verified again at `fc0b7d4`)
- **Tests:**
  - `internal/management/gateway_connection_acceptance_test.go`: `TestInstalledStdioWithIndependentToolAndEnvironment`
  - `internal/management/review_fixes_acceptance_test.go`: `TestReviewFixCommandApprovalDoesNotResurrect`
  - `internal/gateway/error_sanitization_test.go`: `TestReviewFixApplicationErrorSanitizedAtMCPBoundary`
  - `internal/management/freshservice_codex_test.go`: `TestFreshserviceCodexClient`
- **Command and result:** `./scripts/check.ps1` exited `0` (all unit/acceptance tests pass); `TestFreshserviceCodexClient` passed separately with `MCP_GATEWAY_CODEX_EXE` and `MCP_GATEWAY_FRESHSERVICE_EXE` set.
- **Confirmed:** Exact-command approval, non-resurrection of old approvals, per-user API key isolation, live grant revocation against Codex, and upstream `IsError` sanitization.
- **Contradicted:** none observed
- **Learned:** Generic stdio requires explicit `Discover tools` after `Enable` so ungranted tools stay invisible by default.
- **Not tested or built:** Linux process-group/container isolation and write-tool idempotency.
- **Owner follow-up:** Michael to review and mark `Accepted` if the contract is final.
