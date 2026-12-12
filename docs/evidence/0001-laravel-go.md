# Evidence for Laravel Go adoption

2026-12-12: User ran both demos and scripts/check-msa.ps1 successfully and pasted
the results in this chat, then explicitly accepted Laravel Go. See
[foundation findings](../findings.md) and [MSA integration](../hpe-msa-spike.md)
for implementation scope, commands, dependency versions and known limits.

Management UI evidence will be appended after implementation and verification.

2026-12-12 — Management UI first increment:

- Uncommitted implementation is on feature/management-ui. Independent acceptance
  tests were authored from docs/specs/management-ui.md before implementation;
  initial red was the expected missing implementation package. The first routing
  integration failed because Laravel does not accept Go ServeMux's /{$} spelling;
  using Laravel's root-route spelling resolved it without weakening the tests.
- Five management test functions now pass: independent login/write-boundary and
  persistence journeys, plus supporting expiry, login-throttling, global-mode,
  mode-change refusal and wrong-key checks. No password is returned through a
  management read API. Blank-password preservation is currently observed through
  the configured indicator; no independent decrypted-value recovery assertion.
- Final ./scripts/check-msa.ps1 exited 0. Formatting, module verification, vet,
  management tests (3.369s), gateway tests (2.695s), real Python MSA integration
  (4.124s), both demos and Go/Python vulnerability scans passed.
- A separate read-only review found no confirmed defect. Its own check passed
  tests/vet but could not run govulncheck due sandbox DNS resolution; that attempt
  is not reported as a clean scan. The primary session's authorized network run
  completed both scans successfully.
- Browser checks exercised local login, empty overview, registration, shared
  configuration save, owner selection, access controls page and activity history.
  Checked desktop and narrow layouts. Fixed mobile tabs and screen-reader-label
  overflow; final narrow access page measured documentWidth 268, viewport 278.
  Table columns remain horizontally scrollable within their own container.
- The Windows DPAPI launcher started successfully and reopened the same encrypted
  preview database after restart. Old browser sessions required a new login.
  Preview used synthetic credentials and storage/ui-preview.sqlite; it was stopped
  after verification so port 8080 is available. No default management records
  were seeded, and no configured MCP command was executed through the UI.
- The management entry point cross-compiled for Linux amd64 without cgo
  (29,121,762 bytes before the final CSS-only refinement). Linux execution,
  race instrumentation, OIDC, production key recovery, CI/branch protection and
  human review remain unverified. No commit, push or deployment was performed.
