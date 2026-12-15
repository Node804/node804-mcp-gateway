# Fix the three gateway-connection review findings

Authorized by Michael on 2026-12-13: “Proceed with the fixes”, following the
[review](../reviews/2026-12-13-gateway-connection.md). This explicitly authorizes
these high-risk behavior corrections; no unrelated policy decision is changed.

## Acceptance criteria

1. The actual registration form offers an installed HPE MSA option using a local
   Python executable (`source_kind=hpe-msa-local`). It stores a first-party HPE
   profile and the fixed `-I -m hpe_msa_mcp` argument list. Saving starts nothing.
   With valid synthetic configuration and grants it reaches Ready to enable;
   only explicit Enable makes it callable. Package/catalog registrations remain
   Saved, and ordinary local executables remain generic. Legacy records work.
   Custom arguments cannot change the installed HPE command.
2. Saving a different effective command or credential mode clears approval and
   Enabled atomically with the change. Restoring a previously approved path does
   not restore approval. Unchanged commands, display-name edits, configuration
   and grant changes do not unnecessarily withdraw approval. A new explicit
   Enable remains required after command changes, including after restart.
3. Upstream MCP `IsError` responses never return diagnostic content or structured
   data to an agent. Return only the existing generic upstream failure message;
   classify the call as upstream error in Activity and clean up the process.
   Successful results, secret-result refusal and timeout classifications remain
   covered by their existing regressions.

## Plan and evidence

Built and verified; changes remain uncommitted.

Independent acceptance tests first; retain the observed red failures. Then make
the bounded source/profile, approval-invalidation and error-sanitization fixes.
Run focused tests, the full check, and targeted real-Python loopback integrations;
verify the installed-source form in the browser. Append green evidence here and
update current behavior/context after verification.

Independent regressions failed before implementation: the installed source was
absent/rejected, A → B → A restored Enabled after restart, and application-error
diagnostics escaped. These now pass:

- `TestReviewFixInstalledHPERegistrationJourney`
- `TestReviewFixInstalledSourceRefusalsAndOtherProfiles`
- `TestReviewFixCommandApprovalDoesNotResurrect`
- `TestReviewFixApplicationErrorSanitizedAtMCPBoundary`

`go test -count=1 -v -run '^TestReviewFix' ./internal/management ./internal/gateway`
exited 0. A fresh independent follow-up review found no remaining defects within
the three fixes; its focused gateway/management tests also exited 0.

`./scripts/check-msa.ps1` exited 0 on Windows with Go 1.27.5. This invokes the
complete `check.ps1`: formatting, modules, vet, all tests and govulncheck passed.
Both real-Python integrations ran without skips against loopback simulators
(UI-to-MCP 2.77s, existing integration 4.79s); management suite 84.476s includes
the actual token-expiry test. The real-MSA demonstration passed, all children
were reaped, and Go/Python advisory scans reported no known vulnerabilities.

Fresh browser verification used a temporary database, generated key/password
and synthetic loopback endpoint. The displayed installed source hid/disabled
custom arguments, registered the HPE profile, exposed its editable Python path
and reached Ready to enable with exactly `-I -m hpe_msa_mcp`. Browser QA stopped
before Enable; automated regressions cover Enable and MCP calls. The preview
was stopped. No live array, production secret, Linux runtime, race detector or
remote CI was used or verified.

Out of scope: the review's two contract questions about ungranted server
discovery and historical approval-command retention; OIDC, installation, public
listeners, production targets, commits and deployment.
