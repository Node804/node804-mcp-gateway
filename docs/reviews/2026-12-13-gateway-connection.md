# Review: externally completed gateway connection

Reviewed 2026-12-13 at Michael's request to review Grok/Claude's completed work
and refresh Codex's project context. This is a review, not implementation approval.

## Scope and revision

Branch: `feature/gateway-connection`.
Base: `aad2888492186cc552d46748c33f0b17d1813977`, plus the tracked working-tree
diff and untracked gateway-connection implementation, tests, spec and ADR.
The preceding committed application is `6a46df5`; `aad2888` normalizes LF endings.

Authoritative contract: [gateway connection spec](../specs/gateway-connection.md),
[ADR 0002](../decisions/0002-gateway-reads-management-store.md), `AGENTS.md`,
README's current behavior and [security boundaries](../security.md).

A fresh Codex reviewer inspected the change without inheriting author conclusions.
The primary session recovered context, verified checks and wrote this report.
Authors are attributed to Grok and Claude by Michael; exact model versions and
their external conversations were not available. No application code was changed
as part of this review. Context/review documentation is a separate requested edit.

## Findings

### P1: Browser registration cannot create a runnable HPE MSA server

`internal/management/serving.go:30` accepts only an empty `Source.Kind` as runnable.
The visible form in `internal/management/templates/registration.html:5` always
submits a nonempty kind. Catalog HPE stays non-runnable; Local executable clears
the catalog ID and is not classified as MSA. A fresh browser user therefore
cannot create a server that reaches Enable, even with a valid installed Python.

The acceptance helper in `gateway_connection_acceptance_test.go:396` posts no
`source_kind`, creating the legacy shape instead of using the actual form.
Existing legacy registrations can work, which explains the green integration test.

Required regression: register installed HPE MSA through the actual displayed
source fields, save configuration and grants, and reach Ready to enable/Enabled.

### P2: Restoring an earlier executable path restores old approval

`internal/management/serving.go:77` derives approval by comparing the current
command with `Approved`; `internal/management/forms.go:110` updates the executable
without clearing approval or the enabled flag. Enable path A, save path B, then
save path A: the server becomes Enabled without another explicit Enable action.

This contradicts criterion 5 and the documented rule that a changed command
withdraws approval. It is an administrator workflow defect, not an assertion
that an unprivileged caller can edit settings.

Required regression: A → B → A must remain unapproved until a new explicit Enable.

### P2: Upstream application errors are returned without generic sanitization

`internal/gateway/runtime.go:76` returns an `IsError` result unchanged after the
literal-password check. An upstream application error containing a host, local
path or username reaches the agent, contrary to criterion 19's generic-error
contract. Existing upstream-error fixtures terminate the process rather than
returning a valid MCP application-error result.

Required regression: return an upstream `IsError` diagnostic containing synthetic
host/path/user values and assert the agent receives only the generic error,
while Activity records the upstream-error outcome without diagnostic contents.

## Contract questions, not additional confirmed defects

- A token with no role matching an enabled server can initialize and receive an
  empty tool list, whereas a nonexistent/disabled server returns HTTP 403
  (`internal/gateway/gateway.go:189`). README/security text claims identical
  refusals for ungranted servers, while the numbered criterion explicitly names
  ungranted tools. Resolve whether empty discovery or identical server refusal
  is intended, then align behavior, tests and documentation.
- Activity records actor/server/time and “Server enabled”, while the exact
  approved command is retained only in the mutable encrypted server record.
  Clarify whether approval history must retain earlier exact commands after
  subsequent approvals. Do not infer a retention requirement from this review.

## Fresh verification

- `./scripts/check.ps1`: exit 0 on Windows with Go 1.27.5. Formatting, module
  verification, vet, all default tests and govulncheck passed; scan reported
  `No vulnerabilities found.` Management suite: 78.520s, including the 62.77s
  real token-expiry test. Both real-Python tests visibly skipped in this run.
- Then, with `MCP_GATEWAY_MSA_PYTHON` pointing to the prepared local interpreter:
  `go test -count=1 -v -run 'TestGatewayConnectionRealHPEMSAThroughUI|TestRealHPEMSAIntegration' ./internal/management ./internal/msaspike`
  exited 0. Real UI-to-MCP integration: 6.24s; existing MSA integration: 7.12s.
  Both used synthetic credentials and loopback simulators.
- Fresh reviewer ran the focused cache, timeout, enable-state, refusal and
  audit/error tests; all passed. The gaps above remain untested by those cases.
- No new browser QA, Python advisory audit, Linux runtime execution, race
  instrumentation or remote CI verification was performed in this review.

Checked clean within scope: authentication before server lookup, live grant and
revocation checks, Disable application, per-user configuration isolation,
explicit child environments, bounded calls, temporary-directory cleanup paths,
private tool-list caching and sanitized unknown tool names in audit records.

No fix, commit, push, deployment, key read or live infrastructure access was
performed. A green suite does not resolve these review findings or replace human
review. Next implementation work needs refusal tests and the authorization
required by AGENTS.md for these high-risk areas.

## Resolution after authorization

Michael subsequently authorized “Proceed with the fixes”. All three confirmed
findings are corrected in the uncommitted working tree; the original findings
above describe the reviewed pre-fix state. Independent regressions reproduced
each failure before implementation and pass after it. A fresh follow-up review
found no remaining scoped defects. The full Windows check, both real-Python
loopback integrations, Go/Python advisory scans and the actual installed-source
browser journey passed. See [fix specification and evidence](../specs/gateway-review-fixes.md)
for commands, test names and limits. The two contract questions remain open.
