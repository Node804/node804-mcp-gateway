# Current agent context

Refreshed after reviewing Grok/Claude's external work and completing Michael's
subsequently authorized three review fixes.
This file is a recovery snapshot, not new authorization or deployment evidence.
Read AGENTS.md and verify the working tree before resuming implementation.

## Checkout and authority

- Repository: `C:/Users/Michael/Repos/Node804/mcp-gateway`.
- Branch: `feature/gateway-connection`.
- Gateway checkpoint: `89f0af4`, including the management UI, generic installed
  stdio execution and the gateway review fixes.
- Laravel Go is accepted under [ADR 0001](decisions/0001-use-laravel-go.md).
  The one-process/two-listener, store-backed gateway design is recorded as
  accepted under [ADR 0002](decisions/0002-gateway-reads-management-store.md).
  The external approval wording is retained in that ADR/spec, not reconstructed
  from the earlier Codex chat.
- Michael authorized general installed stdio support after the gateway review fixes.
  See [installed stdio servers](specs/installed-stdio.md) for the current contract.
  The follow-up Freshservice integration uses the installed Codex client and
  verifies distinct API keys and live tool-grant revocation against loopback HTTPS.
  See [the test instructions](../README.md#freshservice-with-the-codex-client).

## Current implementation — do not restart earlier work

- NODE804 logo, orange/dark-green palette, locally bundled fonts, light/dark/
  system themes and remembered browser preference are present.
- Registration supports the six-entry NODE804 catalog, uvx, pip, npm/npx,
  HTTPS/SSH Git, Docker and local executables. Source metadata and structured
  launch plans persist; registering does not install or execute anything.
- Generic sources have generic environment/secret and tool-role forms. HPE MSA
  keeps its dedicated profile; old encrypted registrations remain readable.
- The new gateway connection reads current enabled registrations/configuration/
  role grants from the same management database through `gateway.Source`.
- `cmd/gateway` runs two loopback listeners: management on 8080, MCP on 8081.
  Browser sessions and agent bearer tokens remain separate authentication paths.
- Management now includes server serving states, Enable/Disable, one-time-issued
  in-memory local test tokens, revocation and metadata-only call activity.
- Local executable is the default registration source. Its generic environment
  and role grants serve installed stdio servers. Explicit administrator discovery
  imports tool names with empty grants. Agent discovery filters upstream schemas
  by role and tool calls forward arguments. The HPE preset and legacy records
  retain the MSA configuration adapter and fixed Python module arguments.
  Package, repository and container sources still persist launch plans.
- Command/mode/profile changes clear stored approval and Enabled atomically.
  Restoring an old path never restores approval. Upstream application errors
  become fresh generic-only tool errors before serialization.

## Review and known issues

Read [the 2026-12-13 review](reviews/2026-12-13-gateway-connection.md) before
changing the runtime or registration flow. Its three confirmed findings were
resolved under [the authorized fix specification](specs/gateway-review-fixes.md):

1. Installed HPE browser registrations now reach Ready to enable.
2. A → B → A executable edits leave approval withdrawn across restart.
3. Upstream application-error diagnostics and structured data are discarded.

Two contract questions remain: empty discovery versus identical refusal for an
ungranted server, and retention of exact historical command approvals.

Independent regressions reproduced each defect before implementation; they now
pass, and fresh follow-up review found no remaining defects in that scope.
Further high-risk changes require the scope and refusal tests in AGENTS.md.

## Verification snapshot

`./scripts/check-msa.ps1` exited 0 after the fixes, including the full
`check.ps1`, actual token expiry, both real-Python loopback integrations without
skips, the demonstration and Go/Python vulnerability scans. Focused independent
regressions and reviewer checks also passed. Fresh browser QA verified the
installed-source form, disabled custom arguments, saved synthetic shared endpoint
and Ready to enable with the canonical command. The temporary preview was stopped;
no real array was contacted. Exact commands and durations are in the fix spec.

No remote CI result, Linux runtime result or race-detector evidence was added.

## Entry points for further work

- Current behavior: README “What works today”, checked against the code.
- Feature contract: docs/specs/gateway-connection.md.
- Bridge and enable/token workflows: internal/management/serving.go.
- Runtime auth/policy/calls: internal/gateway/gateway.go, auth.go, runtime.go.
- Independent acceptance tests: internal/management/gateway_connection_acceptance_test.go
  and cmd/gateway/main_acceptance_test.go.
- Review regressions: internal/management/review_fixes_acceptance_test.go and
  internal/gateway/error_sanitization_test.go.
- Current rules and production gaps: AGENTS.md and docs/security.md.

OIDC, package installation, public listeners, write tools,
production key custody and OS process isolation are still not implemented.
Use synthetic data only and do not read existing storage keys or real secrets.
