# Management UI — first increment

Authorized by Michael's request to adopt Laravel Go and start the management UI.
Stack decision: [0001](../decisions/0001-use-laravel-go.md).

Status: Built as the local-development increment described below. Acceptance
tests were authored in a separate context before implementation. Evidence is
recorded in [0001](../evidence/0001-laravel-go.md).

## Observable behavior

- A running local application has a login page, overview, server list, registration
  form, server detail/configuration/access pages and activity history.
- Only an authenticated administrator can view or change management data.
  Sessions rotate on login, expire and can be logged out. POSTs require a valid
  CSRF token and cross-origin requests fail. Repeated login failures are limited.
- Register a named HPE MSA server using an absolute Python executable path and
  global or per-user configuration. Persist changes across application restart.
- Save shared endpoint/CA settings and global or named-user credentials in
  encrypted SQLite records. A blank password preserves the saved value; passwords
  never appear in HTML, redirects, validation errors or activity records.
- For per-user mode the endpoint/CA are fixed globally and personal credentials
  cannot override them. Switching credential mode is refused after configuration
  exists, avoiding implicit conversion of private credentials to shared ones.
- Configure role grants independently for server_status, list_arrays and
  check_connectivity. No selected roles means that tool is disabled.
- Record successful registration, configuration and role changes with actor,
  action, server and timestamp, without credential values.
- Empty/error/success states are usable. HTML is escaped and layouts adapt to
  desktop and narrow screens. No remote font, analytics or frontend build.

## Boundaries

This increment manages durable configuration; it does not start MCP subprocesses
from a browser, expose a public gateway listener, claim connection health or add
OIDC. “Saved” means saved, not connected. Arbitrary stdio profiles, user sign-in,
token issuance and live hardware execution are later increments.
The administrator can configure synthetic development records only at this stage.

## Implementation plan

1. Record the accepted decision and scope; author HTTP acceptance tests separately.
2. Add encrypted management persistence, authentication and server-side pages.
3. Add a loopback entry point and a Windows launch helper with a DPAPI-protected
   local development key; do not change global runtimes or user account settings.
4. Run acceptance/regression/security checks and inspect browser layouts.
5. Update current behavior and evidence, retaining OIDC/deployment gaps.

No commit, push or deployment is authorized by this work.

## Delivery evidence

The documented journey is implemented in internal/management and cmd/gateway.
Run ./scripts/start-ui.ps1 on Windows, then visit http://127.0.0.1:8080.
The final combined check passed with real MSA integration enabled. Browser
verification used a separate synthetic preview database and found/fixed a narrow
layout overflow. See the linked ADR evidence for commands, timings and limits.
