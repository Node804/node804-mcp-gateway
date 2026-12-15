# Spike security boundaries

This is synthetic-data evaluation code, including the real Python HPE MSA server
against a loopback simulator. Proposed security owner: Michael, pending
confirmation for the production project. No live IT systems or production secrets.

## Assets and trust boundaries

The management UI now persists encrypted server registrations, configuration
and role grants in a separate schema in its local SQLite database. The entry
point binds loopback only. A password provided at startup is bcrypt-hashed using
Laravel's hasher; it is not written to the database. Browser sessions are opaque,
hashed in memory, rotated at login, revocable at logout and expire after one hour.
Writes require a session CSRF token and pass origin protection. Login failures
are limited to five per IP per 15 minutes. Sessions do not survive restart.

The Windows development launcher protects the database key using current-user
DPAPI. This is local development custody, not a production recovery/rotation
design. Saving a registration, configuration, role grant or approval starts no process.
For generic installed servers an authenticated administrator can explicitly
discover tool names after Enable, using a selected configuration owner. Imported
names have empty grants. Agent discovery and calls use the caller's grants and
configuration. Operators must trust the executable and any tool they grant.
Named owners are configuration
subjects only. Administrator passwords are entered at the terminal, not in URLs.

Bearer credentials identify fixture users. Upstream API keys and configuration
are stored as encrypted SQLite payloads. A separate in-memory key decrypts them.
The HTTP caller is untrusted; registration definitions are developer-controlled.
Child MCP processes and their results are untrusted, despite using a safe fixture.
Neither tool metadata nor returned text can add grants or launch other commands.

## Protections exercised

Authentication precedes process launch; session headers do not authenticate.
Tokens from another issuer instance, expired tokens and revoked tokens fail.
Role grants restrict discovery and invocation; no writes are registered.
Owner-bound ciphertext prevents changing row ownership to reveal another key.
Missing personal configuration never selects the global record.
Child processes receive only explicitly constructed environment fields.
Cross-origin POSTs are refused. Results containing the literal configured secret
are refused with a generic error. This last guard is defense in depth, not a
general data-loss-prevention mechanism: encodings or transformed secrets can evade it.

## Built: UI-managed servers over MCP

[Spec](specs/gateway-connection.md) (built 2026-12-12, uncommitted). Each threat below
has a refusal test in `internal/management/gateway_connection_acceptance_test.go`:

- Saved data becoming executable: only an explicit approval of the exact
  command enables a server, and changing the command withdraws it.
  Withdrawal is persisted atomically: restoring an older executable cannot
  resurrect its approval, including after restart.
- Token handling in the UI: shown once, hashed, short-lived, revocable,
  never in URLs, logs or activity; `global` cannot be a subject.
- Cookie/CSRF and bearer auth sharing an origin: separate MCP listener; the UI
  cookie never authenticates MCP.
- Enumeration: unknown, disabled and ungranted servers/tools refuse identically
  and start no process.
- Stale authorization: grants, disable and revocation are rechecked at call time.
- Credential crossover in per-user mode: no fallback to global or other users.
- Call audit leaking data: records metadata only, scanned for secrets in tests.
- Shared caching of per-caller tool lists: results are `private` with no TTL
  and responses `no-store` (`TestToolListIsPrivateAndNotCached`).
- Application-error diagnostic leakage: upstream `IsError` results become fresh
  generic-only tool errors, discarding content, metadata and structured data.
  The approval and error regressions are recorded in the
  [review-fix evidence](specs/gateway-review-fixes.md).

Remaining limits: HTTP-level refusals (401, 403 for unserved servers) are not
audited; an audit write failure does not block the call; external OIDC is
verified against a loopback test IdP (live external IdP verification pending),
and `-dev-local-auth` uses in-memory test tokens.

## Open work before production

| Gap | Required next evidence | Proposed owner / deadline |
| --- | --- | --- |
| OIDC and MCP OAuth interoperability | Loopback test-IdP OIDC PKCE + RFC 9728 + JWT/JWKS built; verify against real external issuer before production | Michael / before stack adoption for production |
| Framework identity and authorization integration | Replace fixture issuer; evaluate framework policies and deny behavior | Michael / before production design approval |
| Real hardware behavior | Real HPE MSA stdio and fixed/user policies passed with a simulator; hardware-specific behavior remains unverified | Michael / before real IT connectivity |
| Runtime isolation | Linux process groups/container cleanup, resource/egress controls and malicious-child tests | Michael / before real IT connectivity |
| Key lifecycle | External key custody, rotation, restore, permissions and backups | Michael / before storing real keys |
| Audit / write safety | Attributed metadata without secrets; explicitly approved write tools and durable retry semantics | Michael / before writes are enabled |
| Development assurance | Independent tests/review, secret and static security scans, a first green CI run on GitHub (workflow added, not yet run) and branch protection requiring it | Michael / before production harness is claimed |
| Race detector | C toolchain or Linux CI run with race instrumentation | Michael / before concurrent production operation |

These are pending requirements, not accepted risks. No ASVS compliance or Agent804
level is earned by this experiment. Production requirements should select a
versioned ASVS baseline and threat-model the final deployment.
