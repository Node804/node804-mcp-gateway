# Serve UI-managed servers through the gateway

Authorized by Michael's request to "spec the UI-to-gateway connection".
Status: **Built** on 2026-12-12, uncommitted on branch
`feature/gateway-connection`. Michael accepted the criteria and every
suggested default ("Accept all defaults"), then the test author's seven
interpretations ("Accept, implement"). Evidence and limits: [Built](#built-2026-12-12).
Size: large, high-risk (authentication, authorization, encrypted persistence,
subprocess execution). Related decision: [0002](../decisions/0002-gateway-reads-management-store.md).

## Baseline (verified 2026-12-12)

- `internal/gateway` serves `/mcp/{server}` from a fixed `Registrations` map
  passed at startup. Commands must be absolute paths; only the HPE MSA profile
  and the spike fixture are accepted; tools take no arguments. Tokens come
  from an in-memory fixture issuer that only code can call. Configuration is
  read from the gateway's own encrypted `credentials` table.
- `internal/management` stores each server as one encrypted record (ID, name,
  absolute Python path, mode, source, tool → roles, configuration per owner),
  using the same `gateway.Configuration` type. Nothing reads these records at
  run time and no agent can obtain a token.
- `cmd/gateway` runs only the management UI. MCP execution is exercised only
  by `cmd/spike` and `internal/msaspike` with synthetic data.
- Non-MSA catalog, uvx, pip, npm, Git and Docker sources need a package
  install or image pull before they can run. Runtime installation is not built.

## Observable behavior

### Scope

1. Only **HPE MSA registrations** become callable in this increment. Every
   other source stays "Saved" and the UI says why: "Runnable after package
   installation is supported." (Q1)
2. The gateway reads registrations, configuration and grants from the
   management database at request time. There is one store and one key; the
   separate spike `credentials` table is not used by `cmd/gateway`.

### Enabling a server (administrator, management UI)

3. A server detail page shows one of: **Saved** (not enabled), **Needs
   configuration** (lists what is missing, never values), **Ready to enable**,
   **Enabled**, or **Disabled**. Only Enabled servers are served over MCP.
4. "Enable" is a separate, explicit administrator action with CSRF protection.
   It shows the exact command and arguments that will run (for HPE MSA:
   `<python> -I -m hpe_msa_mcp`) and records that approval, with actor and
   time, in Activity. (Q4)
5. Changing the Python path or credential mode of an Enabled server returns it
   to Ready to enable; the old approval no longer applies. Changing
   configuration values or grants does not require re-approval.
6. Enable is refused, with a plain message, when: the Python path no longer
   exists or is not a file; required shared settings are missing; the MSA
   host is not a loopback `host:port` (synthetic only, as in the spike); or
   no tool has any role.
7. Enabling never starts a process, installs anything or contacts the array.
   Management pages still never run configured commands.

### Agent access tokens (administrator, management UI)

8. The administrator can issue a test token for a named subject with chosen
   roles (from roles used in grants) and a lifetime of at most 8 hours
   (default 1 hour). The token is shown exactly once, with copy guidance, and
   is never stored in plain text, logged or put in a URL. (Q2)
9. Issued tokens are listed by subject, roles, expiry and a short non-secret
   identifier, and can be revoked. Revocation applies to the next request,
   including requests on an existing MCP client connection.
10. Tokens do not survive a restart, and the subject `global` cannot be issued.
    The UI states these are local test tokens, not OIDC identities.

### MCP endpoint (agents)

11. MCP is served on its own loopback listener, default `127.0.0.1:8081`, at
    `/mcp/{server-id}`. The entry point refuses a non-loopback MCP address,
    as it does for the UI. (Q3)
12. Every request needs a valid, unexpired, unrevoked bearer token. Missing,
    malformed, expired, revoked or unknown tokens get 401 before any server
    lookup or process start. Session IDs, cookies and query strings never
    authenticate; the UI session cookie is not accepted on the MCP listener.
13. `tools/list` returns only tools whose roles the token holds. Unknown,
    Disabled, Saved or non-existent servers and ungranted tools return the same
    refusal and start no process (no difference between "doesn't exist" and
    "not allowed").
14. `tools/call` rechecks token and grant immediately before execution, using
    the current management data: a grant removed or a server disabled in the
    UI is refused on the next call without restarting anything.
15. In **per-user** mode the call uses the caller's subject's configuration
    plus the shared endpoint/CA. If the subject has no personal configuration
    the call is refused; it never uses another user's or the global
    credentials. In **global** mode every caller uses the global configuration.
16. The child process runs `<python> -I -m hpe_msa_mcp` as an argument list
    (no shell), with an explicitly built environment (nothing inherited from
    the gateway), a temporary per-call directory that is removed afterwards,
    the existing timeout, concurrency cap and input/output limits, and TLS
    verification on.
17. Tool arguments remain empty-only for the three curated MSA tools, as in
    the spike. Results containing the configured password are refused.

### Audit and errors

18. Activity records each MCP call: subject, server, tool, allowed/refused,
    outcome class (ok, refused, config missing, timeout, upstream error) and
    time. It never records arguments, results, tokens or credential values.
    (Q5)
19. Errors returned to agents are generic ("tool access denied", "required
    configuration unavailable", "upstream call failed or timed out") and never
    include paths, hosts, usernames or secrets.

### Preserved

20. `cmd/spike`, `internal/msaspike` and their tests keep passing unchanged.
21. All existing management behavior, refusal and persistence tests pass. A
    database created before this change opens; existing servers start as Saved.

## Agreed choices

All five suggested defaults were accepted; alternatives are kept for context.

- **Q1 Scope**: HPE MSA only now; catalog/uvx sources wait for a separate
  installation spec (it needs network fetches, a package cache and pinned
  hashes). **Agreed: yes.**
- **Q2 Tokens**: issued in the UI, in memory, shown once, max 8 h. Alternative:
  a CLI command, or persisted hashed tokens that survive restart. **Agreed: UI, in memory.**
- **Q3 Listener**: a second loopback listener in the same `cmd/gateway`
  process (`-mcp-listen`, default `127.0.0.1:8081`), keeping cookies/CSRF and
  bearer auth apart. Alternative: same port under `/mcp/`. **Agreed: separate listener.**
- **Q4 Approval**: explicit Enable that approves the exact command, reset when
  the command changes. Alternative: saving an HPE MSA registration counts as
  approval. **Agreed: explicit Enable.**
- **Q5 Call audit**: record every call as in criterion 18. **Agreed: yes.**

## Boundaries

Not in this increment: OIDC or OAuth, persisted or user-requested tokens,
package installation, non-MSA sources, tool arguments, write tools, real
arrays or non-loopback targets, Linux process isolation, a public listener,
production key custody. Do not claim any of these from these tests.

## Verification

Acceptance tests written first in a separate context, seen to fail, then
implementation with those tests unchanged:

- HTTP tests against `cmd/gateway`'s handlers with a temporary database: the
  enable states and refusals (3–7), token issue/list/revoke and one-time
  display (8–10), loopback refusal (11).
- MCP client tests on the MCP listener: 401 cases including UI cookie and
  query-string token (12), discovery filtering and identical refusals (13),
  live grant removal and disable (14), per-user isolation and no fallback
  with two subjects (15), explicit environment and no shell using the
  existing fixture child (16), argument and secret-result refusal (17),
  audit contents with secret-scan of the activity table (18), error text (19).
- Real HPE MSA run through `scripts/check-msa.ps1` against the simulator, from
  a registration created through the UI forms.
- Regression: the full `scripts/check.ps1` (20–21) and an upgrade test with a
  database saved by the current version.

## Acceptance tests (written 2026-12-12, red)

Written in a separate context from the criteria above, without implementation:

- `internal/management/gateway_connection_acceptance_test.go`: ten
  `TestGatewayConnection*` tests covering criteria 1–19 and 21. Its header
  comment is the **UI/MCP contract** the implementation must follow (state
  element `data-server-state`, `POST /servers/{id}/enable|disable`, `/tokens`
  issue/list/revoke with a single `data-issued-token` element, `App.MCP()`,
  401 vs byte-identical 403, Activity `data-activity="mcp-call"` rows).
  A fake HPE MSA child (the test binary run as `-I -m hpe_msa_mcp`) reports
  non-secret fingerprints; process starts are counted through a loopback
  listener at the configured MSA host.
- `cmd/gateway/main_acceptance_test.go`: `-mcp-listen` defaults to
  `127.0.0.1:8081` and non-loopback values are refused (criterion 11).
- Criterion 20 and the rest of 21 are the existing suites, unchanged.

Red baseline (`go test -count=1 -v ./internal/management ./cmd/gateway`, Go
1.27.5): `go vet ./...` passes; all existing tests pass; every new test fails
for a planned reason only: `POST /servers/lab/enable: status 404`,
`GET /tokens: status 404`, `want exactly one data-server-state element, found 0`,
`cmd/gateway has no -mcp-listen flag`. `TestGatewayConnectionRealHPEMSAThroughUI`
skips unless run through `scripts/check-msa.ps1`. `scripts/check.ps1` is
therefore red until implementation; do not commit the tests alone to `main`.

Interpretations made by the test author, accepted by Michael on 2026-12-12
("Accept, implement"):

1. "Existing servers start as Saved" means *not enabled*: an upgraded HPE MSA
   server may show Saved, Needs configuration or Ready to enable.
2. A **catalog "HPE MSA" entry** has no Python path (it is a uvx plan), so it
   stays Saved like other packages; only the local-Python HPE MSA form is
   enableable.
3. Per-user servers can be enabled with only the shared host set; personal
   credentials are checked per call. Global servers need all credentials.
4. Server-level refusals are HTTP 403 with an identical body; tool-level
   refusals are identical apart from the tool name.
5. Calls to an ungranted curated tool are recorded in Activity as refused.
6. The expired-token test waits about 62 s (lifetimes are whole minutes).
7. Not covered: the timeout outcome class, and changing credential mode on an
   Enabled server (the UI already refuses mode changes once configured).

## Plan

1. ~~Agree criteria and decision 0002.~~ Done 2026-12-12.
2. ~~Acceptance tests in a separate context; record the expected red output.~~ Done 2026-12-12.
3. ~~Structural step: let `internal/gateway` take registrations and
   configuration from an interface instead of a fixed map (spike behavior unchanged).~~ Done.
4. ~~Behavior: enable flow, token page, MCP listener, call audit.~~ Done.
5. ~~Browser check of the new UI states; update README, `docs/security.md`
   and this spec to Built with evidence.~~ Done.

No commit, push or deployment is authorized by this spec.

## Built (2026-12-12)

Acceptance tests unchanged. Implementation:

- `internal/gateway`: a `Source` interface (`Lookup(server) → Snapshot`) read on
  every request and again before every call; the spike's fixed map and store
  are one `Source`. Every `tools/call` goes through one path (recheck token,
  registration and grant; refuse arguments; forward; audit). Tokens gained a
  random non-secret ID, listing and revoke-by-ID.
- `internal/management/serving.go`: server state, Enable/Disable (the record
  stores the approved argument list and mode), the read-only store `Source`,
  the tokens page and the `mcp_calls` audit table. `App.MCP()` serves only
  `/mcp/…`.
- `cmd/gateway`: `-mcp-listen` (default `127.0.0.1:8081`, loopback only) on a
  second `http.Server`.

Verification (Windows, Go 1.27.5):

- `./scripts/check.ps1` exit 0: gofmt, `go mod verify`, `go vet`, all tests,
  govulncheck "No vulnerabilities found". All ten `TestGatewayConnection*`
  tests and `TestGatewayConnectionMCPListener` pass, including the 62 s
  expired-token test; every pre-existing management, gateway and spike test
  passes unchanged. The two real-Python tests skip in this run.
- With `MCP_GATEWAY_MSA_PYTHON` set to `.spike/msa-venv`:
  `TestGatewayConnectionRealHPEMSAThroughUI` and `TestRealHPEMSAIntegration`
  pass (the pinned HPE MSA server, through the UI's forms, against a loopback
  HTTPS simulator). The full `check-msa.ps1` (demo and pip-audit) was not rerun.
- Browser check on a throwaway database and generated key/password
  (127.0.0.1:8091 UI, :8092 MCP): Ready to enable → Enable → Enabled; Needs
  configuration lists missing items; a catalog entry shows Saved with the
  installation sentence; token issued once and listed; Activity shows call rows.
  A raw MCP client with that token listed two granted tools, ran `list_arrays`
  through the real Python server with alice's configuration, and was refused
  `check_connectivity`; an unserved server returned 403 and `/health` 404.

Changes found during implementation (no test edited):

- The SDK marks `tools/list` `cacheScope: "public"` and sends
  `Cache-Control: no-cache`. Tool lists are per caller, so results are now
  `private` with `ttlMs: 0` and responses keep `no-store`
  (`TestToolListIsPrivateAndNotCached`).
- All tool refusals (ungranted, unknown, uncurated) return the same text,
  "tool access denied", without the tool name. Unknown tool names are
  audited as `(unknown)`, never as the agent's string.
- Issuing and revoking a token is recorded in Activity by subject and token
  ID, never the token.

Known limits:

- Requests refused at the HTTP level (401, or 403 for an unserved server)
  are not in Activity; only `tools/call` on a served server is audited.
- An audit write failure does not stop the call (best effort).
- Tokens are local fixture tokens, not OIDC; process isolation, production
  key custody and non-MSA sources remain out of scope (see Boundaries).

## Review corrections

The subsequently authorized [review fixes](gateway-review-fixes.md) add the
displayed installed HPE MSA registration path, persist command-approval
withdrawal and sanitize upstream application-error results. That specification
records independent regressions, full-check results and fresh browser evidence.
The original review's two contract questions remain open.
