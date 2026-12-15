# MCP Gateway: agent instructions

MCP Gateway is NODE804's on-premises gateway for stdio MCP servers: it decides
which people and agents may discover and call which tools, and holds the
configuration and credentials those servers need. Today it is a local
development build: a loopback-only management UI, a separate loopback MCP
endpoint that serves administrator-enabled installed stdio registrations to holders
of local test tokens, and regression spikes against synthetic fixtures. A mistake here leaks
credentials or lets an agent run tools it was never granted, so the security
rules below are not optional.

## Check

Run from the repository root. Go 1.27.5 is pinned (`go.mod`, `GOTOOLCHAIN`).

```powershell
./scripts/check.ps1                                        # everything; green before any task is reported done
sh scripts/check.sh                                        # same check on Linux
go test -count=1 -run TestName ./internal/management       # one test (set $env:GOTOOLCHAIN='go1.27.5' first)
./scripts/start-ui.ps1                                     # UI on http://127.0.0.1:8080, MCP on 127.0.0.1:8081
go run ./cmd/spike                                         # original gateway spike, synthetic users
./scripts/prepare-msa.ps1; ./scripts/check-msa.ps1         # real HPE MSA server against a loopback simulator (Windows)
```

The check reports without rewriting files: `gofmt -l`, instruction line-budgets
and links, `go mod verify`, `go vet`, `staticcheck`, maintainability limits
([docs/maintainability.md](docs/maintainability.md)), secret scan, `gosec`,
`govulncheck`, then all tests (`-count=1 -json`, printing discovery/skip counts).
A non-zero exit is a failure. `TestRealHPEMSAIntegration` skips unless
`check-msa.ps1` sets `MCP_GATEWAY_MSA_PYTHON`; say so when reporting results.
To fix formatting, run `gofmt -w` on only the files you changed.

CI (`.github/workflows/check.yml`) runs `scripts/check.sh` on Linux and
`scripts/check.ps1` on Windows for every push and pull request, with
read-only permissions and actions pinned to commit SHAs. Keep CI calling these
scripts rather than duplicating their steps, so local and CI results match.

## Where things are

| Path | What it is |
| --- | --- |
| `cmd/gateway` | Management UI entry point; refuses non-loopback addresses |
| `internal/management` | UI: auth (`auth.go`), encrypted storage (`repository.go`), source registration (`sources.go`), server state, Enable, agent tokens and the store-backed MCP source (`serving.go`), pages, forms |
| `internal/management/templates`, `static` | Server-rendered HTML, CSS, JS, logo and bundled fonts; embedded with `go:embed` and served from an explicit allowlist in `app.go` |
| `internal/gateway` | MCP gateway runtime: token auth, per-request `Source` lookup, role grants, call audit hook, spike encrypted store, child-process launch (`runtime.go`) |
| `internal/msaspike`, `cmd/spike`, `integration/hpe-msa` | HPE MSA simulator and pinned Python lock: regression fixtures, not production proof |
| `scripts/` | Check, launcher and MSA setup scripts |
| `.github/workflows/` | CI: runs the check scripts on Linux and Windows |
| `docs/specs/` | Agreed behavior and acceptance criteria per feature |
| `docs/decisions/`, `docs/evidence/` | Accepted decisions and the evidence behind them |
| `docs/security.md` | Trust boundaries, protections exercised, open production work |
| `.spike/`, `storage/`, `bin/` | Ignored local data: Python venvs, SQLite database, DPAPI key. Never commit or read keys from them |

## Rules

Security (these have tests; keep them passing and extend them):

- Authenticate every HTTP request. A session ID or MCP session header is never identity.
- Authorize both tool discovery and tool calls. Unknown tools are denied.
- Per-user credentials never fall back to global credentials.
- Only administrator-approved commands run, as an argument list. Never invoke a shell.
- Child MCP servers get an explicitly built environment, never the gateway's own.
- Management saves never run configured MCP commands, install packages, clone
  repositories or fetch user-supplied URLs. "Saved" means saved, not connected.
  Only an explicit Enable of the exact command permits MCP execution or the administrator’s Discover tools action,
  and a changed command needs a new approval.
- The UI binds loopback only; OIDC and the built-in OAuth 2.1 broker are active
  by default, with `-dev-local-auth` for local admin password and test tokens.
  Do not widen loopback binding.
- Secrets are write-only in the UI: encrypted at rest, masked on read, a blank
  field keeps the saved value. Never print them or put them in URLs, command
  arguments, logs, activity records, error messages or committed fixtures.
- Every response keeps the Content-Security-Policy in `app.go`; no remote
  scripts, styles, fonts or analytics. New static files go in the `app.go`
  allowlist with an explicit content type.
- Keep authentication, authorization, encrypted persistence and subprocess
  handling small and explicit; prefer the standard library and Laravel Go
  already in `go.mod` over new dependencies.
- No hardcoded per-server configuration workarounds or special-case branches in
  the gateway or management UI. Any capability a specific MCP server needs (such
  as structured config files, environment variables, secrets, tool discovery, or
  update checks) must be built as a generic feature exposed in the Management UI
  for administrators to set up, configure, and monitor across any MCP server.

Data and environments:

- Use synthetic data and test credentials only. Never use production
  credentials, network targets or data, including in the browser.
- For browser checks, run the UI against a throwaway database
  (`MCP_GATEWAY_DATABASE`) and generated key/password, not `storage/`.

Style:

- gofmt is the only formatter. Keep the existing compact style; don't reformat
  files the task does not touch.

## Working here

- Recovery snapshot: [docs/agent-context.md](docs/agent-context.md), refreshed
  after the externally completed work. Its linked review records current open
  findings; verify the working tree and test results before relying on it.

- Current behavior: [README.md](README.md) ("What works today") and the
  relevant spec in `docs/specs/`. Start there, then verify against the code and
  tests. Before review, update both to the verified outcome, including gaps.
- Size a behavior change before coding:
  - Small fix: one or two acceptance criteria in the task or PR description.
  - Feature or security-relevant change: a spec in `docs/specs/` with
    observable behavior, boundaries and verification; mark unknowns
    `[NEEDS CLARIFICATION]`. Write acceptance tests first and see them fail.
  - Pure restructuring: capture baseline tests and keep existing contracts.
- High-risk areas: `internal/management/auth.go`, `repository.go`,
  `sources.go`, `serving.go`, everything in `internal/gateway`, `cmd/gateway`, and
  `scripts/start-ui.ps1` (key custody). Stop and ask before changing behavior
  there; any change needs a refusal test.
- Work on a branch. No commits, pushes, deployments or production migrations
  unless the user asks in chat. A green check or an approved plan is not
  approval. Changes to checks, scripts or this file need a person's review.
- Never skip, weaken or delete a failing test to get green. If a test looks wrong, ask.
- Do not claim OIDC, process sandboxing, production key custody or deployment
  readiness from fixture tests. The open items are listed in `docs/security.md`.
- **Done** means: acceptance criteria met, tests added or updated, the check
  green, README/spec match what you verified, and this file updated if a rule
  changed. Report the commands you ran and their results, including skips.

## Decisions

Accepted decisions are rules: follow them or propose an amending decision in
`docs/decisions/`. An ADR may be modified directly until a spec or code
implements that decision; once a spec or code implements it, any change
requires an amending or superseding ADR. Current: [0001 Use Laravel Go](docs/decisions/0001-use-laravel-go.md)
(Go + Laravel Go, official Go MCP SDK, server-rendered UI with no frontend build).
[0002 Gateway reads the management store](docs/decisions/0002-gateway-reads-management-store.md)
(one process, separate UI and MCP loopback listeners, one store read at request time,
explicit approval before a server runs).
[0003 Installed stdio isolation](docs/decisions/0003-installed-stdio-isolation.md)
(exact-command approval, post-Enable discovery, per-user isolation, sanitized errors).
[0005 OIDC and MCP OAuth](docs/decisions/0005-local-dev-auth-and-tokens.md)
(loopback-only, OIDC PKCE + JWT/JWKS + RFC 9728 by default, opt-in `-dev-local-auth`).
[0006 Gateway OAuth 2.1 broker](docs/decisions/0006-gateway-oauth-broker.md)
(built-in OAuth 2.1 AS/broker behind reverse proxy, DCR, PKCE, local + external OIDC users, external OIDC optional).
