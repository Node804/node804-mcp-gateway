# Laravel Go feasibility spike

Status: complete as a bounded feasibility experiment. Stack choice is not accepted. User authorized this bounded
spike on 2026-12-12 after rejecting the original TypeScript/React default.

## Scope and observable criteria

Use Laravel Go v0.3.0 and the official Go MCP SDK v1.9.1. No frontend build,
cloud service, real NODE804 server, production credential or external IT target.

That sentence describes the original foundation scope. The user subsequently
authorized the real NODE804 HPE MSA server integration, using synthetic credentials
and a loopback array simulator; see [the integration record](hpe-msa-spike.md).

1. A real MCP HTTP client reaches a Laravel Go route. Missing and invalid bearer
   credentials fail before an upstream process starts. Credentials are issued
   only for this fixture gateway, stored hashed and have expiry.
2. Tool discovery and direct calls enforce a server/tool grant. Unknown and
   ungranted tools fail without execution. The spike exposes read tools only;
   upstream annotations alone cannot grant authority.
3. Two users concurrently call a real local stdio MCP process with separate API
   keys and configuration. Each sees its own configuration and process identity.
4. A global-mode registration uses global configuration; a per-user registration
   requires that user's configuration and never falls back to global secrets.
5. Laravel's encryption protects secret records persisted in SQLite. Plaintext
   is absent from the stored record; wrong keys and tampering are refused.
6. Requests have deadlines and child processes are closed. The gateway process
   environment, including its encryption key, is not inherited by children.

## Plan

Inspect upstream APIs and dependency manifests; write acceptance tests against
these criteria; implement the smallest adapter; run tests/vet/build; record
actual evidence and a recommendation. Keep production gaps explicit.

## Boundaries

Fixture bearer authentication tests the authentication boundary; it is not an
OIDC integration. Per-call child processes simplify isolation for this experiment;
warm per-user process pools, rotation/revocation during execution, sandboxing,
OAuth discovery, durable write deduplication, UI, scaling and Linux deployment
remain outside this spike. No write tools are exposed.

## Evidence

Executed on 2026-12-12, Windows amd64. The initial Go 1.27.0 toolchain was
replaced with Go 1.27.5 after vulnerability scanning; the system default remains
Go 1.24.5 outside this module. Public release tags and module manifests were
checked before selecting dependencies.

Acceptance tests were written before the implementation. Initial dependency
resolution failed for missing checksums; that was setup failure, not behavioral
red evidence. After resolution, the expected missing-interface compiler errors
were observed. Tests and implementation share one authoring context, so this is
not independent acceptance evidence.

Final command `./scripts/check.ps1` exited 0: formatting, module verification,
`go vet ./...`, 11 test functions (10 substantive checks plus the stdio helper),
and pinned govulncheck all passed. The behavioral suite completed in 2.664s.
The scanner reported `No vulnerabilities found.` at execution time; this is not
a security certification or a guarantee about future advisories.

`go run ./cmd/spike` exited 0 and showed Alice/Bob receiving alice-lab/bob-lab
through Laravel HTTP and separate stdio processes, followed by process cleanup.

`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/spike-linux-amd64 ./cmd/spike`
exited 0. Binary size: 29,341,362 bytes (about 28 MiB), unstripped. Linux runtime
execution was not performed. `go test -race ./...` could not run because cgo is
unavailable and no C compiler was found. No CI or production deployment ran.

See [findings](findings.md) for the recommendation and outstanding checks.
