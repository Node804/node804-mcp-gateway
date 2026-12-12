# MCP Gateway

Local, on-premises management for stdio MCP servers, by NODE804. The gateway
decides which people and agents may discover and call which tools, and keeps
the configuration and credentials those servers need encrypted at rest.

Built in Go with Laravel Go and the official Go MCP SDK
([decision 0001](docs/decisions/0001-use-laravel-go.md)).

> **Status: local development.** The management UI binds loopback only and
> uses a local administrator password. Nothing here is a production
> deployment: OIDC, runtime activation from the UI, process sandboxing and
> production key custody are not built yet. Use synthetic data only.

## Requirements

- Go 1.27.5 (pinned in `go.mod`; Go's toolchain selection fetches it if needed).
- Windows PowerShell for the launcher and HPE MSA scripts. The Go check also
  runs on Linux with `sh scripts/check.sh`.
- Internet access for the first module download and vulnerability check.

No Node.js, PHP, frontend build, cloud account or real credentials are needed.

## Start the management UI

From the repository root on Windows:

```powershell
./scripts/start-ui.ps1
```

Choose an administrator password when prompted (16–72 bytes), then open
<http://127.0.0.1:8080> and sign in. Stop the server with Ctrl+C. You choose
the password again on each start; records persist in `storage/management.sqlite`.

The launcher creates an AES-256 database key and protects it with DPAPI for the
current Windows account in `storage/management-key.dpapi`. It never prints the
key or password. Keep the key file with the database: it cannot be moved to
another Windows account or machine, so it is not a backup method. Neither file
is committed.

To run it yourself, set `MCP_GATEWAY_KEY` (a Laravel-compatible 32-byte key,
optionally `base64:`-encoded) and `MCP_GATEWAY_ADMIN_PASSWORD`, then
`go run ./cmd/gateway`. Optional: `MCP_GATEWAY_DATABASE` for another database
file and `-listen` for another loopback address. Non-loopback addresses are refused.

## What works today

### Management UI

- **Sign-in and sessions**: local administrator only; sessions rotate at
  sign-in, expire after an hour and don't survive restart. Every form uses a
  CSRF token, cross-origin posts are refused, and repeated failed sign-ins are
  rate-limited.
- **Overview, server directory and activity history**, with empty states.
  Activity records who changed what and when, never credential values.
- **Register a server** from:
  - the bundled NODE804 catalog (HPE MSA, Freshservice, PAN-OS & Panorama,
    Claude Code history, network switches, PRTG Network Monitor), pinned to
    published package versions;
  - a uvx, pip or npm/npx package (a plain `uvx …` or `npx …` command is
    accepted and parsed, never run through a shell);
  - a Git repository over HTTPS or SSH, with a branch, tag or commit;
  - a Docker image, or a local executable.

  Saving stores the source and a launch plan. It does **not** install
  packages, clone repositories, fetch URLs or start a process. URLs with
  embedded credentials and `file:` or local URLs are refused.
- **Configuration**: shared settings plus global or per-user credentials,
  encrypted in SQLite. Secret fields are write-only: masked when shown, and a
  blank field keeps the saved value. In per-user mode, personal settings
  cannot override shared ones, and the credential mode can't be switched once
  configuration exists.
- **Tool access**: role grants per tool. A tool with no roles is disabled.
  HPE MSA registrations keep their dedicated settings and three curated tools.
- **NODE804 look**: light, dark and system themes, remembered per browser.
  The logo and fonts (Space Grotesk, IBM Plex Mono; SIL OFL) are bundled, so
  the UI loads nothing from the internet.

### Gateway runtime (spike)

The MCP execution path is exercised by command-line demonstrations, not yet
by the UI:

- Laravel Go routing with the official MCP Streamable HTTP handler.
- Hashed, expiring bearer tokens with revocation checked on every request.
- Role grants that govern both tool discovery and tool calls; unknown tools are denied.
- Global or per-user configuration per server, with no fallback from a missing
  personal configuration to the global one.
- AES-256-GCM encrypted configuration, bound to its owner and server so
  ciphertext can't be swapped between records.
- A fresh stdio child per call with an explicit environment (nothing inherited),
  timeout, concurrency cap and input/output limits. No shell.

```powershell
go run ./cmd/spike
```

This starts an endpoint on a random loopback port, connects through the MCP
client and calls a local child server as two synthetic users, then cleans up
its temporary encrypted database. It prints no tokens, API keys or keys.

### Real HPE MSA server against a simulator (Windows)

Runs the unmodified, pinned NODE804 HPE MSA Python server against a loopback
HTTPS array simulator with synthetic credentials. TLS verification stays on
and non-loopback array targets are refused.

```powershell
./scripts/prepare-msa.ps1
go run ./cmd/spike --hpe-msa
./scripts/check-msa.ps1
```

Setup installs Python 3.13 and dependencies under the ignored `.spike/`
folder; it changes no global Python or Claude settings. Details:
[docs/hpe-msa-spike.md](docs/hpe-msa-spike.md).

## Checks

```powershell
./scripts/check.ps1
```

Runs, without rewriting files: gofmt, `go mod verify`, `go vet`, all tests and
`govulncheck`. On Linux use `sh scripts/check.sh`. The real-Python HPE MSA
test skips (visibly) unless run through `./scripts/check-msa.ps1`, which also
runs the demonstration and a Python dependency audit.

CI ([.github/workflows/check.yml](.github/workflows/check.yml)) runs the same
check on Linux and Windows for every push and pull request. It has not run on
GitHub yet: the repository has no remote.

## Not built yet

- OIDC sign-in, agent token issuance and user self-service.
- Starting, installing or health-checking servers from the UI.
- Process isolation on Linux (process groups, containers, egress limits).
- Production key custody, rotation and backup; deployment.
- Branch protection that requires CI, and secret/static-analysis scanning.

These are tracked with owners in [docs/security.md](docs/security.md).

## Documentation

- [AGENTS.md](AGENTS.md): how to work on this repo (rules, layout, checks).
- [docs/specs/](docs/specs/): agreed behavior for the
  [management UI](docs/specs/management-ui.md) and
  [branding and sources](docs/specs/branding-and-sources.md).
- [docs/security.md](docs/security.md): trust boundaries and open work.
- [docs/decisions/](docs/decisions/) and [docs/evidence/](docs/evidence/):
  accepted decisions and their evidence.
- Spike history: [scope](docs/spike.md), [findings](docs/findings.md).
