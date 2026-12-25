# MCP Gateway

Local, on-premises management for stdio MCP servers, by NODE804. The gateway
decides which people and agents may discover and call which tools, and keeps
the configuration and credentials those servers need encrypted at rest.

Built in Go with Laravel Go and the official Go MCP SDK
([decision 0001](docs/decisions/0001-use-laravel-go.md)).

> **Status: release candidate (loopback development / reverse-proxy ready).** The
> management UI (`127.0.0.1:8080`) and MCP/OAuth 2.1 endpoint (`127.0.0.1:8081`)
> bind loopback only. External OIDC and the built-in OAuth 2.1 broker (PKCE,
> DCR, JWKS, optional `MCP_GATEWAY_PUBLIC_MCP_URL` for reverse proxies) are
> active by default, with `-dev-local-auth` for local admin password and test
> tokens. Process sandboxing and production key custody are not built yet; use
> synthetic data only.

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
<http://127.0.0.1:8080> and sign in. The MCP endpoint for agents listens
separately on <http://127.0.0.1:8081/mcp/{server-id}>. Stop the server with Ctrl+C. You choose
the password again on each start; records persist in `storage/management.sqlite`.

The launcher creates an AES-256 database key and protects it with DPAPI for the
current Windows account in `storage/management-key.dpapi`. It never prints the
key or password. Keep the key file with the database: it cannot be moved to
another Windows account or machine, so it is not a backup method. Neither file
is committed.

To run with OIDC and MCP OAuth 2.0 (default for `cmd/gateway`), set
`MCP_GATEWAY_KEY`, `MCP_GATEWAY_OIDC_ISSUER`, `MCP_GATEWAY_OIDC_AUDIENCE`,
`MCP_GATEWAY_OIDC_CLIENT_ID`, and `MCP_GATEWAY_OIDC_CLIENT_SECRET` (optional:
`MCP_GATEWAY_OIDC_ADMIN_ROLE`, `MCP_GATEWAY_OIDC_ROLES_CLAIM`,
`MCP_GATEWAY_OIDC_SCOPE`, `MCP_GATEWAY_OIDC_REDIRECT_URL`), then run
`go run ./cmd/gateway`. For local fixture runs without an OIDC provider, pass
`-dev-local-auth` with `MCP_GATEWAY_ADMIN_PASSWORD` (as `./scripts/start-ui.ps1`
does); you can then configure and activate an identity provider in the UI at
`/idp` (stored encrypted in `management.sqlite` and loaded automatically on
subsequent restarts). Optional: `MCP_GATEWAY_DATABASE` for another database file, `-listen`
for another UI address, and `-mcp-listen` for another MCP address. Non-loopback
addresses are refused for both.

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
  - a Docker image, a local executable, or its optional **HPE MSA** preset
    using an existing Python environment with `node804-hpe-msa` installed.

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
- **Serving installed stdio servers**:
  - Choose **Local executable**, enter the absolute binary or interpreter path
    and its argument array, then save. The default **Custom environment** preset
    accepts the environment names the server documents. For per-user mode,
    save a personal configuration for each caller (an empty record is valid).
  - Review the exact command in Settings and click **Enable**. In **Tool access**,
    click **Discover tools** to start the approved command and import tool names.
    In per-user mode, select the owner whose credentials discovery should use.
    Each imported name starts with no roles. Assign roles to allow discovery
    and calls. Agents see upstream input schemas and can supply tool arguments.
  - The optional **HPE MSA** preset supplies the Python module arguments,
    array configuration and curated tools. Existing HPE registrations keep their
    approvals. Package and repository registrations still save launch plans.
  - Changing the command withdraws its approval, including after restart.
  - **Agent tokens**: issue a local test token for a subject and roles (up to
    8 hours). It is shown once, kept only as a hash in memory, listed by a
    short ID, revocable, and gone after a restart. `global` cannot be a subject.
  - Agents connect with `Authorization: Bearer <token>`. They see and call only
    granted tools; unknown, unserved and ungranted servers and tools are
    refused alike. Grants, Disable and revocation apply to the next call.
    Per-user servers use the caller's own configuration, never anyone else's.
  - Activity lists each tool call: subject, server, tool, decision, outcome
    and time. Never arguments, results, tokens or credentials.
- **NODE804 look**: light, dark and system themes, remembered per browser.
  The logo and fonts (Space Grotesk, IBM Plex Mono; SIL OFL) are bundled, so
  the UI loads nothing from the internet.

### Gateway runtime

The runtime behind the MCP endpoint, also exercised by a command-line spike:

- Laravel Go routing with the official MCP Streamable HTTP handler.
- Hashed, expiring bearer tokens with revocation checked on every request.
- Role grants that govern both tool discovery and tool calls; unknown tools are denied.
- Global or per-user configuration per server, with no fallback from a missing
  personal configuration to the global one.
- AES-256-GCM encrypted configuration, bound to its owner and server so
  ciphertext can't be swapped between records.
- A fresh stdio child per call with an explicit environment (nothing inherited),
  timeout, concurrency cap and input/output limits. No shell.
- Upstream application errors return a generic tool error without diagnostic
  content or structured data; Activity records the upstream-error outcome.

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

### Freshservice with the Codex client

The opt-in Windows integration uses Codex CLI 0.141.0 and
`node804-freshservice-mcp==1.4.1`. Install that package in an isolated Python
environment and set the two paths below to the native executables. For example,
with the repository's test tools and the npm distribution of Codex:

```powershell
./.spike/tools/bin/uv.exe venv .spike/freshservice-venv --python 3.12
./.spike/tools/bin/uv.exe pip install --python .spike/freshservice-venv/Scripts/python.exe node804-freshservice-mcp==1.4.1
$env:MCP_GATEWAY_FRESHSERVICE_EXE = (Resolve-Path .spike/freshservice-venv/Scripts/node804-freshservice-mcp.exe).Path
$env:MCP_GATEWAY_CODEX_EXE = (Get-ChildItem "$env:APPDATA/npm/node_modules/@openai/codex/node_modules/@openai/codex-win32-x64/vendor/*/bin/codex.exe").FullName
$env:GOTOOLCHAIN = 'go1.27.5'
go test -count=1 -v -run '^TestFreshserviceCodexClient$' ./internal/management
```

The test drives Codex's MCP tool-call RPC directly. Each subject gets a private
Codex home, an ephemeral thread, a gateway bearer token and a synthetic API key.
A TLS simulator checks the credentials sent by the installed Freshservice
process. After Bob loses his tool grant, his next call must be refused by the
gateway, the simulator must receive no corresponding request, and Alice's next
call must still succeed.

## Checks

```powershell
./scripts/check.ps1
```

Runs, without rewriting files: gofmt, `go mod verify`, `go vet`, all tests and
`govulncheck`. On Linux use `sh scripts/check.sh`. The real-Python HPE MSA
test skips (visibly) unless run through `./scripts/check-msa.ps1`, which also
runs the demonstration and a Python dependency audit.

CI ([.github/workflows/check.yml](.github/workflows/check.yml)) runs the same
check on Linux and Windows for every push and pull request.

## Not built yet

- Write-specific safeguards and durable audit retry semantics.
- Process isolation on Linux/Windows (process groups, containers, egress limits).
- Production key custody, rotation and backup; deployment.
- Live external IdP verification and GitHub branch protection requiring CI.

These are tracked with owners in [docs/security.md](docs/security.md).

## Documentation

- [AGENTS.md](AGENTS.md): how to work on this repo (rules, layout, checks).
- [docs/specs/](docs/specs/): agreed behavior for the
  [management UI](docs/specs/management-ui.md),
  [branding and sources](docs/specs/branding-and-sources.md),
  [serving UI-managed servers](docs/specs/gateway-connection.md),
  [OAuth 2.1 broker](docs/specs/gateway-oauth-broker.md), and
  [server admin roles](docs/specs/server-admin-roles.md).
- [docs/security.md](docs/security.md): trust boundaries and open work.
- [docs/decisions/](docs/decisions/) and [docs/evidence/](docs/evidence/):
  accepted decisions and their evidence.
- Spike history: [scope](docs/spike.md), [findings](docs/findings.md).

## License

Copyright (C) 2026 NODE804.

MCP Gateway is free software, licensed under the
[GNU Affero General Public License](LICENSE), version 3 or (at your option) any
later version (`AGPL-3.0-or-later`). It comes with no warranty. If you modify it
and let users interact with it over a network, section 13 requires you to offer
those users the source of your modified version.

The bundled fonts, Space Grotesk and IBM Plex Mono, remain under the SIL Open
Font License 1.1; their license texts are in
[internal/management/static/fonts/](internal/management/static/fonts/).
