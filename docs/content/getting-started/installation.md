---
title: "Installation & Startup"
description: "System requirements, startup flags, environment variables, and reverse proxy setup."
weight: 10
---

## Requirements

* **Go 1.27.5** (to build from source) or the pre-built `gateway` binary.
* **Python 3.13+** (for PyPI MCP servers; `findHostPython` detects standard Python installs, `py -0p` entries, and `uv` toolchains).
* **Node.js / `npm`** (optional, for npm-based MCP servers).

## Startup Modes

MCP Gateway binds two separate loopback-only HTTP listeners by default:

| Listener | Default Address | Purpose |
| --- | --- | --- |
| Management UI | `http://127.0.0.1:8080` (`-listen`) | Cookie/CSRF-protected admin and user portal UI |
| MCP & OAuth 2.1 | `http://127.0.0.1:8081` (`-mcp-listen`) | Stateless Streamable HTTP `/mcp/{server-id}` + OAuth 2.1 / JWKS |

### Standard Mode (Built-in OAuth 2.1 + Optional External OIDC)

MCP Gateway runs with its built-in **OAuth 2.1 Authorization Server** enabled by default, so **external OIDC is optional** even in production. Provide either:

1. `MCP_GATEWAY_ADMIN_PASSWORD` (16–72 bytes) or an existing **Gateway Admin** user persisted in SQLite, **and/or**
2. External OIDC (`MCP_GATEWAY_OIDC_ISSUER`, `MCP_GATEWAY_OIDC_AUDIENCE`, `MCP_GATEWAY_OIDC_CLIENT_ID`, `MCP_GATEWAY_OIDC_CLIENT_SECRET`, or configured in `/idp`).

Startup fails closed only when neither an external IdP, a persisted Gateway Admin, nor `MCP_GATEWAY_ADMIN_PASSWORD` is configured.

```powershell
$env:MCP_GATEWAY_DATABASE = "$env:TEMP\mcp-gateway.sqlite"
$env:MCP_GATEWAY_KEY = "base64:<32-byte-base64-key>"
$env:MCP_GATEWAY_ADMIN_PASSWORD = "choose-a-strong-16-to-72-char-password"
$env:MCP_GATEWAY_PUBLIC_MCP_URL = "https://mcp.example.com"
$env:MCP_GATEWAY_CATALOG_DIR = "C:\path\to\node804-mcp-registry"

.\bin\gateway.exe -listen 127.0.0.1:8080 -mcp-listen 127.0.0.1:8081
```

### Local Development Mode (`-dev-local-auth`)

Pass `-dev-local-auth` (or run `./scripts/start-ui.ps1`) when you also want the in-memory `/tokens` test-token issuer enabled for local CLI/curl testing.

### Reverse Proxy Setup (PosternProxy)

To expose `/mcp/{server-id}` and OAuth 2.1 endpoints to cloud clients (ChatGPT, Claude.ai) over HTTPS while keeping the gateway bound to `127.0.0.1`:

1. Configure **PosternProxy** to terminate TLS for `https://mcp.example.com` and forward `/.well-known/*`, `/oauth/*`, and `/mcp/*` to `http://127.0.0.1:8081`.
2. Keep `127.0.0.1:8080` (the Management UI) private on your internal network or VPN.
3. Set `MCP_GATEWAY_PUBLIC_MCP_URL=https://mcp.example.com` (or enter it in **Identity provider → Public MCP URL**) so RFC 9728, RFC 8414, and `WWW-Authenticate` advertise `https://`.
